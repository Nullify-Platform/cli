package operator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

// GitChange is an upgrade of a release that a GitOps controller manages: what to
// commit to the Git repository, and the commands to run around the sync.
type GitChange struct {
	ChartVersion string `json:"chartVersion"`
	ChartDigest  string `json:"chartDigest,omitempty"`
	// Values is a values document with the settings that the licence decides and
	// that the values lack or set to another value.
	Values string `json:"values,omitempty"`
	// Commands run before the sync.
	Commands []string `json:"commands"`
}

func (c GitChange) print(w io.Writer) {
	_, _ = fmt.Fprintf(w, "\nTo upgrade, make this change in the Git repository of the release:\n  chart version %s\n", c.ChartVersion)
	if c.ChartDigest != "" {
		_, _ = fmt.Fprintf(w, "  chart digest %s\n", c.ChartDigest)
	}
	if c.Values != "" {
		_, _ = fmt.Fprintf(w, "  these values, which the licence decides:\n\n%s\n", c.Values)
	}
	_, _ = fmt.Fprintf(w, "Before you sync it, take a backup and run:\n  %s\nAfter the sync, run nullify selfhosted health\n", strings.Join(c.Commands, "\n  "))
}

// upgradeInGit prints how to upgrade a release that owner manages: the release
// notes, the plan and the change for Git. It changes nothing, and refuses
// --apply. rendered is true when helm does not know the release: the values are then
// only in Git.
func upgradeInGit(ctx context.Context, k *kube, o upgradeOptions, src releaseSource, owner ReleaseOwner, rendered bool) error {
	refusal := owner.checkMutation(k)
	noValues := rendered && len(o.release.values) == 0
	if o.resume || o.noteless || noValues && o.apply {
		return refusal
	}
	if noValues {
		return fmt.Errorf("%w: helm does not know release %s, so give the values files of your Git repository with -f", ErrInvalidOption, k.release)
	}

	var change GitChange
	chart := o.release.chart.ref
	if o.to != "" {
		target, err := resolveTarget(ctx, k, src, o.to, o.cliVersion)
		if err != nil {
			return err
		}
		path, _, remove, err := privateChart(target.chart, target.sha256)
		if err != nil {
			return err
		}
		defer remove()
		o.release.chart, chart = chartSource{ref: path}, target.chart
		change.ChartDigest = target.manifest.Chart.Digest
		if o.found != nil {
			o.found.actions = target.actions
		}
	}
	values, missing, removeLicenseValues, err := planInGit(ctx, k, &o, rendered)
	if err != nil {
		return err
	}
	defer removeLicenseValues()

	change.ChartVersion = values.chartVersion
	if len(missing) > 0 {
		raw, err := licenseValuesYAML(missing)
		if err != nil {
			return err
		}
		change.Values = string(raw)
	}
	command := []string{"nullify selfhosted secrets init --chart", shellWord(chart)}
	for _, file := range o.release.values {
		command = append(command, "-f", shellWord(file))
	}
	change.Commands = []string{strings.Join(append(command, "--apply"), " ")}

	var planErr error
	if !o.apply {
		planErr = upgradePlan(ctx, k, o.release, values)
	}
	if o.found != nil {
		o.found.git = &change
	}
	change.print(k.stdout)
	if o.apply {
		return refusal
	}
	return planErr
}

// planInGit renders the target chart with the values of Git. It also returns the
// settings of the licence that these values do not have. When the chart refuses
// the values without them, it adds them for the render only.
func planInGit(ctx context.Context, k *kube, o *upgradeOptions, rendered bool) (*chartValues, []licenseSetting, func(), error) {
	keep := func() {}
	settings, err := releaseLicenseSettings(ctx, k, o.license, o.release.values)
	if err != nil {
		return nil, nil, keep, err
	}
	settings = slices.DeleteFunc(settings, func(s licenseSetting) bool { return slices.Equal(s.path, licenseSecretPath) })
	values, renderErr := plannedRelease(ctx, k, o.release, !rendered)
	if renderErr == nil {
		return values, missingSettings(settings, values.merged), keep, nil
	}
	if len(settings) == 0 {
		return nil, nil, keep, renderErr
	}

	given, err := readValuesFiles(o.release.values)
	if err != nil {
		return nil, nil, keep, err
	}
	file, remove, err := writeLicenseValues(settings)
	if err != nil {
		return nil, nil, keep, err
	}
	o.release.licenseValues = file
	if values, err = plannedRelease(ctx, k, o.release, !rendered); err != nil {
		remove()
		return nil, nil, keep, errors.Join(renderErr, err)
	}
	return values, missingSettings(settings, given), remove, nil
}

// missingSettings returns the settings of the licence that computed lacks or sets
// to another value. The values need a limit of the licence too when they break it.
func missingSettings(settings []licenseSetting, computed map[string]any) []licenseSetting {
	drift := licenseDrift(settings, computed)
	missing := slices.DeleteFunc(slices.Clone(settings), func(s licenseSetting) bool { return !slices.Contains(drift, s.option()) })
	for i := range missing {
		missing[i].limitOnly = false
	}
	return missing
}

// refuseLicenseBeforeGit refuses a licence whose settings the release of a GitOps
// controller does not have yet, and prints the values to commit. It reports
// whether such a controller manages the release.
func refuseLicenseBeforeGit(ctx context.Context, k *kube, bundle LicenseBundle) (bool, error) {
	owner, err := detectReleaseOwner(ctx, k)
	if err != nil || !owner.IsGitOps() {
		return false, err
	}
	claims, err := bundle.claims()
	if err != nil {
		return true, err
	}
	settings, err := licenseSettings(claims)
	if err != nil {
		return true, err
	}
	_, computed, err := installedValues(ctx, k)
	if err != nil {
		return true, err
	}
	missing := missingSettings(settings, computed)
	if len(missing) == 0 {
		return true, nil
	}
	raw, err := licenseValuesYAML(missing)
	if err != nil {
		return true, err
	}
	if InstallProfileFromLicense(claims).UsesNullifyGateway() && hasOwnModels(computed) {
		raw = append(raw, "# Set ai.providers to [], and remove the provider of each role and each model that the Nullify AI gateway does not serve.\n"...)
	}
	return true, fmt.Errorf("%w: licence %s decides settings that release %s does not have, and %s manages the release from Git. In one maintenance window, commit these values, sync the release and run this command again, "+
		"because the services do not start while the licence and these settings disagree. The licence Secret is not changed:\n\n%s", ErrLicenseConflict, claims.ID, k.release, owner, raw)
}

// valuesOfLicense returns the values document of the licence in the file at path or,
// without a path, of the licence of the release.
func (s *settings) valuesOfLicense(ctx context.Context, cluster func() (*kube, error), path string) ([]byte, error) {
	if path == "" {
		k, err := cluster()
		if err != nil {
			return nil, err
		}
		settings, err := releaseLicenseSettings(ctx, k, "", nil)
		if err != nil {
			return nil, err
		}
		if settings == nil {
			return nil, fmt.Errorf("%w: release %s has no licence: give the licence file", ErrInvalidOption, k.release)
		}
		return licenseValuesYAML(settings)
	}

	lic, err := readInstallLicense(path)
	if err != nil {
		return nil, err
	}
	settings, err := licenseSettings(lic.claims)
	if err != nil {
		return nil, err
	}
	secret := name(settingFromEnv(s.release, "K8S_RELEASE", "nullify"), "license")
	return licenseValuesYAML(append(slices.Clone(settings), licenseSetting{path: licenseSecretPath, value: secret}))
}
