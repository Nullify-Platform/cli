package operator

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

var licenseSecretPath = []string{"license", "existingSecret"}

// releaseLicenseSettings returns the chart values that the licence of the
// installed release decides, and license.existingSecret. releaseLicense
// selects the licence. The name of the licence Secret comes from the values
// files, else from the stored values of the setup Secret, else from the
// installed values, else it is <release>-license. A release without a licence Secret has no such
// settings: it returns nil.
func releaseLicenseSettings(ctx context.Context, k *kube, path string, files []string) ([]licenseSetting, error) {
	secret, err := licenseSecretName(ctx, k, files)
	if err != nil {
		return nil, err
	}
	claims, found, err := releaseLicense(ctx, k, path, secret)
	if err != nil || !found {
		return nil, err
	}
	settings, err := licenseSettings(claims)
	if err != nil {
		return nil, err
	}
	return append(settings, licenseSetting{path: licenseSecretPath, value: secret}), nil
}

// releaseLicense returns the licence that decides the settings of the
// release: the licence in the licence Secret, which the services check, or the
// file at path when the Secret holds none or the file is a newer licence of the
// same install. The file of an install profile stays the old one after a
// renewal, so it never replaces the installed licence. found is false when
// there is no licence.
func releaseLicense(ctx context.Context, k *kube, path, secret string) (claims LicenseClaims, found bool, err error) {
	_, data, _, err := readSecret(ctx, k, secret)
	if err != nil {
		return LicenseClaims{}, false, err
	}
	raw := data[licenseSecretKey]
	if path == "" {
		if len(raw) == 0 {
			return LicenseClaims{}, false, nil
		}
		claims, err = licenseClaims(raw)
		return claims, err == nil, err
	}

	file, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && len(raw) > 0 {
			claims, err = licenseClaims(raw)
			return claims, err == nil, err
		}
		return LicenseClaims{}, false, fmt.Errorf("read the licence file: %w", err)
	}
	claims, err = licenseClaims(file)
	if err != nil {
		return LicenseClaims{}, false, err
	}
	if len(raw) == 0 {
		return claims, true, nil
	}

	installed, err := licenseClaims(raw)
	if err != nil {
		return LicenseClaims{}, false, fmt.Errorf("read the licence in Secret %s: %w", secret, err)
	}
	if claims.InstallID != installed.InstallID || olderLicense(claims, installed) {
		return installed, true, nil
	}
	return claims, true, nil
}

func licenseClaims(raw []byte) (LicenseClaims, error) {
	bundle, err := parseLicenseBundle(raw)
	if err != nil {
		return LicenseClaims{}, err
	}
	return bundle.claims()
}

// licenseSecretName returns the name of the licence Secret of the release.
func licenseSecretName(ctx context.Context, k *kube, files []string) (string, error) {
	if secret, ok := valuesSetting(files, licenseSecretPath); ok && secret != "" {
		return secret, nil
	}
	state, err := readSetupState(ctx, k)
	if err != nil {
		return "", err
	}
	if state != nil && len(state.values) > 0 {
		var stored map[string]any
		if err := yaml.Unmarshal(state.values, &stored); err != nil {
			return "", fmt.Errorf("decode %s of Secret %s: %w", setupValuesKey, setupSecretName(k.release), err)
		}
		if secret, ok := lookupValue(stored, licenseSecretPath); ok && secret != "" {
			return secret, nil
		}
	}
	installed, _, err := installedValues(ctx, k)
	if err != nil {
		return "", err
	}
	return firstNonEmpty(installed.License.ExistingSecret, name(k.release, "license")), nil
}

// addLicenseValues gives o the values file with the settings that the
// licence of the release decides. helm reads it after the values files of
// o, so every helm upgrade applies these settings again, whatever values
// files it has. It refuses o.set and the files in checked when they set
// one of these settings to another value. It returns the function that
// removes the file.
func addLicenseValues(ctx context.Context, k *kube, path string, o *releaseOptions, checked []string) (func(), error) {
	none := func() {}
	if o.licenseValues != "" {
		return none, nil
	}
	settings, err := releaseLicenseSettings(ctx, k, path, o.values)
	if err != nil || settings == nil {
		return none, err
	}
	if err := checkLicenseSettings(settings, checked, o.set); err != nil {
		return none, err
	}

	file, cleanup, err := writeLicenseValues(settings)
	if err != nil {
		return none, err
	}
	o.licenseValues = file
	return cleanup, nil
}

// licenseValuesYAML returns the values document of the settings.
func licenseValuesYAML(settings []licenseSetting) ([]byte, error) {
	raw, err := yaml.Marshal(licenseValues(settings))
	if err != nil {
		return nil, fmt.Errorf("encode the licence values: %w", err)
	}
	return raw, nil
}

// writeLicenseValues writes the values document of the settings to a new
// temporary file. It returns the path of the file and the function that
// removes it.
func writeLicenseValues(settings []licenseSetting) (string, func(), error) {
	dir, err := os.MkdirTemp("", "nullify-license-values-")
	if err != nil {
		return "", nil, fmt.Errorf("create the licence values file: %w", err)
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	raw, err := licenseValuesYAML(settings)
	if err != nil {
		cleanup()
		return "", nil, err
	}
	file := filepath.Join(dir, "license-values.yaml")
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("write the licence values file: %w", err)
	}
	return file, cleanup, nil
}

// licenseDrift returns the settings whose value in the computed values of
// the release is not the value that the licence decides.
func licenseDrift(settings []licenseSetting, computed map[string]any) []string {
	var drift []string
	for _, setting := range settings {
		value, _ := lookupValue(computed, setting.path)
		if value != setting.value && (setting.same == nil || !setting.same(value)) {
			drift = append(drift, setting.option())
		}
	}
	return drift
}

func limitedDrift(settings []licenseSetting, drift []string) bool {
	return slices.ContainsFunc(settings, func(s licenseSetting) bool { return s.limitOnly && slices.Contains(drift, s.option()) })
}

// newLicense is a licence that a command installs, and its Secret.
type newLicense struct {
	claims LicenseClaims
	secret string
}

// valuesFile writes the settings that the licence decides, as writeLicenseValues.
func (l newLicense) valuesFile() (string, func(), error) {
	settings, err := licenseSettings(l.claims)
	if err != nil {
		return "", func() {}, err
	}
	file, cleanup, err := writeLicenseValues(append(settings, licenseSetting{path: licenseSecretPath, value: l.secret}))
	if err != nil {
		return "", func() {}, err
	}
	return file, cleanup, nil
}

// releaseLicenseDrift returns the settings that the licence decides and the
// values of the release do not have. A failed or pending revision has the values of a
// helm upgrade that did not finish, so the last deployed revision decides then.
// limited reports a value that the licence does not allow and does not decide.
func (s *settings) releaseLicenseDrift(ctx context.Context, k *kube) (drift []string, limited bool, err error) {
	settings, err := releaseLicenseSettings(ctx, k, s.g.license, nil)
	if err != nil || settings == nil {
		return nil, false, err
	}
	_, computed, err := installedValues(ctx, k)
	if err != nil {
		return nil, false, err
	}
	if drift := licenseDrift(settings, computed); len(drift) > 0 {
		return drift, limitedDrift(settings, drift), nil
	}

	state, _, err := readHelmState(ctx, k)
	if err != nil || state.Info.Status == "deployed" || state.Info.Status == pendingInstall {
		return nil, false, err
	}
	history, err := readHelmHistory(ctx, k)
	if err != nil {
		return nil, false, err
	}
	i := slices.IndexFunc(history, func(r helmRevision) bool { return r.Status == "deployed" })
	if i < 0 {
		drift := licenseDrift(settings, nil)
		return drift, limitedDrift(settings, drift), nil
	}
	if _, computed, err = revisionValues(ctx, k, "--revision", strconv.Itoa(history[i].Revision)); err != nil {
		return nil, false, err
	}
	drift = licenseDrift(settings, computed)
	if newest := history[len(history)-1]; len(drift) > 0 && newest.Chart != history[i].Chart {
		return nil, false, fmt.Errorf("the workloads of release %s can lack the licence settings %s: %w", k.release, strings.Join(drift, ", "), unfinishedChart(k, history[i].Chart, newest.Chart))
	}
	return drift, limitedDrift(settings, drift), nil
}

// reapplyLicenseValues runs after helm rolled the release back to an earlier
// revision, and after license install wrote a new licence. helm rollback
// restores the values of that revision as they were, and a new licence can
// decide other settings. When the values do not have the settings that the
// licence decides, it upgrades the release on its installed chart with its
// values and these settings.
func (s *settings) reapplyLicenseValues(ctx context.Context, cmd *cobra.Command, k *kube) error {
	drift, limited, err := s.releaseLicenseDrift(ctx, k)
	if err != nil || len(drift) == 0 {
		return err
	}
	if limited {
		return errOwnProvidersNeeded
	}
	if err := refuseUnfinishedChart(ctx, k); err != nil {
		return fmt.Errorf("release %s does not have the licence settings %s: %w", k.release, strings.Join(drift, ", "), err)
	}

	fix := fmt.Sprintf("release %s has no finished revision with the licence settings %s", k.release, strings.Join(drift, ", "))
	chart, removeChart, err := s.installedChart(cmd, k)
	if err != nil {
		return fmt.Errorf("%s, and the chart of that revision is not available: %w. Run nullify selfhosted config set with any change, or nullify selfhosted upgrade --apply, to apply them", fix, err)
	}
	defer removeChart()
	o := releaseOptions{chart: chart, timeout: s.timeoutValue()}
	removeValues, err := addLicenseValues(ctx, k, s.g.license, &o, nil)
	if err != nil {
		return err
	}
	defer removeValues()
	values, _, err := installedValues(ctx, k)
	if err != nil {
		return err
	}
	if values.UsesExternalPostgres() {
		if err := checkNoMigrationRunning(ctx, k); err != nil {
			return fmt.Errorf("%s: %w", fix, err)
		}
	}
	secret := firstNonEmpty(values.License.ExistingSecret, name(k.release, "license"))
	if claims, found, claimErr := releaseLicense(ctx, k, "", secret); claimErr == nil && found {
		wantAirgapped := InstallProfileFromLicense(claims).IsAirgapped()
		if !wantAirgapped && values.Advanced.AirGapped {
			o.set = append(o.set, "advanced.airGapped=false")
			if values.Advanced.NetworkPolicy.AllowExternalEgress != nil && !*values.Advanced.NetworkPolicy.AllowExternalEgress {
				o.set = append(o.set, "advanced.networkPolicy.allowExternalEgress=true")
			}
		} else if wantAirgapped && !values.Advanced.AirGapped {
			o.set = append(o.set, "advanced.airGapped=true")
			if values.Advanced.NetworkPolicy.AllowExternalEgress != nil && *values.Advanced.NetworkPolicy.AllowExternalEgress {
				o.set = append(o.set, "advanced.networkPolicy.allowExternalEgress=false")
			}
		}
	}
	if err := s.followLicenseRegion(ctx, k, values, secret, &o); err != nil {
		return fmt.Errorf("%s: %w", fix, err)
	}
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: %s; upgrading it on the same chart to apply them\n", fix)
	args := append(o.upgradeArgs(k.release), chartDescriptionArgs(chart)...)
	if err := k.helmWait(ctx, o.timeout, args...); err != nil {
		return fmt.Errorf("%s: apply them: %w", fix, err)
	}
	return nil
}

// refuseUnfinishedChart fails when the last revision is of a helm upgrade to
// another chart that did not finish. A change on that chart would run its
// migrations and finish the upgrade.
func refuseUnfinishedChart(ctx context.Context, k *kube) error {
	history, err := readHelmHistory(ctx, k)
	if err != nil {
		return err
	}
	if len(history) == 0 {
		return nil
	}
	last := history[len(history)-1]
	i := slices.IndexFunc(history, func(r helmRevision) bool { return r.Status == "deployed" })
	if i < 0 {
		i = slices.IndexFunc(history, func(r helmRevision) bool { return r.Chart != last.Chart })
	}
	if i < 0 || last.Chart == history[i].Chart {
		return nil
	}
	return unfinishedChart(k, history[i].Chart, last.Chart)
}

// unfinishedChart is the error of a helm upgrade from one chart to another that did
// not finish.
func unfinishedChart(k *kube, from, to string) error {
	_, version, _ := strings.Cut(to, "-")
	return fmt.Errorf("%w: the upgrade of release %s from %s to %s stopped. To finish it, run nullify selfhosted upgrade --to %s --apply%s, or the same upgrade command with --chart when the chart is a file. "+
		"Its migrations can have changed the databases, and the earlier release cannot use a newer schema: restore the databases from before that upgrade first when you want to go back instead",
		ErrUnfinishedUpgrade, k.release, from, to, shellWord(version), resumeAsks)
}

// recordReleaseValues stores the values of the release in the setup Secret
// when the Secret holds other ones, so that the two agree. A release without a setup Secret keeps its values in helm only.
func recordReleaseValues(ctx context.Context, k *kube) error {
	state, err := readSetupState(ctx, k)
	if err != nil || state == nil {
		return err
	}
	raw, err := userValues(ctx, k)
	if err != nil {
		return err
	}
	var stored, current map[string]any
	if yaml.Unmarshal(state.values, &stored) == nil && yaml.Unmarshal(raw, &current) == nil && len(diffValues("", stored, current)) == 0 {
		return nil
	}
	state.previous, state.values = state.values, raw
	if err := state.save(ctx, k); err != nil {
		return fmt.Errorf("release %s has the new values, but %w. The next config set --apply records them", k.release, err)
	}
	return nil
}
