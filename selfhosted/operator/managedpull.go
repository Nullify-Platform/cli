package operator

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// pullCredentialsEnabledPath is the values key that turns on the pull
// credentials of the Nullify registry.
const pullCredentialsEnabledPath = "advanced.images.pullCredentials.enabled"

const managedPullNote = "Images: the release pulls from the Nullify registry, so this command turns on the pull credentials of the licence (" +
	pullCredentialsEnabledPath + "). To pull another way, set " + pullCredentialsEnabledPath + ": false in a values file. " +
	"The release keeps this setting, but your values file does not have it: upgrade without -f, or give the file of nullify selfhosted config show --reveal first"

// managedPullValues returns the values that turn on the pull credentials of
// the Nullify registry, or nil when the release needs none. A released chart
// pins its images in the Nullify registry, which refuses an anonymous pull.
// Without the image pull Secret that the credentials write, every Pod of the
// release stays in ImagePullBackOff. The values files of the operator keep
// their choice when they set the pull credentials or the pull Secrets, and a
// release that pulls from another registry (a mirror) needs none.
func (s *settings) managedPullValues(claims LicenseClaims, values *chartValues, files map[string]any) (map[string]any, error) {
	if !s.installProfileFor(claims).CanCallDistribution() || !s.signedChart {
		return nil, nil
	}
	if _, set := valuesAt(files, pullCredentialsEnabledPath); set {
		return nil, nil
	}
	images := values.Advanced.Images
	if images.PullCredentials.Enabled || len(images.PullSecrets) > 0 || images.Registry == "" {
		return nil, nil
	}
	m, _, err := s.cachedRelease(values.chartVersion)
	if err != nil {
		return nil, fmt.Errorf("read release.json of chart %s: %w", values.chartVersion, err)
	}
	if registryHost(images.Registry) != registryHost(m.Registries.Distribution) {
		return nil, nil
	}
	tokenService, err := s.distributionURL(claims)
	if err != nil {
		return nil, err
	}
	return map[string]any{"advanced": map[string]any{"images": map[string]any{"pullCredentials": map[string]any{
		"enabled":         true,
		"tokenServiceURL": tokenService,
	}}}}, nil
}

// registryHost returns the host of a registry with an optional path.
func registryHost(registry string) string {
	host, _, _ := strings.Cut(registry, "/")
	return host
}

// writeExtraValues writes values to a private file. It returns the path and a
// function that removes the file.
func writeExtraValues(file string, values map[string]any) (string, func(), error) {
	data, err := yaml.Marshal(values)
	if err != nil {
		return "", nil, fmt.Errorf("encode %s: %w", file, err)
	}
	dir, err := os.MkdirTemp("", "nullify-extra-values-")
	if err != nil {
		return "", nil, fmt.Errorf("create %s: %w", file, err)
	}
	remove := func() { _ = os.RemoveAll(dir) }
	path := filepath.Join(dir, file)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		remove()
		return "", nil, fmt.Errorf("write %s: %w", path, err)
	}
	return path, remove, nil
}

// managedPull turns on the pull credentials of the Nullify registry when the
// release needs them (settings.managedPullValues), and renders the chart again.
func (r *installRun) managedPull(ctx context.Context) error {
	if r.o.managedPullValues == nil {
		return nil
	}
	files, err := readValuesFiles(r.o.values)
	if err != nil {
		return err
	}
	pull, err := r.o.managedPullValues(r.values, files)
	if err != nil || pull == nil {
		return err
	}
	path, remove, err := writeExtraValues("pull-credentials.yaml", pull)
	if err != nil {
		return err
	}
	removeValues := r.cleanup
	r.cleanup = func() { remove(); removeValues() }

	r.o.values = append(slices.Clone(r.o.values), path)
	if r.values, err = plannedRelease(ctx, r.k, r.o, false); err != nil {
		return err
	}
	if r.writesPullSecret() {
		_, _ = fmt.Fprintf(r.k.stderr, "nullify selfhosted: %s\n", managedPullNote)
	}
	return nil
}

// writesPullSecret reports whether install writes the image pull Secret of the
// pull credentials. The Pods of the preflight and of the release need it before
// the release can refresh it.
func (r *installRun) writesPullSecret() bool {
	return r.o.writePullSecrets != nil && r.values.Advanced.Images.PullCredentials.Enabled
}

// previewPullSecret prints the image pull Secrets that install writes. It
// returns their names, and whether the release namespace has none yet. install
// skips a Job namespace that does not exist, and the release writes the Secret
// there later.
func (r *installRun) previewPullSecret(ctx context.Context) ([]string, bool, error) {
	secret, jobs := managedPullSecret(r.k, r.values), r.values.jobsNamespace(r.k.namespace)
	exists, err := secretExists(ctx, r.k, r.k.namespace, secret)
	if err != nil {
		return nil, false, err
	}
	names := []string{secret}

	if jobs != r.k.namespace {
		jobsExist, err := namespaceExists(ctx, r.k, jobs)
		if err != nil {
			return nil, false, err
		}
		if jobsExist {
			names = append(names, jobs+"/"+secret)
		}
	}
	for _, secretName := range names {
		_, _ = fmt.Fprintf(r.k.stdout, "dry run: would write a registry login of the licence to the image pull Secret %s\n", secretName)
	}
	return names, !exists, nil
}
