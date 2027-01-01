package operator

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/nullify-platform/cli/selfhosted/region"
	"github.com/nullify-platform/cli/selfhosted/release"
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
	if !s.installProfileFor(claims).CanCallDistribution() {
		return nil, nil
	}
	if _, set := valuesAt(files, pullCredentialsEnabledPath); set {
		return nil, nil
	}
	images := values.Advanced.Images
	if images.PullCredentials.Enabled || len(images.PullSecrets) > 0 || images.Registry == "" {
		return nil, nil
	}
	host := registryHost(images.Registry)
	m, _, err := s.cachedRelease(values.chartVersion)
	if err != nil {
		if s.chart == "" {
			return nil, fmt.Errorf("read release.json of chart %s: %w", values.chartVersion, err)
		}
		if !isDistributionECRHost(host, registryHost(values.releaseRegistry)) {
			return nil, nil
		}
		m = nil
	} else if !m.ServesFrom(host) {
		return nil, nil
	}
	tokenService, err := s.distributionURL(claims)
	if err != nil {
		return nil, err
	}

	var changed map[string]string
	if m != nil {
		changed, err = regionImages(claims, m, images)
		if err != nil {
			return nil, err
		}
	}
	pull := map[string]any{"pullCredentials": map[string]any{"enabled": true, "tokenServiceURL": tokenService}}
	for key, value := range changed {
		pull[key] = value
	}
	return map[string]any{"advanced": map[string]any{"images": pull}}, nil
}

// isDistributionECRHost reports whether host is an Amazon ECR registry in one
// of the Nullify distribution regions and, when released is set, belongs to the
// same AWS account as the chart's default registry.
func isDistributionECRHost(host, released string) bool {
	match := ecrRegistry.FindStringSubmatch(host)
	if match == nil || match[2] != "amazonaws.com" {
		return false
	}
	inRegion := false
	for _, awsRegion := range registryRegions {
		if match[1] == awsRegion {
			inRegion = true
			break
		}
	}
	if !inRegion {
		return false
	}
	if released != "" && released != host {
		if !ecrRegistry.MatchString(released) {
			return false
		}
		hostAccount, _, _ := strings.Cut(host, ".")
		releasedAccount, _, _ := strings.Cut(released, ".")
		if hostAccount != releasedAccount {
			return false
		}
	}
	return true
}

// registryRegions are the AWS regions of the Nullify registries. A licence gets a login only for the registry of
// its region.
var registryRegions = map[region.Region]string{region.AU: "ap-southeast-2", region.EU: "eu-central-1", region.US: "us-east-1"}

// regionImages returns advanced.images.registry and advanced.images.mirror for the registry of the licence region,
// or nil when images has them or does not come from a registry of Nullify. The digests of the release are the same
// in every region. It refuses a release that is not in the registry of the region.
func regionImages(claims LicenseClaims, m *release.Manifest, images chartImages) (map[string]string, error) {
	host := registryHost(images.Registry)
	match := ecrRegistry.FindStringSubmatch(host)
	endpoints, err := claims.Endpoints()
	if match == nil || err != nil || !m.ServesFrom(host) {
		return nil, nil //nolint:nilerr // a licence without a region has the registry of the release
	}
	want, ok := registryRegions[endpoints.Region]
	if !ok || want == match[1] {
		return nil, nil
	}

	moved := strings.Replace(host, "."+match[1]+".", "."+want+".", 1)
	if !m.ServesFrom(moved) {
		return nil, fmt.Errorf("%w: the licence region is %s, and release %s is not in %s", release.ErrOtherRegistry, endpoints.Region, m.Version, moved)
	}
	changed := map[string]string{"registry": moved + strings.TrimPrefix(images.Registry, host)}
	if mirror := registryHost(images.Mirror); m.ServesFrom(mirror) {
		changed["mirror"] = moved + strings.TrimPrefix(images.Mirror, mirror)
	}
	return changed, nil
}

// followLicenseRegion makes o pull the images from the registry of the licence region, when a licence of another
// region replaced the one of the installed values. It writes the image pull Secrets for that registry first,
// because the Pods that helm starts need them.
func (s *settings) followLicenseRegion(ctx context.Context, k *kube, values *chartValues, secret string, o *releaseOptions) error {
	if !values.Advanced.Images.PullCredentials.Enabled || !ecrRegistry.MatchString(registryHost(values.Advanced.Images.Registry)) || s.chart != "" {
		return nil
	}
	claims, found, err := releaseLicense(ctx, k, s.g.license, secret)
	if err != nil || !found {
		return err
	}
	m, _, err := s.cachedRelease(values.facts.Version)
	if err != nil {
		return fmt.Errorf("read release.json of %s, which names the registry of each region: %w", values.facts.Version, err)
	}
	changed, err := regionImages(claims, m, values.Advanced.Images)
	if err != nil || changed == nil {
		return err
	}

	service, err := s.distributionFor(claims, nil)
	if err != nil {
		return err
	}
	changed["pullCredentials.tokenServiceURL"] = service.url
	moved := *values
	moved.Advanced.Images.Registry, moved.Advanced.Images.PullCredentials.TokenServiceURL = changed["registry"], service.url
	if err := s.refreshPullSecrets(ctx, k, &moved); err != nil {
		return fmt.Errorf("get the registry login of the licence region: %w", err)
	}
	for _, key := range slices.Sorted(maps.Keys(changed)) {
		o.set = append(o.set, "advanced.images."+key+"="+changed[key])
	}
	return nil
}

// thirdPartyMirror is advanced.images.mirror for the third-party images that images mirror copied to registry.
func thirdPartyMirror(registry string) string {
	return registry + "/nullify/third-party"
}

// checkImageMirror fails when the Nullify images come from a registry of the customer and the third-party images
// still come from the registry of the release, which refuses a pull without a login.
func checkImageMirror(values *chartValues, r *report) {
	images := values.Advanced.Images
	released := registryHost(values.releaseRegistry)
	if released == "" || registryHost(images.Registry) == released || registryHost(images.Mirror) != released || images.PullCredentials.Enabled {
		return
	}
	r.add(checkResult{check: "third-party images", status: statusFail,
		detail: fmt.Sprintf("the Nullify images come from %s, but the third-party images come from %s, which needs the pull credentials of the licence", registryHost(images.Registry), released),
		fix:    "set advanced.images.mirror: " + thirdPartyMirror(images.Registry) + ", where nullify selfhosted images mirror puts them"})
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
