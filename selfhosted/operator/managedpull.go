package operator

import (
	"fmt"
	"strings"
)

// pullCredentialsEnabledPath is the values key that turns on the pull
// credentials of the Nullify registry.
const pullCredentialsEnabledPath = "advanced.images.pullCredentials.enabled"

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
