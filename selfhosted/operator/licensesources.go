package operator

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

const licensedSourcesCheck = "licence source control"

// SCMProviders returns the source code providers that the licence allows the install to connect: github,
// gitlab, bitbucket or azure. An empty list allows every provider.
func (c LicenseClaims) SCMProviders() []string {
	list, _ := c.Limits["scm_providers"].([]any)
	var providers []string
	for _, provider := range list {
		providers = append(providers, fmt.Sprint(provider))
	}
	return providers
}

// admitSource returns nil when the allowed providers of a licence have provider. The error has the words that
// the server uses when it refuses the connection.
func admitSource(allowed []string, provider string) error {
	provider = strings.ToLower(provider)
	if len(allowed) == 0 || slices.Contains(allowed, provider) {
		return nil
	}
	return fmt.Errorf("%w: the licence of this installation does not allow the source code provider %s; it allows %s; ask Nullify to extend the licence",
		ErrLicenseConflict, provider, strings.Join(allowed, ", "))
}

// refusedSources returns one error for each source control system that the values enable and the licence does
// not allow.
func refusedSources(allowed []string, values *chartValues) []error {
	var refused []error
	for _, provider := range enabledSources(values) {
		if err := admitSource(allowed, provider); err != nil {
			refused = append(refused, err)
		}
	}
	return refused
}

// refusedChartSources returns the refusedSources of the chart with the values files and the --set values. It
// needs no cluster. It does not read a list of --set, such as advanced.tenants[0].provider=GitLab.
func (s *settings) refusedChartSources(ctx context.Context, allowed, set []string) ([]error, error) {
	if len(allowed) == 0 {
		return nil, nil
	}
	chart, err := s.chartWithoutCluster()
	if err != nil {
		return nil, err
	}
	out, err := capture(ctx, nil, "helm show values", "helm", append([]string{"show", "values", chart.ref}, chart.versionArgs()...)...)
	if err != nil {
		return nil, fmt.Errorf("read the default values of chart %s: %w", chart.ref, err)
	}
	merged := map[string]any{}
	if err := yaml.Unmarshal(out, &merged); err != nil {
		return nil, fmt.Errorf("decode the default values of chart %s: %w", chart.ref, err)
	}

	config, err := readValuesFiles(s.values)
	if err != nil {
		return nil, err
	}
	mergeValues(merged, config)
	for _, assignments := range set {
		for key, text := range setValues(assignments) {
			if strings.Contains(key, "[") || strings.HasPrefix(text, "{") {
				continue
			}
			var value any
			if err := yaml.Unmarshal([]byte(text), &value); err != nil {
				return nil, fmt.Errorf("decode --set %s: %w", key, err)
			}
			setPath(merged, key, value)
		}
	}

	values, err := decodeValues(merged)
	if err != nil {
		return nil, err
	}
	return refusedSources(allowed, values), nil
}

// checkLicensedSources reports the source control systems that the values enable and the licence does not
// allow. A first install fails. An installed release gets a warning: existing connections stop new scans
// and refuse new repositories while stored findings remain, so an upgrade is not blocked.
func checkLicensedSources(ctx context.Context, k *kube, allowed []string, values *chartValues, r *report) {
	refused := refusedSources(allowed, values)
	if len(refused) == 0 {
		return
	}
	record, err := k.installRecord(ctx)
	if err != nil {
		r.fail(licensedSourcesCheck, err.Error())
		return
	}
	for _, refusal := range refused {
		result := refusedSourceResult(refusal)
		if record != recordNone {
			result.status = statusWarn
			result.detail += ". Existing connections stop new scans and refuse new repositories while stored findings remain"
			result.fix = "install the extended licence with " + licenseInstallHint + ", or turn that source control system off in the values"
		}
		r.add(result)
	}
}

func refusedSourceResult(err error) checkResult {
	return checkResult{check: licensedSourcesCheck, status: statusFail, detail: err.Error(),
		fix: "run the same command again with the extended licence file, or with a source control system that the licence allows"}
}
