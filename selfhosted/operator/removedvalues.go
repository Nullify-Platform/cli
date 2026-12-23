package operator

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// refuseRemovedValues refuses values files that leave out settings of the
// installed release. helm replaces all values of the release with those of
// the files, so a file with one setting would remove the domain, the sign-in
// and the source control settings.
func refuseRemovedValues(ctx context.Context, k *kube, planned *chartValues) error {
	out, err := k.helm(ctx, "get", "values", k.release, "--output", "json")
	if err != nil {
		return fmt.Errorf("read the values of release %s: %w", k.release, err)
	}
	var installed map[string]any
	if err := json.Unmarshal(out, &installed); err != nil {
		return fmt.Errorf("decode the values of release %s: %w", k.release, err)
	}

	removed := removedValues("", installed, planned)
	if len(removed) == 0 {
		return nil
	}
	return fmt.Errorf("%w: the values files leave out settings that release %s has: %s. With -f, the files replace all values of the release. "+
		"To keep the settings, run (umask 077; nullify selfhosted config show --reveal > current-values.yaml), and give that file first: -f current-values.yaml -f <your file>. The file can hold credentials: delete it afterwards. "+
		"To remove them, add --allow-removed-values", ErrInvalidOption, k.release, strings.Join(removed, ", "))
}

// refuseRemovedValuesOfFiles refuses values files that leave out settings of
// the installed release when the chart does not render with the values of
// o. The chart then often stops on a setting that the files left out, such
// as platform, and the refusal tells why. Without the render, the planned
// values are the defaults of the chart, the values files, the licence values
// and the --set values, in the order of helm. A --set key with a list
// index, such as a.b[0], sets all of a.b, and the value null removes a key
// without an index.
func refuseRemovedValuesOfFiles(ctx context.Context, k *kube, o releaseOptions) error {
	files := slices.Clone(o.values)
	if o.licenseValues != "" {
		files = append(files, o.licenseValues)
	}
	config, err := readValuesFiles(files)
	if err != nil {
		return err
	}
	for _, set := range o.set {
		for key, value := range setValues(set) {
			path, _, indexed := strings.Cut(key, "[")
			if value == "null" && !indexed {
				unsetPath(config, path)
				continue
			}
			setPath(config, path, value)
		}
	}

	out, err := k.helm(ctx, append([]string{"show", "values", o.chart.ref}, o.chart.versionArgs()...)...)
	if err != nil {
		return fmt.Errorf("read the default values of chart %s: %w", o.chart.ref, err)
	}
	var defaults map[string]any
	if err := yaml.Unmarshal(out, &defaults); err != nil {
		return fmt.Errorf("decode the default values of chart %s: %w", o.chart.ref, err)
	}
	merged := map[string]any{}
	mergeValues(merged, defaults)
	mergeValues(merged, config)
	return refuseRemovedValues(ctx, k, &chartValues{config: config, merged: merged})
}

// setValues returns the keys and values of one --set value of helm, such as
// a=1,b.c={x,y}: a comma outside braces that no backslash escapes starts the
// next key.
func setValues(set string) map[string]string {
	var parts []string
	depth, start := 0, 0
	for i := 0; i < len(set); i++ {
		switch set[i] {
		case '\\':
			i++
		case '{':
			depth++
		case '}':
			depth--
		case ',':
			if depth == 0 {
				parts = append(parts, set[start:i])
				start = i + 1
			}
		}
	}
	parts = append(parts, set[start:])

	values := map[string]string{}
	for _, part := range parts {
		if key, value, ok := strings.Cut(part, "="); ok && key != "" {
			values[key] = value
		}
	}
	return values
}

// removedValues returns the paths of the settings in installed that the
// planned release neither sets nor has as a default of the chart. The Secret
// of the master user is not one: setup sets it for one install only.
func removedValues(prefix string, installed map[string]any, planned *chartValues) []string {
	var removed []string
	for _, key := range sortedKeys(installed) {
		path := strings.TrimPrefix(prefix+"."+escapeKey(key), ".")
		if nested, ok := installed[key].(map[string]any); ok {
			removed = append(removed, removedValues(path, nested, planned)...)
			continue
		}
		if path == postgresBootstrapValue || (valueTree{planned.config}).has(path) {
			continue
		}
		effective, _ := (valueTree{planned.merged}).get(path)
		if !reflect.DeepEqual(normalize(installed[key]), normalize(effective)) {
			removed = append(removed, path)
		}
	}
	return removed
}
