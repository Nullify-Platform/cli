package operator

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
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
		"To keep the settings, run nullify selfhosted config show > nullify-values.yaml, and give that file first: -f nullify-values.yaml -f <your file>. "+
		"To remove them, add --allow-removed-values", ErrInvalidOption, k.release, strings.Join(removed, ", "))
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
