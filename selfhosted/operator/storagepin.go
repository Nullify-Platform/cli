package operator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// storageClassValue is the chart value that names the StorageClass of the
// volumes of the release.
const storageClassValue = "advanced.storageClassName"

// statefulSetClaims holds the StorageClass of each volume claim template of
// a StatefulSet, by template name. A template that names none has an empty
// class.
type statefulSetClaims map[string]string

type statefulSetObject struct {
	Kind     string `json:"kind" yaml:"kind"`
	Metadata struct {
		Name string `json:"name" yaml:"name"`
	} `json:"metadata" yaml:"metadata"`
	Spec struct {
		VolumeClaimTemplates []struct {
			Metadata struct {
				Name string `json:"name" yaml:"name"`
			} `json:"metadata" yaml:"metadata"`
			Spec struct {
				StorageClassName *string `json:"storageClassName" yaml:"storageClassName"`
			} `json:"spec" yaml:"spec"`
		} `json:"volumeClaimTemplates" yaml:"volumeClaimTemplates"`
	} `json:"spec" yaml:"spec"`
}

func (s statefulSetObject) claims() statefulSetClaims {
	claims := statefulSetClaims{}
	for _, template := range s.Spec.VolumeClaimTemplates {
		claims[template.Metadata.Name] = ""
		if template.Spec.StorageClassName != nil {
			claims[template.Metadata.Name] = *template.Spec.StorageClassName
		}
	}
	return claims
}

// renderedStatefulSets returns the volume claim templates of each StatefulSet
// in a rendered manifest, by StatefulSet name.
func renderedStatefulSets(manifest string) (map[string]statefulSetClaims, error) {
	sets := map[string]statefulSetClaims{}
	decoder := yaml.NewDecoder(strings.NewReader(manifest))
	for {
		var object statefulSetObject
		err := decoder.Decode(&object)
		if errors.Is(err, io.EOF) {
			return sets, nil
		}
		if err != nil {
			return nil, fmt.Errorf("decode rendered manifest: %w", err)
		}
		if object.Kind == "StatefulSet" {
			sets[object.Metadata.Name] = object.claims()
		}
	}
}

// installedStatefulSets returns the volume claim templates of each
// StatefulSet of the release in the cluster, by StatefulSet name.
func installedStatefulSets(ctx context.Context, k *kube) (map[string]statefulSetClaims, error) {
	var list struct {
		Items []statefulSetObject `json:"items"`
	}
	if err := k.getJSON(ctx, &list, "statefulset", "--selector", releaseSelector(k.release)); err != nil {
		return nil, err
	}
	sets := map[string]statefulSetClaims{}
	for _, item := range list.Items {
		sets[item.Metadata.Name] = item.claims()
	}
	return sets, nil
}

// storageClassChange is a volume claim template whose StorageClass the
// upgrade would change.
type storageClassChange struct {
	statefulSet, template, installed, planned string
}

func (c storageClassChange) String() string {
	return fmt.Sprintf("StatefulSet %s volume %s: %s, the values make %s", c.statefulSet, c.template, firstNonEmpty(c.installed, "the cluster default"), firstNonEmpty(c.planned, "the cluster default"))
}

// storageClassChanges compares the installed volume claim templates with the
// planned ones. Kubernetes refuses a change to them, so helm upgrade fails.
func storageClassChanges(installed, planned map[string]statefulSetClaims) []storageClassChange {
	var changes []storageClassChange
	for _, set := range sortedKeys(installed) {
		next, ok := planned[set]
		if !ok {
			continue
		}
		for _, template := range sortedKeys(installed[set]) {
			class := installed[set][template]
			if plannedClass, ok := next[template]; ok && plannedClass != class {
				changes = append(changes, storageClassChange{statefulSet: set, template: template, installed: class, planned: plannedClass})
			}
		}
	}
	return changes
}

// pinStorageClass keeps the StorageClass of the installed volumes when the
// new chart would change it and the values do not name one. A new chart can
// change the class of a platform preset (for example gp2 to gp3 on eks), and
// helm upgrade then fails, because Kubernetes does not change the volume
// claim templates of a StatefulSet. It returns the class that it pins, or
// an empty string.
func pinStorageClass(ctx context.Context, k *kube, o *releaseOptions, planned *chartValues) (string, error) {
	if planned.Advanced.StorageClassName != "" {
		return "", nil
	}
	next, err := renderedStatefulSets(planned.manifest)
	if err != nil {
		return "", err
	}
	if !anyClaims(next) {
		return "", nil
	}
	installed, err := installedStatefulSets(ctx, k)
	if err != nil {
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: cannot read the StatefulSets of release %s, so the upgrade does not check their StorageClass: %v\n", k.release, err)
		return "", nil
	}
	changes := storageClassChanges(installed, next)
	if len(changes) == 0 {
		return "", nil
	}

	var classes []string
	for _, change := range changes {
		if !slices.Contains(classes, change.installed) {
			classes = append(classes, change.installed)
		}
	}
	sort.Strings(classes)
	if len(classes) > 1 || classes[0] == "" {
		fix, err := volumeCommands(ctx, k, changes)
		if err != nil {
			return "", err
		}
		return "", fmt.Errorf("%w: the upgrade changes the StorageClass of volumes, which Kubernetes refuses: %s. Set the StorageClass of each volume in the values to the installed one, or %s",
			ErrInvalidOption, joinChanges(changes), fix)
	}

	o.set = append(o.set, storageClassValue+"="+classes[0])
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: keeps %s=%s: the new chart changes the StorageClass of the installed volumes (%s), and Kubernetes does not change it on a StatefulSet. To move to another class, back up, uninstall and install again\n",
		storageClassValue, classes[0], joinChanges(changes))
	return classes[0], nil
}

func anyClaims(sets map[string]statefulSetClaims) bool {
	for _, claims := range sets {
		if len(claims) > 0 {
			return true
		}
	}
	return false
}

func joinChanges(changes []storageClassChange) string {
	text := make([]string, len(changes))
	for i, change := range changes {
		text[i] = change.String()
	}
	return strings.Join(text, "; ")
}
