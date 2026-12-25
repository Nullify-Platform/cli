package operator

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
)

// storageClassValue is the chart value that names the StorageClass of the
// volumes of the release.
const storageClassValue = "advanced.storageClassName"

// volumeStatefulSet is a StatefulSet with its volume claim templates.
type volumeStatefulSet struct {
	Kind     string `json:"kind" yaml:"kind"`
	Metadata struct {
		Name string `json:"name" yaml:"name"`
	} `json:"metadata" yaml:"metadata"`
	Spec struct {
		VolumeClaimTemplates []volumeClaim `json:"volumeClaimTemplates" yaml:"volumeClaimTemplates"`
	} `json:"spec" yaml:"spec"`
}

// volumeClaim is a volume claim, or its template. A claim that names no
// StorageClass has an empty one.
type volumeClaim struct {
	Metadata struct {
		Name string `json:"name" yaml:"name"`
	} `json:"metadata" yaml:"metadata"`
	Spec struct {
		StorageClassName string `json:"storageClassName" yaml:"storageClassName"`
		Resources        struct {
			Requests struct {
				Storage string `json:"storage" yaml:"storage"`
			} `json:"requests" yaml:"requests"`
		} `json:"resources" yaml:"resources"`
	} `json:"spec" yaml:"spec"`
}

func (c volumeClaim) size() string { return c.Spec.Resources.Requests.Storage }

// renderedStatefulSets returns the StatefulSets with volumes of a rendered
// manifest.
func renderedStatefulSets(manifest string) ([]volumeStatefulSet, error) {
	sets, err := decodeManifest[volumeStatefulSet](manifest)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(sets, func(s volumeStatefulSet) bool {
		return s.Kind != "StatefulSet" || len(s.Spec.VolumeClaimTemplates) == 0
	}), nil
}

// installedStatefulSets returns the StatefulSets of the release in the
// cluster.
func installedStatefulSets(ctx context.Context, k *kube) ([]volumeStatefulSet, error) {
	var list struct {
		Items []volumeStatefulSet `json:"items"`
	}
	err := k.getJSON(ctx, &list, "statefulset", "--selector", releaseSelector(k.release))
	return list.Items, err
}

// claimPair is a volume claim template of an installed StatefulSet and the
// planned one with the same names.
type claimPair struct {
	statefulSet        string
	installed, planned volumeClaim
}

// claimPairs returns the volume claim templates that are both installed and
// planned, by StatefulSet and template name.
func claimPairs(installed, planned []volumeStatefulSet) []claimPair {
	var pairs []claimPair
	for _, set := range planned {
		i := slices.IndexFunc(installed, func(s volumeStatefulSet) bool { return s.Metadata.Name == set.Metadata.Name })
		if i < 0 {
			continue
		}
		for _, template := range set.Spec.VolumeClaimTemplates {
			j := slices.IndexFunc(installed[i].Spec.VolumeClaimTemplates, func(c volumeClaim) bool { return c.Metadata.Name == template.Metadata.Name })
			if j >= 0 {
				pairs = append(pairs, claimPair{statefulSet: set.Metadata.Name, installed: installed[i].Spec.VolumeClaimTemplates[j], planned: template})
			}
		}
	}
	slices.SortStableFunc(pairs, func(a, b claimPair) int {
		return cmp.Or(strings.Compare(a.statefulSet, b.statefulSet), strings.Compare(a.planned.Metadata.Name, b.planned.Metadata.Name))
	})
	return pairs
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
func storageClassChanges(installed, planned []volumeStatefulSet) []storageClassChange {
	var changes []storageClassChange
	for _, pair := range claimPairs(installed, planned) {
		have, want := pair.installed.Spec.StorageClassName, pair.planned.Spec.StorageClassName
		if have != want {
			changes = append(changes, storageClassChange{statefulSet: pair.statefulSet, template: pair.planned.Metadata.Name, installed: have, planned: want})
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
	if len(next) == 0 {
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

func joinChanges(changes []storageClassChange) string {
	text := make([]string, len(changes))
	for i, change := range changes {
		text[i] = change.String()
	}
	return strings.Join(text, "; ")
}
