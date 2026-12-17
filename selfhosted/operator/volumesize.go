package operator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// volumeSizeSet is a StatefulSet with the size of each of its volume claim
// templates.
type volumeSizeSet struct {
	Kind     string `json:"kind" yaml:"kind"`
	Metadata struct {
		Name string `json:"name" yaml:"name"`
	} `json:"metadata" yaml:"metadata"`
	Spec struct {
		VolumeClaimTemplates []volumeClaim `json:"volumeClaimTemplates" yaml:"volumeClaimTemplates"`
	} `json:"spec" yaml:"spec"`
}

// volumeClaim is the part of a volume claim, or of its template, that decides
// whether it can grow.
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

// volumeSizeChange is a volume claim template whose size the upgrade would
// change.
type volumeSizeChange struct {
	statefulSet, template, installed, planned string
	smaller                                   bool
}

// checkVolumeSizes refuses an upgrade that changes the size of a volume of an
// installed StatefulSet: Kubernetes refuses that change, so helm upgrade
// would fail after the workloads stopped. For a larger size, the error prints
// the steps that grow the volume. A StatefulSet that the operator deleted in
// these steps is not in the cluster, so it passes and helm makes it again.
func checkVolumeSizes(ctx context.Context, k *kube, planned *chartValues) error {
	next, err := plannedVolumeSizes(planned.manifest)
	if err != nil || len(next) == 0 {
		return err
	}
	var installed struct {
		Items []volumeSizeSet `json:"items"`
	}
	if err := k.getJSON(ctx, &installed, "statefulset", "--selector", releaseSelector(k.release)); err != nil {
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: cannot read the StatefulSets of release %s, so the upgrade does not check the size of their volumes: %v\n", k.release, err)
		return nil
	}
	changes, err := volumeSizeChanges(installed.Items, next)
	if err != nil || len(changes) == 0 {
		return err
	}

	var smaller []string
	for _, change := range changes {
		if change.smaller {
			smaller = append(smaller, fmt.Sprintf("StatefulSet %s volume %s: %s, the values make %s", change.statefulSet, change.template, change.installed, change.planned))
		}
	}
	if len(smaller) > 0 {
		return fmt.Errorf("%w: a volume cannot become smaller (%s). Set the installed size, or a larger one, in the values", ErrInvalidOption, strings.Join(smaller, "; "))
	}
	return growVolumes(ctx, k, changes)
}

func plannedVolumeSizes(manifest string) ([]volumeSizeSet, error) {
	var sets []volumeSizeSet
	decoder := yaml.NewDecoder(strings.NewReader(manifest))
	for {
		var object volumeSizeSet
		err := decoder.Decode(&object)
		if errors.Is(err, io.EOF) {
			return sets, nil
		}
		if err != nil {
			return nil, fmt.Errorf("decode rendered manifest: %w", err)
		}
		if object.Kind == "StatefulSet" && len(object.Spec.VolumeClaimTemplates) > 0 {
			sets = append(sets, object)
		}
	}
}

func volumeSizeChanges(installed, planned []volumeSizeSet) ([]volumeSizeChange, error) {
	var changes []volumeSizeChange
	for _, set := range planned {
		i := slices.IndexFunc(installed, func(s volumeSizeSet) bool { return s.Metadata.Name == set.Metadata.Name })
		if i < 0 {
			continue
		}
		for _, template := range set.Spec.VolumeClaimTemplates {
			j := slices.IndexFunc(installed[i].Spec.VolumeClaimTemplates, func(c volumeClaim) bool { return c.Metadata.Name == template.Metadata.Name })
			if j < 0 || template.size() == "" {
				continue
			}
			have := installed[i].Spec.VolumeClaimTemplates[j].size()
			haveBytes, err := parseMemory(have)
			if err != nil {
				return nil, fmt.Errorf("size of volume %s of StatefulSet %s: %w", template.Metadata.Name, set.Metadata.Name, err)
			}
			wantBytes, err := parseMemory(template.size())
			if err != nil {
				return nil, fmt.Errorf("%w: size of volume %s of StatefulSet %s: %w", ErrInvalidOption, template.Metadata.Name, set.Metadata.Name, err)
			}
			if wantBytes != haveBytes {
				changes = append(changes, volumeSizeChange{statefulSet: set.Metadata.Name, template: template.Metadata.Name,
					installed: have, planned: template.size(), smaller: wantBytes < haveBytes})
			}
		}
	}
	return changes, nil
}

// growVolumes returns the error that prints the steps to grow the volumes of
// changes.
func growVolumes(ctx context.Context, k *kube, changes []volumeSizeChange) error {
	var claims struct {
		Items []volumeClaim `json:"items"`
	}
	if err := k.getJSON(ctx, &claims, "persistentvolumeclaims"); err != nil {
		return fmt.Errorf("read the volume claims: %w", err)
	}

	kubectl := "kubectl --namespace " + k.namespace
	if k.context != "" {
		kubectl = "kubectl --context " + k.context + " --namespace " + k.namespace
	}

	var grow, sets, fixed []string
	for _, change := range changes {
		for _, claim := range claims.Items {
			if !claimOf(claim.Metadata.Name, change) {
				continue
			}
			expands, err := classExpands(ctx, k, claim.Spec.StorageClassName)
			if err != nil {
				return err
			}
			if !expands {
				fixed = append(fixed, fmt.Sprintf("%s (StorageClass %s)", claim.Metadata.Name, firstNonEmpty(claim.Spec.StorageClassName, "none")))
				continue
			}
			grow = append(grow, fmt.Sprintf(`%s patch pvc %s --type merge --patch '{"spec":{"resources":{"requests":{"storage":"%s"}}}}'`,
				kubectl, claim.Metadata.Name, change.planned))
		}
		if !slices.Contains(sets, change.statefulSet) {
			sets = append(sets, change.statefulSet)
		}
	}
	if len(fixed) > 0 {
		return fmt.Errorf("%w: the values make volumes larger that cannot grow, because their StorageClass does not set allowVolumeExpansion: %s. "+
			"Keep the installed size in the values. Or take a backup, uninstall the release with its volumes, and restore the backup with the new size", ErrInvalidOption, strings.Join(fixed, ", "))
	}

	steps := append(grow,
		kubectl+" get pvc   (wait until CAPACITY shows the new size)",
		fmt.Sprintf("%s delete statefulset %s --cascade=orphan   (its Pods and volumes stay)", kubectl, strings.Join(sets, " ")),
		"this command again, with --apply: it makes the StatefulSet again with the new size")
	for i := range steps {
		steps[i] = fmt.Sprintf("  %d. %s", i+1, steps[i])
	}
	return fmt.Errorf("%w: Kubernetes does not change the volume size of an installed StatefulSet. Nothing changed. To make the volumes larger, run:\n%s", ErrInvalidOption, strings.Join(steps, "\n"))
}

// claimOf reports whether name is the volume claim of a Pod of the
// StatefulSet of change: <template>-<StatefulSet>-<ordinal>.
func claimOf(name string, change volumeSizeChange) bool {
	ordinal, ok := strings.CutPrefix(name, change.template+"-"+change.statefulSet+"-")
	return ok && ordinal != "" && strings.Trim(ordinal, "0123456789") == ""
}

func classExpands(ctx context.Context, k *kube, class string) (bool, error) {
	if class == "" {
		return false, nil
	}
	out, err := k.kubectl(ctx, "get", "storageclass", class, "--output=jsonpath={.allowVolumeExpansion}")
	if err != nil {
		return false, fmt.Errorf("read StorageClass %s: %w", class, err)
	}
	return strings.TrimSpace(string(out)) == "true", nil
}
