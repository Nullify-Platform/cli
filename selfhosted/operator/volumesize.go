package operator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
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
	installed, err := installedVolumeSizes(ctx, k)
	if err != nil {
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: cannot read the StatefulSets of release %s, so the upgrade does not check the size of their volumes: %v\n", k.release, err)
		return nil
	}
	changes, err := volumeSizeChanges(installed, next)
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

	var grow, sets, fixed, larger []string
	for _, change := range changes {
		for _, claim := range claims.Items {
			if !claimOf(claim.Metadata.Name, change) {
				continue
			}
			need, err := claimGrowth(claim, change.planned)
			if err != nil {
				return err
			}
			if need < 0 {
				larger = append(larger, fmt.Sprintf("%s has %s, the values make %s", claim.Metadata.Name, claim.size(), change.planned))
			}
			if need <= 0 {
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
			grow = append(grow, k.kubectlHint(fmt.Sprintf(`patch pvc %s --type merge --patch '{"spec":{"resources":{"requests":{"storage":"%s"}}}}'`,
				claim.Metadata.Name, change.planned)))
		}
		if !slices.Contains(sets, change.statefulSet) {
			sets = append(sets, change.statefulSet)
		}
	}
	if len(larger) > 0 {
		return fmt.Errorf("%w: a volume cannot become smaller (%s). Its claim is larger than its StatefulSet says. Set the size of the claim, or a larger one, in the values", ErrInvalidOption, strings.Join(larger, "; "))
	}
	if len(fixed) > 0 {
		return fmt.Errorf("%w: the values make volumes larger that cannot grow, because their StorageClass does not set allowVolumeExpansion: %s. "+
			"Keep the installed size in the values. Or take a backup, uninstall the release with its volumes, and restore the backup with the new size", ErrInvalidOption, strings.Join(fixed, ", "))
	}

	var steps []string
	if len(grow) > 0 {
		steps = append(grow, k.kubectlHint("get pvc")+"   (wait until CAPACITY shows the new size)")
	}
	steps = append(steps,
		k.kubectlHint("delete statefulset "+strings.Join(sets, " ")+" --cascade=orphan")+"   (its Pods and volumes stay)",
		"this command again, with --apply: it makes the StatefulSet again with the new size")
	for i := range steps {
		steps[i] = fmt.Sprintf("  %d. %s", i+1, steps[i])
	}
	return fmt.Errorf("%w: Kubernetes does not change the volume size of an installed StatefulSet. Nothing changed. To make the volumes larger, run:\n%s", ErrInvalidOption, strings.Join(steps, "\n"))
}

// claimGrowth returns the bytes that a claim lacks to the planned size. They
// are negative when the operator grew the claim past it without the values.
func claimGrowth(claim volumeClaim, planned string) (int64, error) {
	have, err := parseMemory(claim.size())
	if err != nil {
		return 0, fmt.Errorf("size of volume claim %s: %w", claim.Metadata.Name, err)
	}
	want, err := parseMemory(planned)
	if err != nil {
		return 0, fmt.Errorf("%w: volume size %s: %w", ErrInvalidOption, planned, err)
	}
	return want - have, nil
}

// helmRollback rolls helm back to revision. Kubernetes refuses to change the
// volume size of a StatefulSet, so a rollback past a change of it would fail:
// helmRollback first deletes such a StatefulSet and leaves its Pods and
// volumes. helm makes it again, and the volumes keep their size.
//
// After an upgrade that did not finish, objects of revision can exist that the
// last revision does not have. Some helm versions refuse to roll back over
// them, but record a failed revision with the objects of the target, and a
// second rollback then works. helm does not delete the objects that only the
// upgrade has in that second one, so helmRollback stops before it while some of
// those that rollback deletes exist.
func helmRollback(ctx context.Context, k *kube, timeout string, revision int) error {
	if err := orphanResizedSets(ctx, k, revision); err != nil {
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: warning: cannot compare the volume sizes with revision %d: %v\n", revision, err)
	}
	before, _, err := readHelmState(ctx, k)
	if err != nil {
		return err
	}
	var added newObjects
	var addedErr error
	if before.Info.Status != "deployed" {
		added, addedErr = readNewObjects(ctx, k, before, revision)
		_, _ = fmt.Fprintln(k.stderr, "nullify selfhosted: helm can refuse the first try with an error such as \"no Role with the name ... found\", because the last upgrade did not finish. Do not stop this command then: it runs the helm rollback again, or prints what to do first")
	}
	args := []string{"rollback", k.release, strconv.Itoa(revision)}
	err = k.helmWait(ctx, timeout, args...)
	if err == nil || ctx.Err() != nil {
		return err
	}
	after, _, stateErr := readHelmState(ctx, k)
	if stateErr != nil || after.Version <= before.Version || after.Info.Status != "failed" || !helmMissedObject.MatchString(after.Info.Description) {
		return err
	}
	if addedErr != nil {
		return fmt.Errorf("%w. The CLI did not run helm rollback again, because it cannot tell which objects of the interrupted upgrade would stay: %w", err, addedErr)
	}
	if names := added.removed(); len(names) > 0 {
		return fmt.Errorf("%w. The upgrade that did not finish made these objects, and helm does not delete them in a second rollback: %s. "+
			"Delete them with kubectl before you run helm rollback again", err, strings.Join(names, ", "))
	}
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: helm refused an object that the interrupted upgrade left (%s); rolling back again\n", after.Info.Description)
	if err := k.helmWait(ctx, timeout, args...); err != nil {
		return err
	}
	if names := added.kept(); len(names) > 0 {
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: note: the interrupted upgrade made these objects, and neither helm nor the CLI deleted them: %s\n", strings.Join(names, ", "))
	}
	return nil
}

// helmMissedObject finds the error of a helm rollback over an object that
// exists and that the last revision does not have.
var helmMissedObject = regexp.MustCompile(`with the name "[^"]+" (not )?found`)

func orphanResizedSets(ctx context.Context, k *kube, revision int) error {
	manifest, err := k.helm(ctx, "get", "manifest", k.release, "--revision", strconv.Itoa(revision))
	if err != nil {
		return err
	}
	target, err := plannedVolumeSizes(string(manifest))
	if err != nil || len(target) == 0 {
		return err
	}
	installed, err := installedVolumeSizes(ctx, k)
	if err != nil {
		return err
	}
	changes, err := volumeSizeChanges(installed, target)
	if err != nil {
		return err
	}

	var sets []string
	for _, change := range changes {
		if slices.Contains(sets, change.statefulSet) {
			continue
		}
		sets = append(sets, change.statefulSet)
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: revision %d has another volume size for StatefulSet %s; deleting the StatefulSet and keeping its Pods and volumes, so that helm makes it again\n", revision, change.statefulSet)
		if _, err := k.kubectlIn(ctx, "delete", "statefulset", change.statefulSet, "--cascade=orphan"); err != nil {
			return err
		}
	}
	return nil
}

func installedVolumeSizes(ctx context.Context, k *kube) ([]volumeSizeSet, error) {
	var list struct {
		Items []volumeSizeSet `json:"items"`
	}
	err := k.getJSON(ctx, &list, "statefulset", "--selector", releaseSelector(k.release))
	return list.Items, err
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
