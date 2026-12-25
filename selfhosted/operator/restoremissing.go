package operator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
)

// missingObject is a Secret or ConfigMap that the values of a backup name, and
// that neither the backup nor the namespace has.
type missingObject struct {
	Option string `json:"option"`
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	// Fix is how to make it.
	Fix string `json:"fix"`
}

// missingForRestore lists the objects that the person who restores must make
// first, because a Pod of the release does not start without them. A backup
// leaves out the Secrets that somebody else than the CLI made. The CLI makes its
// own Secrets, and a release without a licence Secret starts.
func missingForRestore(ctx context.Context, k *kube, values *chartValues, saved []savedSecret) ([]missingObject, error) {
	made := map[string]bool{}
	for _, secret := range saved {
		made[secret.Metadata.Name] = true
	}
	for _, plan := range secretPlans(values, k.release, k.namespace) {
		made[plan.name] = made[plan.name] || plan.owned
	}

	var missing []missingObject
	add := func(kind string, references map[string]string) error {
		for _, option := range sortedKeys(references) {
			object := references[option]
			if object == "" || option == "license.existingSecret" || kind == "secret" && made[object] {
				continue
			}
			found := &report{out: io.Discard}
			if exists(ctx, k, found, option, kind, object, true) {
				continue
			}
			result := found.results[0]
			if result.fix == "" {
				return fmt.Errorf("%w: read %s %s of %s: %s. Nothing changed", ErrCommand, kind, object, option, result.detail)
			}
			missing = append(missing, missingObject{Option: option, Kind: kind, Name: object, Fix: result.fix})
		}
		return nil
	}
	err := errors.Join(add("secret", values.referencedSecrets()), add("configmap", values.referencedConfigMaps()))
	return missing, err
}

// describeMissing says what to make before a restore.
func describeMissing(k *kube, missing []missingObject) string {
	lines := []string{fmt.Sprintf("The values of the backup name objects that are not in namespace %s and not in the backup. Make them first:", k.namespace)}
	for _, object := range missing {
		lines = append(lines, fmt.Sprintf("  - %s %s (%s): %s", object.Kind, object.Name, object.Option, object.Fix))
	}
	return strings.Join(lines, "\n")
}

// refuseMissing fails when an object of missingForRestore does not exist.
func refuseMissing(ctx context.Context, k *kube, values *chartValues, saved []savedSecret) error {
	missing, err := missingForRestore(ctx, k, values, saved)
	if err != nil || len(missing) == 0 {
		return err
	}
	return fmt.Errorf("%w. %s\nNothing changed. Then run the same command again", ErrRestoreNeeds, describeMissing(k, missing))
}
