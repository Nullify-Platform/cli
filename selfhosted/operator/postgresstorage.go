package operator

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	ggcrname "github.com/google/go-containerregistry/pkg/name"
)

// newPostgresStorage is the size of the database volume that setup gives to a
// new database in the release. The default of the chart is too small for the
// vulnerability data.
const newPostgresStorage = "50Gi"

// postgresStorage returns the size of the volume of the database in the
// release. A database that exists keeps its size, because Kubernetes refuses a
// change to the volume claim templates of a StatefulSet.
func (k *kube) postgresStorage(ctx context.Context) (string, error) {
	set := name(k.release, "postgresql")
	out, err := k.kubectlIn(ctx, "get", "statefulset", set, "--ignore-not-found", "-o", "json")
	if err != nil {
		return "", fmt.Errorf("read the size of the database volume of StatefulSet %s: %w", set, err)
	}
	if strings.TrimSpace(string(out)) == "" {
		return newPostgresStorage, nil
	}

	var installed struct {
		Spec struct {
			VolumeClaimTemplates []struct {
				Spec struct {
					Resources struct {
						Requests map[string]string `json:"requests"`
					} `json:"resources"`
				} `json:"spec"`
			} `json:"volumeClaimTemplates"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(out, &installed); err != nil {
		return "", fmt.Errorf("decode StatefulSet %s: %w", set, err)
	}
	for _, template := range installed.Spec.VolumeClaimTemplates {
		if size := template.Spec.Resources.Requests["storage"]; size != "" {
			return size, nil
		}
	}
	return "", nil
}

// sizePostgres sets the size of the database volume for a values file. The
// size is a guess when k is nil or the cluster does not answer, because a
// database can exist.
func (a *answers) sizePostgres(ctx context.Context, k *kube) {
	a.postgresStorage, a.postgresStorageGuess = newPostgresStorage, true
	if k == nil {
		return
	}
	if size, err := k.postgresStorage(ctx); err == nil {
		a.postgresStorage, a.postgresStorageGuess = size, false
	}
}

// postgresSizeNote is the line for a values file whose database size was not
// checked against a cluster.
const postgresSizeNote = "postgresql.internal.storage is " + newPostgresStorage + ", the size for a new install. On an existing install, set the size that its database volume has: Kubernetes refuses a change."

// bundledPostgres returns the StatefulSet of the bundled PostgreSQL. It is nil
// for a release with another database.
func bundledPostgres(ctx context.Context, k *kube) (*rolloutItem, error) {
	set := name(k.release, "postgresql")
	out, err := k.kubectlIn(ctx, "get", "statefulset", set, "--ignore-not-found", "-o", "json")
	if err != nil {
		return nil, fmt.Errorf("read StatefulSet %s: %w", set, err)
	}
	if strings.TrimSpace(string(out)) == "" {
		return nil, nil
	}

	var installed rolloutItem
	if err := json.Unmarshal(out, &installed); err != nil {
		return nil, fmt.Errorf("decode StatefulSet %s: %w", set, err)
	}
	return &installed, nil
}

// bundledPostgresDown reports whether the bundled PostgreSQL of the release has
// no ready Pod.
func bundledPostgresDown(ctx context.Context, k *kube) (bool, error) {
	set, err := bundledPostgres(ctx, k)
	return set != nil && set.Status.ReadyReplicas == 0, err
}

// postgresChange is a configuration change that gives the bundled PostgreSQL
// new settings.
type postgresChange struct {
	// repairs is true when the database had no ready Pod at one time before the
	// change, so that the earlier settings can be what stopped it.
	repairs bool
	// generation is the generation of the StatefulSet before the change.
	generation int64
	// again is true for the values of a revision that helm did not complete.
	again bool
}

// newPostgresChange returns nil when diff keeps the settings of the bundled
// PostgreSQL. It warns when that database is not ready. again is true for the
// values of a revision that helm did not complete: they can be a repair too.
func newPostgresChange(ctx context.Context, k *kube, diff ConfigDiff, again bool) (*postgresChange, error) {
	set := name(k.release, "postgresql")
	if !again && !slices.Contains(diff.Changed, "StatefulSet/"+k.namespace+"/"+set) {
		return nil, nil
	}
	before, err := bundledPostgres(ctx, k)
	if err != nil {
		return nil, err
	}
	if before == nil {
		return &postgresChange{}, nil
	}
	change := &postgresChange{repairs: before.Status.ReadyReplicas == 0, generation: before.Metadata.Generation, again: again}
	if !change.repairs {
		return change, nil
	}
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: warning: PostgreSQL (statefulset/%s) is not ready, and this change gives it new settings. "+
		"No backup of the databases can be made before the change. The data stays on the volume of the database. "+
		"If its Pod does not become ready after the change, it keeps the earlier settings: run %s\n", set, k.kubectlHint("delete pod "+set+"-0"))
	return change, nil
}

// read records that the database has no ready Pod now. A database that restarts
// again and again is ready at times, so an earlier answer stays.
func (c *postgresChange) read(ctx context.Context, k *kube) error {
	if c.repairs {
		return nil
	}
	down, err := bundledPostgresDown(ctx, k)
	c.repairs = down
	return err
}

// stopped reports whether the change is a repair of the database.
func (c *postgresChange) stopped() bool { return c != nil && c.repairs }

// keptSettings reports whether the new settings of a failed repair stay. A
// rollback to last would give the database the settings that stopped it, so they
// stay when helm made a newer revision and deployed it or changed the
// StatefulSet, whatever failed after that, and when the CLI cannot read that.
func (c *postgresChange) keptSettings(ctx context.Context, k *kube, last int) (bool, error) {
	if !c.stopped() {
		return false, nil
	}
	state, _, err := readHelmState(ctx, k)
	if err != nil {
		return true, err
	}
	if state.Version <= last || state.Info.Status == "deployed" {
		return state.Version > last, nil
	}
	now, err := bundledPostgres(ctx, k)
	if err != nil {
		return true, err
	}
	return now == nil || now.Metadata.Generation != c.generation, nil
}

// keptError says which settings the release has after a failed repair, and what
// to do. last is the revision before the change. stateErr is set when the CLI
// could not read whether the database has the new settings.
func (c *postgresChange) keptError(k *kube, last int, runErr, stateErr error) error {
	kept := fmt.Sprintf("Release %s keeps the new values", k.release)
	if stateErr != nil {
		kept = fmt.Sprintf("Release %s can have the new values: the CLI could not read it (%v), so it did not roll back", k.release, stateErr)
	}
	earlier := ""
	if !c.again {
		earlier = fmt.Sprintf("Revision %d has the earlier values. ", last)
	}
	return fmt.Errorf("%w. %s, because PostgreSQL had no ready Pod before the change. %s"+
		"If helm did not complete the change, run the same command again. %s", runErr, kept, earlier, stoppedPostgresSteps(k))
}

// stoppedPostgresSteps names the commands for a bundled PostgreSQL that is not
// ready with the settings of the release.
func stoppedPostgresSteps(k *kube) string {
	return "If the Pod of PostgreSQL still has the earlier settings, run " + k.kubectlHint("delete pod "+name(k.release, "postgresql")+"-0") + ". " +
		"If PostgreSQL does not start with the new settings, give it other ones: nullify selfhosted config set postgresql.internal.<setting>=<value> --apply. " +
		"Then run nullify selfhosted health"
}

// sameMigrations reports whether target has the migrations of the installed
// release: the schema-runner image contains them. The migration key also changes
// with the settings of the migration Pod.
func sameMigrations(installed, target *chartValues) bool {
	return installed != nil && installed.facts.Version == target.facts.Version && sameImage(installed.facts.SchemaRunnerImage, target.facts.SchemaRunnerImage)
}

// sameImage reports whether two references name the same image, also in two
// registries: the same digest, or the same repository path and tag.
func sameImage(a, b string) bool {
	first, firstErr := ggcrname.ParseReference(a)
	second, secondErr := ggcrname.ParseReference(b)
	if firstErr != nil || secondErr != nil || first.Identifier() != second.Identifier() {
		return false
	}
	_, digest := first.(ggcrname.Digest)
	return digest || first.Context().RepositoryStr() == second.Context().RepositoryStr()
}
