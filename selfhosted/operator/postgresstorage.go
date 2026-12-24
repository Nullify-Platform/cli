package operator

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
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

// bundledPostgresDown reports whether the bundled PostgreSQL of the release has
// no ready Pod. A release with another database has no such StatefulSet.
func bundledPostgresDown(ctx context.Context, k *kube) (bool, error) {
	set := name(k.release, "postgresql")
	out, err := k.kubectlIn(ctx, "get", "statefulset", set, "--ignore-not-found", "-o", "json")
	if err != nil {
		return false, fmt.Errorf("read StatefulSet %s: %w", set, err)
	}
	if strings.TrimSpace(string(out)) == "" {
		return false, nil
	}

	var installed rolloutItem
	if err := json.Unmarshal(out, &installed); err != nil {
		return false, fmt.Errorf("decode StatefulSet %s: %w", set, err)
	}
	return installed.Status.ReadyReplicas == 0, nil
}

// postgresChange is a configuration change that gives the bundled PostgreSQL
// new settings.
type postgresChange struct {
	// repairs is true when the database had no ready Pod at one time before the
	// change, so that the earlier settings can be what stopped it.
	repairs bool
}

// newPostgresChange returns nil when diff keeps the settings of the bundled
// PostgreSQL. It warns when that database is not ready.
func newPostgresChange(ctx context.Context, k *kube, diff ConfigDiff) (*postgresChange, error) {
	set := name(k.release, "postgresql")
	if !slices.Contains(diff.Changed, "StatefulSet/"+k.namespace+"/"+set) {
		return nil, nil
	}
	change := &postgresChange{}
	if err := change.read(ctx, k); err != nil || !change.repairs {
		return change, err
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

// keepsRevision reports whether a failed change stays: it repaired the database
// and helm deployed it as a revision after last. A rollback would give the
// database the settings that stopped it.
func (c *postgresChange) keepsRevision(ctx context.Context, k *kube, last int) (bool, error) {
	if c == nil || !c.repairs {
		return false, nil
	}
	state, _, err := readHelmState(ctx, k)
	if err != nil {
		return false, err
	}
	return state.Version > last && state.Info.Status == "deployed", nil
}

// sameMigrations reports whether target has the migrations of the installed
// release: the schema-runner image contains them. The migration key also changes
// with the settings of the migration Pod.
func sameMigrations(installed, target *chartValues) bool {
	image := target.facts.SchemaRunnerImage
	return installed != nil && image != "" && installed.facts.SchemaRunnerImage == image && installed.facts.Version == target.facts.Version
}
