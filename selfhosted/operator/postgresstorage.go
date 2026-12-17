package operator

import (
	"context"
	"encoding/json"
	"fmt"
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
