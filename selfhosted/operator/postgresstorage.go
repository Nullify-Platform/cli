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
func (r *setupRun) postgresStorage(ctx context.Context) (string, error) {
	set := name(r.k.release, "postgresql")
	out, err := r.k.kubectlIn(ctx, "get", "statefulset", set, "--ignore-not-found", "-o", "json")
	if err != nil {
		if r.releaseExists {
			return "", fmt.Errorf("read the size of the database volume of StatefulSet %s: %w", set, err)
		}
		return newPostgresStorage, nil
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
