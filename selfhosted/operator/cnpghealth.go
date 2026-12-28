package operator

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// cnpgHealthyPhase is the status.phase of a CloudNativePG Cluster whose
// instances all run and replicate.
const cnpgHealthyPhase = "Cluster in healthy state"

// cnpgCluster is the part of a CloudNativePG Cluster that the health check
// reads.
type cnpgCluster struct {
	Metadata struct {
		Name              string    `json:"name"`
		CreationTimestamp time.Time `json:"creationTimestamp"`
	} `json:"metadata"`
	Spec struct {
		Instances int `json:"instances"`
	} `json:"spec"`
	Status struct {
		Phase           string              `json:"phase"`
		ReadyInstances  int                 `json:"readyInstances"`
		CurrentPrimary  string              `json:"currentPrimary"`
		InstancesStatus map[string][]string `json:"instancesStatus"`
		Conditions      []struct {
			Type    string `json:"type"`
			Status  string `json:"status"`
			Message string `json:"message"`
		} `json:"conditions"`
	} `json:"status"`
}

// cnpgClusterResults judges a CloudNativePG Cluster: an instance that is
// not ready fails (a dead replica leaves no standby for a failover), and a
// failed WAL archive warns (no point-in-time recovery past the last WAL).
func cnpgClusterResults(cluster cnpgCluster) []checkResult {
	check := "postgres cluster " + cluster.Metadata.Name
	fix := "kubectl get cluster " + cluster.Metadata.Name + " -o yaml and kubectl get pods -l cnpg.io/cluster=" + cluster.Metadata.Name +
		"; a lost instance PVC needs kubectl cnpg destroy, then CloudNativePG creates a new replica"
	s := cluster.Status
	var out []checkResult
	notReady := cnpgNotReadyInstances(s.InstancesStatus)
	switch {
	case s.ReadyInstances < cluster.Spec.Instances:
		detail := fmt.Sprintf("%d/%d instances ready, primary %s, phase %q", s.ReadyInstances, cluster.Spec.Instances, s.CurrentPrimary, s.Phase)
		if len(notReady) > 0 {
			detail += ", not ready: " + strings.Join(notReady, ", ")
		}
		out = append(out, checkResult{check: check, status: statusFail, detail: detail, fix: fix})
	case s.Phase != cnpgHealthyPhase:
		out = append(out, checkResult{check: check, status: statusWarn, detail: fmt.Sprintf("phase %q, %d/%d instances ready", s.Phase, s.ReadyInstances, cluster.Spec.Instances), fix: fix})
	default:
		out = append(out, checkResult{check: check, status: statusPass, detail: fmt.Sprintf("%d/%d instances ready, primary %s", s.ReadyInstances, cluster.Spec.Instances, s.CurrentPrimary)})
	}
	return append(out, cnpgArchiveResults(cluster)...)
}

// cnpgArchiveResults warns when the last WAL file was not archived.
func cnpgArchiveResults(cluster cnpgCluster) []checkResult {
	var out []checkResult
	for _, c := range cluster.Status.Conditions {
		if c.Type == "ContinuousArchiving" && c.Status == "False" {
			out = append(out, checkResult{check: "postgres cluster " + cluster.Metadata.Name + " WAL archive", status: statusWarn, detail: c.Message,
				fix: "check postgresql.cloudnativepg.backup (destination, credentials) and the Barman Cloud plugin"})
		}
	}
	return out
}

// cnpgNotReadyInstances lists the instances of an instancesStatus map that
// are in no healthy state.
func cnpgNotReadyInstances(byState map[string][]string) []string {
	var out []string
	for state, pods := range byState {
		if state != "healthy" {
			for _, pod := range pods {
				out = append(out, pod+" ("+state+")")
			}
		}
	}
	slices.Sort(out)
	return out
}

// checkPostgresCluster reads the CloudNativePG Cluster of the release
// (postgresql.mode cloudnativepg). Its instances are Pods of the operator, not
// of a StatefulSet, so the rollout check does not see a dead replica.
func checkPostgresCluster(ctx context.Context, k *kube, values *chartValues, r *report) {
	if !values.UsesCNPG() {
		return
	}
	clusterName := name(k.release, "pg")
	out, err := k.kubectlIn(ctx, "get", "clusters.postgresql.cnpg.io", clusterName, "--output=json")
	if err != nil {
		r.fail("postgres cluster "+clusterName, err.Error())
		return
	}
	var cluster cnpgCluster
	if err := json.Unmarshal(out, &cluster); err != nil {
		r.fail("postgres cluster "+clusterName, "read the Cluster: "+err.Error())
		return
	}
	for _, result := range cnpgClusterResults(cluster) {
		if strings.HasSuffix(result.check, " WAL archive") {
			result = nameBlockedArchive(result, values)
		}
		r.add(result)
	}
	r.add(nameBlockedArchive(readCNPGBackupResult(ctx, k, clusterName, time.Now()), values))
}
