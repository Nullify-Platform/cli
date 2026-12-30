package operator

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// moveStoreFlag makes an upgrade copy the files of the object store in the cluster
// to the external one of its values.
const moveStoreFlag = "move-object-store"

// objectStoreTarget is advanced.objectStore.moveTo of the chart.
type objectStoreTarget struct {
	Endpoint       string            `json:"endpoint"`
	Region         string            `json:"region"`
	ExistingSecret string            `json:"existingSecret"`
	Buckets        map[string]string `json:"buckets"`
}

// checkObjectStoreMove refuses, before anything stops, a move that the copy Job
// cannot make: it signs with access keys and speaks the S3 protocol.
func checkObjectStoreMove(current, planned *chartValues) error {
	switch external := planned.ObjectStore.External; {
	case !current.objectStoreInternal() || planned.objectStoreInternal():
		return fmt.Errorf("%w: --%s copies the files of the object store in the cluster to an external one, and the values change objectStore.mode from %q to %q. Nothing changed", ErrInvalidOption, moveStoreFlag, current.ObjectStore.Mode, planned.ObjectStore.Mode)
	case external.Provider == "azureBlob":
		return fmt.Errorf("%w: --%s copies with the S3 protocol, which Azure Blob Storage does not have. Stop the workloads with nullify selfhosted maintenance on --apply, copy each bucket with a tool that reads S3 and writes Azure Blob Storage, and upgrade with --allow-data-store-change. Nothing changed", ErrInvalidOption, moveStoreFlag)
	case planned.blobWorkloadIdentity():
		return fmt.Errorf("%w: --%s signs with access keys, and the values set objectStore.external.auth to workloadIdentity. Upgrade with objectStore.external.auth=accessKey and a key for this copy, then change to workload identity with nullify selfhosted config set. Nothing changed", ErrInvalidOption, moveStoreFlag)
	}
	return nil
}

// describeObjectStoreMove names the buckets that a move copies, and what it does
// not copy.
func describeObjectStoreMove(current, planned *chartValues) string {
	buckets := map[string]string{}
	for variable, bucket := range current.facts.Blob.Buckets {
		buckets[bucket] = planned.facts.Blob.Buckets[variable]
	}
	var lines []string
	for _, bucket := range sortedKeys(buckets) {
		lines = append(lines, "  "+bucket+" -> "+buckets[bucket])
	}
	return fmt.Sprintf("the upgrade copies the files of these buckets from the object store in the cluster to %s while the workloads are stopped, and checks that none is missing:\n%s\n"+
		"It copies no scheduled backups, no cache of the package firewall and no imported vulnerability data bundle. The earlier store keeps its volume", planned.facts.Blob.Endpoint, strings.Join(lines, "\n"))
}

// planObjectStoreMove renders the copy Job of the chart for the installed release.
func planObjectStoreMove(ctx context.Context, k *kube, chart chartSource, planned *chartValues) (*chartJob, error) {
	blob := planned.facts.Blob
	target, err := json.Marshal(objectStoreTarget{Endpoint: blob.Endpoint, Region: blob.Region, ExistingSecret: blob.Secret, Buckets: blob.Buckets})
	if err != nil {
		return nil, fmt.Errorf("encode the target of the object store move: %w", err)
	}
	args := append([]string{"upgrade", k.release, chart.ref}, chart.versionArgs()...)
	plan, err := dryRun(ctx, k, append(args, "--reset-then-reuse-values", "--set-json", "advanced.objectStore.moveTo="+string(target))...)
	if err != nil {
		return nil, err
	}
	document, err := plan.document("Job", name(k.release, "objectstore-move"))
	if err != nil {
		return nil, err
	}

	var object map[string]any
	if err := yaml.Unmarshal(document, &object); err != nil {
		return nil, fmt.Errorf("decode the copy Job: %w", err)
	}
	job, err := newChartJob(ctx, k, plan, "", object)
	if err != nil {
		return nil, fmt.Errorf("prepare the copy Job: %w", err)
	}
	return job, nil
}

// moveStore copies the files of the object store to the one of the target release.
// The workloads are stopped, and the present store does not change, so the release
// can start on it again. A repeat copies only what the new store lacks.
func (u *upgradeRun) moveStore(ctx context.Context) error {
	job, err := planObjectStoreMove(ctx, u.k, u.o.release.chart, u.values)
	if err != nil {
		return fmt.Errorf("copy the object store: %w", err)
	}
	_, _ = fmt.Fprintf(u.k.stderr, "nullify selfhosted: copying the object store to %s\n", u.values.facts.Blob.Endpoint)
	if err := runRestoreJob(ctx, u.k, job, u.o.release.timeout, u.k.stdout, func() error { return nil }); err != nil {
		return fmt.Errorf("copy the object store: %w. The files of the present object store did not change", err)
	}
	return nil
}
