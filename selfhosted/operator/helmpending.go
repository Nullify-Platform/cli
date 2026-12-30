package operator

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// errHelmRecord means that the record that helm keeps of a revision cannot be
// read from the cluster.
var errHelmRecord = errors.New("the helm record of the revision cannot be used")

// errNoHelmRecord means that helm has no revision of a release that is
// installed, or that the release is not installed.
var errNoHelmRecord = errors.New("the CLI cannot read the manifest of a release that Helm does not manage")

// helmManifest returns the manifest that helm keeps of the installed release.
func helmManifest(ctx context.Context, k *kube) ([]byte, error) {
	manifest, err := k.helm(ctx, "get", "manifest", k.release)
	if helmKnowsNoRelease(err) {
		return nil, fmt.Errorf("%w: %w", errNoHelmRecord, err)
	}
	if err != nil {
		return nil, fmt.Errorf("read the manifest of release %s: %w", k.release, unreachable(err))
	}
	return manifest, nil
}

// helmBusy is the error text of helm for a release whose last revision is
// pending.
const helmBusy = "another operation (install/upgrade/rollback) is in progress"

// helmGrace is the time after the helm wait in which a helm command ends.
const helmGrace = 5 * time.Minute

const defaultHelmWait = 45 * time.Minute

const (
	pendingInstall = "pending-install"
	pendingUpgrade = "pending-upgrade"
)

// pendingRevision is the last helm revision of a release when no helm command
// recorded its end.
type pendingRevision struct {
	Version int `json:"version"`
	Info    struct {
		Status       string    `json:"status"`
		LastDeployed time.Time `json:"last_deployed"`
	} `json:"info"`
}

// helmState is the last revision of a release.
type helmState struct {
	Version int `json:"version"`
	Info    struct {
		Status       string `json:"status"`
		Description  string `json:"description"`
		LastDeployed string `json:"last_deployed"`
	} `json:"info"`
}

// readHelmState returns the last revision of the release, and the whole answer
// of helm.
func readHelmState(ctx context.Context, k *kube) (helmState, []byte, error) {
	out, err := k.helm(ctx, "status", k.release, "--output", "json")
	if err != nil {
		return helmState{}, nil, fmt.Errorf("read the helm status of release %s: %w", k.release, unreachable(err))
	}
	var state helmState
	if err := json.Unmarshal(out, &state); err != nil {
		return helmState{}, nil, fmt.Errorf("decode helm status: %w", err)
	}
	return state, out, nil
}

// readPendingRevision returns the last revision of the release when it is
// pending, or nil.
func readPendingRevision(ctx context.Context, k *kube) (*pendingRevision, error) {
	state, out, err := readHelmState(ctx, k)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(state.Info.Status, "pending-") {
		return nil, nil
	}
	var p pendingRevision
	if err := json.Unmarshal(out, &p); err != nil {
		return nil, fmt.Errorf("decode helm status: %w", err)
	}
	return &p, nil
}

func (p *pendingRevision) describe(k *kube) string {
	text := fmt.Sprintf("revision %d of release %s is %s", p.Version, k.release, p.Info.Status)
	if p.Info.LastDeployed.IsZero() {
		return text
	}
	return text + " since " + p.Info.LastDeployed.UTC().Format(time.RFC3339)
}

// ends returns the time at which a helm command that made the revision has
// normally ended. It is an estimate: helm gives its timeout to each hook and to
// the wait, and that command can have had a longer timeout than this one, so
// the default is the least.
func (p *pendingRevision) ends(timeout string) time.Time {
	wait, _ := time.ParseDuration(timeout)
	return p.Info.LastDeployed.Add(3*max(wait, defaultHelmWait) + helmGrace)
}

// checkStale fails while the helm command that made the revision can still
// run. It cannot when the run of j that started it recorded its end, when the
// operator marked that run as ended with maintenance unlock --force, or when
// the time of ends has passed.
func (p *pendingRevision) checkStale(k *kube, j *journal, timeout string, now time.Time) error {
	if p.Info.LastDeployed.IsZero() {
		return fmt.Errorf("%w: %s, and helm records no time for it, so the CLI cannot tell whether a helm command still runs. Nothing changed", ErrHelmPending, p.describe(k))
	}
	if j.continues(operationUpgrade, operationRollback, operationRestore) && !p.Info.LastDeployed.After(j.UpdatedAt) {
		return nil
	}
	ends := p.ends(timeout)
	if now.After(ends) {
		return nil
	}
	return fmt.Errorf("%w: %s, and the helm command that made it can still run. %s It has normally ended by %s: run this command again after that time, when you see no helm process. When nullify selfhosted maintenance status shows that a killed run holds the lock and no helm process runs, you need not wait: nullify selfhosted maintenance unlock --force records its end. Nothing changed",
		ErrHelmPending, p.describe(k), findHelm, ends.UTC().Format(time.RFC3339))
}

// findHelm tells how to see whether helm outlived the command that started it.
const findHelm = "Look for a helm process on the computer that started it (ps ax | grep helm; on Windows tasklist)."

// checkHelmNotPending fails when helm reports the release in a pending state,
// which a helm command that runs or was killed leaves. helm refuses a new
// upgrade of such a release.
func checkHelmNotPending(ctx context.Context, k *kube) error {
	p, err := readPendingRevision(ctx, k)
	if err != nil || p == nil {
		return nil
	}
	return p.explain(ctx, k)
}

// explain returns the error of a pending release, with the command that
// continues the unfinished operation, or the one that frees the release when no
// operation is open.
func (p *pendingRevision) explain(ctx context.Context, k *kube) error {
	if p.Info.Status == pendingInstall {
		return fmt.Errorf("%w: the first install of release %s was interrupted, so there is no earlier revision to go back to. Make sure that no other helm command runs on the release, "+
			"run %s, then run the same command again. The generated Secrets and the volumes stay",
			ErrHelmPending, k.release, k.helmHint("uninstall "+k.release))
	}
	next := "run nullify selfhosted doctor --fix --apply, which marks the revision failed when no helm command can still run, then run the same command again"
	if j, err := readJournal(ctx, k); err != nil {
		next = "run nullify selfhosted maintenance status, which names the command that continues or ends the operation"
	} else if j.unfinished() {
		next = fmt.Sprintf("the %s of %s did not finish: %s", j.Operation, j.Holder, j.nextStep(k))
	}
	return fmt.Errorf("%w: %s, which a helm command that still runs or was killed leaves. %s When none runs, %s", ErrHelmPending, p.describe(k), findHelm, next)
}

// checkForResume inspects any pending Helm revision and verifies that it
// belongs to the unfinished upgrade of j and is abandoned. It changes nothing.
func checkForResume(ctx context.Context, k *kube, j *journal, timeout string, now time.Time) (*pendingRevision, *helmRecord, error) {
	p, err := readPendingRevision(ctx, k)
	if err != nil || p == nil {
		return nil, nil, err
	}
	target := firstNonEmpty(j.ChartVersion, j.To)
	record, err := readHelmRecord(ctx, k, p.Version)
	switch {
	case err != nil:
		return p, nil, p.refuseResume(k, j, err.Error())
	case p.Info.Status != pendingUpgrade:
		return p, nil, p.refuseResume(k, j, "a helm upgrade did not make it")
	case j.step(stepUpgrade).State == "" || p.Version <= j.FromRevision || p.Info.LastDeployed.Before(j.StartedAt.Truncate(time.Second)):
		return p, nil, p.refuseResume(k, j, "the journal does not show that this upgrade made it")
	case target == "" || record.chartVersion != target:
		return p, nil, p.refuseResume(k, j, fmt.Sprintf("it has chart %s, and the upgrade is to chart %s", firstNonEmpty(record.chartVersion, "unknown"), firstNonEmpty(target, "unknown")))
	}
	if err := p.checkAbandoned(ctx, k, j, timeout, now); err != nil {
		return p, nil, err
	}
	return p, record, nil
}

// freeForResume lets the upgrade of j continue after a helm upgrade that was
// killed: it marks the pending revision failed, as helm itself does when an
// upgrade fails, and helm upgrade then accepts the release. It refuses a
// revision that is not certainly of that upgrade. Without apply, it changes
// nothing. It reports whether it found a pending revision.
func freeForResume(ctx context.Context, k *kube, j *journal, timeout string, apply bool, now time.Time) (bool, error) {
	p, record, err := checkForResume(ctx, k, j, timeout, now)
	if err != nil || p == nil {
		return p != nil, err
	}
	if !apply {
		target := firstNonEmpty(j.ChartVersion, j.To)
		_, _ = fmt.Fprintf(k.stdout, "dry run: %s, because the helm command of the earlier run was killed. With --apply, the CLI marks that revision failed in the record of helm, "+
			"so that helm accepts an upgrade again, and then finishes the upgrade to chart %s. Nothing changed\n", p.describe(k), target)
		return true, nil
	}
	return true, p.markFailed(ctx, k, record)
}

func (p *pendingRevision) refuseResume(k *kube, j *journal, reason string) error {
	return fmt.Errorf("%w: %s, and --resume cannot be sure that the upgrade can continue from it: %s. Nothing changed. Instead, %s",
		ErrHelmPending, p.describe(k), reason, firstNonEmpty(strings.TrimPrefix(j.revertHint(k), ", or "), j.wayOut(k)))
}

// freeStaleRevision marks the pending revision of the release failed, when no
// helm command can still run. j is the journal of an unfinished restore, which
// the caller continues, or nil. helm needs no change for a pending install.
func freeStaleRevision(ctx context.Context, k *kube, j *journal, timeout string, now time.Time) error {
	p, err := readPendingRevision(ctx, k)
	if err != nil || p == nil || p.Info.Status == pendingInstall {
		return err
	}
	record, err := readHelmRecord(ctx, k, p.Version)
	if err != nil {
		return err
	}
	if err := p.checkAbandoned(ctx, k, j, timeout, now); err != nil {
		return err
	}
	return p.markFailed(ctx, k, record)
}

// endPendingRevision marks the revision failed that a helm command of this run
// left pending when a signal ended it. When that is not possible, the run keeps the
// maintenance Lease, and maintenance unlock marks the revision later.
func endPendingRevision(ctx context.Context, k *kube) error {
	p, err := readPendingRevision(ctx, k)
	if err == nil && p == nil {
		return nil
	}
	if err == nil {
		err = p.checkHookJobs(ctx, k)
	}
	var record *helmRecord
	if err == nil {
		record, err = readHelmRecord(ctx, k, p.Version)
	}
	if err == nil {
		err = p.markFailed(ctx, k, record)
	}
	if err != nil {
		return lockKept{fmt.Errorf("the helm revision of this run can still be pending: %w. The release keeps the maintenance lock: run %s, which marks the revision failed", err, endDeadRun(operationConfig))}
	}
	return nil
}

// checkAbandoned is checkStale with the evidence of the cluster: no other run holds
// the maintenance lock, and no hook Job works, which a helm command waits for.
func (p *pendingRevision) checkAbandoned(ctx context.Context, k *kube, j *journal, timeout string, now time.Time) error {
	if err := p.checkStale(k, j, timeout, now); err != nil {
		return err
	}
	if !holdsLease(ctx) {
		if _, err := checkNoActiveRun(ctx, k, now); err != nil {
			return err
		}
	}
	return p.checkHookJobs(ctx, k)
}

// madeBy reports whether the run of lease can have made the revision: helm
// made it between the start of the run and the time of its next renewal.
func (p *pendingRevision) madeBy(lease *maintenanceLease) bool {
	started, err := time.Parse(time.RFC3339Nano, lease.Spec.AcquireTime)
	made := p.Info.LastDeployed
	return err == nil && !made.Before(started.Truncate(time.Second)) && !made.After(lease.renewed().Add(leaseHeartbeat))
}

// checkHookJobs fails while a hook Job works, which a helm command waits for.
func (p *pendingRevision) checkHookJobs(ctx context.Context, k *kube) error {
	var jobs jobList
	if err := k.getJSON(ctx, &jobs, "jobs", "--selector", releaseSelector(k.release)); err != nil {
		return fmt.Errorf("list the hook Jobs of helm: %w", err)
	}
	for _, job := range jobs.Items {
		if job.Metadata.Annotations["helm.sh/hook"] != "" && !job.finished() {
			return fmt.Errorf("%w: %s, and %w: Job %s. Run this command again when that Job ended (nullify selfhosted logs migrate shows the progress of a migration). Nothing changed",
				ErrHelmPending, p.describe(k), errHookJobRuns, job.Metadata.Name)
		}
	}
	return nil
}

// markFailed saves the record of the revision on this computer and then marks
// it failed in the cluster.
func (p *pendingRevision) markFailed(ctx context.Context, k *kube, record *helmRecord) error {
	if record.status != p.Info.Status {
		return fmt.Errorf("%w: helm changed revision %d of release %s to %s in this moment. Run this command again. Nothing changed", ErrHelmPending, p.Version, k.release, record.status)
	}
	id, err := clusterID(ctx, k)
	if err != nil {
		return err
	}
	dir, err := installDir(k, id)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("make the folder for the helm record: %w", err)
	}
	saved, err := json.Marshal(record.secret)
	if err != nil {
		return fmt.Errorf("encode the helm record: %w", err)
	}
	path := filepath.Join(dir, helmRecordName(k, p.Version)+".json")
	if err := writePrivate(path, saved); err != nil {
		return fmt.Errorf("save the helm record: %w", err)
	}
	if err := record.markFailed(ctx, k, p.Version); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: %s, and no helm command works on it: the run that started it ended or its time has passed, no run holds the maintenance lock and no hook Job works. "+
		"Marked the revision failed in Secret %s: only its status and description changed. The earlier record, which can hold secret values, is in %s\n",
		p.describe(k), helmRecordName(k, p.Version), path)
	return nil
}

// helmRecord is the Secret in which helm keeps a revision.
type helmRecord struct {
	secret       map[string]any
	release      map[string]json.RawMessage
	chartVersion string
	status       string
}

func helmRecordName(k *kube, revision int) string {
	return fmt.Sprintf("sh.helm.release.v1.%s.v%d", k.release, revision)
}

func readHelmRecord(ctx context.Context, k *kube, revision int) (*helmRecord, error) {
	name := helmRecordName(k, revision)
	r := &helmRecord{}
	if err := k.getJSON(ctx, &r.secret, "secret", name); err != nil {
		err = fmt.Errorf("read Secret %s: %w", name, err)
		if strings.Contains(err.Error(), "NotFound") {
			return nil, fmt.Errorf("%w: %w", errHelmRecord, err)
		}
		return nil, err
	}
	data, _ := r.secret["data"].(map[string]any)
	encoded, _ := data["release"].(string)
	raw, err := decodeHelmRelease(encoded)
	if err != nil {
		return nil, fmt.Errorf("%w: Secret %s: %w", errHelmRecord, name, err)
	}
	var release struct {
		Info struct {
			Status string `json:"status"`
		} `json:"info"`
		Chart struct {
			Metadata struct {
				Version string `json:"version"`
			} `json:"metadata"`
		} `json:"chart"`
	}
	if err := errors.Join(json.Unmarshal(raw, &release), json.Unmarshal(raw, &r.release)); err != nil {
		return nil, fmt.Errorf("%w: Secret %s: %w", errHelmRecord, name, err)
	}
	r.chartVersion, r.status = release.Chart.Metadata.Version, release.Info.Status
	return r, nil
}

// decodeHelmRelease decodes the release of a helm Secret: Kubernetes and helm
// each encode it as base64, and helm compresses it.
func decodeHelmRelease(encoded string) ([]byte, error) {
	inner, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	compressed, err := base64.StdEncoding.DecodeString(string(inner))
	if err != nil {
		return nil, err
	}
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(reader, storedChartLimit))
}

func encodeHelmRelease(raw []byte) (string, error) {
	var compressed bytes.Buffer
	writer, err := gzip.NewWriterLevel(&compressed, gzip.BestCompression)
	if err != nil {
		return "", err
	}
	if _, err := writer.Write(raw); err != nil {
		return "", err
	}
	if err := writer.Close(); err != nil {
		return "", err
	}
	inner := base64.StdEncoding.EncodeToString(compressed.Bytes())
	return base64.StdEncoding.EncodeToString([]byte(inner)), nil
}

// markFailed records the revision as failed. The Secret keeps its resource
// version, so the API server refuses the write when helm changed it since.
func (r *helmRecord) markFailed(ctx context.Context, k *kube, revision int) error {
	var info map[string]json.RawMessage
	if err := json.Unmarshal(r.release["info"], &info); err != nil {
		return fmt.Errorf("%w: %w", errHelmRecord, err)
	}
	info["status"] = json.RawMessage(`"failed"`)
	info["description"] = json.RawMessage(`"The helm command was killed; marked failed by the nullify CLI"`)
	raw, err := json.Marshal(info)
	if err != nil {
		return fmt.Errorf("encode the helm revision: %w", err)
	}
	r.release["info"] = raw
	if raw, err = json.Marshal(r.release); err != nil {
		return fmt.Errorf("encode the helm revision: %w", err)
	}
	encoded, err := encodeHelmRelease(raw)
	if err != nil {
		return fmt.Errorf("encode the helm revision: %w", err)
	}

	metadata, _ := r.secret["metadata"].(map[string]any)
	labels, _ := metadata["labels"].(map[string]any)
	data, _ := r.secret["data"].(map[string]any)
	if labels == nil || data == nil {
		return fmt.Errorf("%w: Secret %s has no labels of helm", errHelmRecord, helmRecordName(k, revision))
	}
	labels["status"], data["release"] = "failed", encoded
	manifest, err := json.Marshal(r.secret)
	if err != nil {
		return fmt.Errorf("encode the helm revision: %w", err)
	}
	if err := k.replace(ctx, manifest); err != nil {
		return fmt.Errorf("mark revision %d of release %s failed: %w", revision, k.release, err)
	}
	return nil
}
