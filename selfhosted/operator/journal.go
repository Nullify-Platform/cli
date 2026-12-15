package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"time"
)

// journalKey is the key of the journal in the ConfigMap <release>-maintenance.
const journalKey = "journal.json"

// Journal states.
const (
	journalRunning = "running"
	journalFailed  = "failed"
	journalDone    = "done"
	stepDone       = "done"
	stepSkipped    = "skipped"
	stepFailed     = "failed"
)

// Operations that write a journal.
const (
	operationUpgrade     = "upgrade"
	operationRollback    = "rollback"
	operationMaintenance = "maintenance"
)

// journal records the inputs and the steps of an upgrade, a rollback or a
// maintenance window in the ConfigMap <release>-maintenance, so a CLI that
// stops can resume from the last step that finished.
type journal struct {
	Operation string `json:"operation"`
	Holder    string `json:"holder"`
	From      string `json:"from,omitempty"`
	To        string `json:"to,omitempty"`
	// Chart is the chart source of the target: the verified local archive of
	// a release, or the --chart value.
	Chart        string        `json:"chart,omitempty"`
	ChartVersion string        `json:"chartVersion,omitempty"`
	ChartSHA256  string        `json:"chartSHA256,omitempty"`
	Values       []string      `json:"values,omitempty"`
	Set          []string      `json:"set,omitempty"`
	BackupDir    string        `json:"backupDir,omitempty"`
	Recipient    string        `json:"recipient,omitempty"`
	NoBackup     bool          `json:"noBackup,omitempty"`
	SkipVerify   bool          `json:"skipVerify,omitempty"`
	State        string        `json:"state"`
	Error        string        `json:"error,omitempty"`
	Steps        []journalStep `json:"steps"`
	StartedAt    time.Time     `json:"startedAt"`
	UpdatedAt    time.Time     `json:"updatedAt"`

	lease *maintenanceLease
}

// journalStep is one finished step of a journal.
type journalStep struct {
	Name   string    `json:"name"`
	State  string    `json:"state"`
	At     time.Time `json:"at"`
	Detail string    `json:"detail,omitempty"`
}

// readJournal returns the journal of the release, or nil.
func readJournal(ctx context.Context, k *kube) (*journal, error) {
	out, err := k.kubectlIn(ctx, "get", "configmap", maintenanceName(k.release), "--ignore-not-found", "-o", "json")
	if err != nil {
		return nil, fmt.Errorf("read the maintenance journal %s: %w", maintenanceName(k.release), err)
	}
	if len(bytes.TrimSpace(out)) == 0 {
		return nil, nil
	}
	var object manifestObject
	if err := json.Unmarshal(out, &object); err != nil {
		return nil, fmt.Errorf("decode ConfigMap %s: %w", maintenanceName(k.release), err)
	}
	raw := object.Data[journalKey]
	if raw == "" {
		return nil, nil
	}
	var j journal
	if err := json.Unmarshal([]byte(raw), &j); err != nil {
		return nil, fmt.Errorf("decode the maintenance journal %s: %w", maintenanceName(k.release), err)
	}
	return &j, nil
}

// save writes the journal, and renews the Lease of the journal when its last
// renewal is older than leaseRenewAfter.
func (j *journal) save(ctx context.Context, k *kube, now time.Time) error {
	j.UpdatedAt = now.UTC()
	if j.lease != nil && now.Sub(j.lease.renewed()) > leaseRenewAfter {
		renewed, err := acquireLease(ctx, k, j.Holder, j.Operation, now)
		if err != nil {
			return err
		}
		j.lease = renewed
	}

	data, err := json.Marshal(j)
	if err != nil {
		return fmt.Errorf("encode the maintenance journal: %w", err)
	}
	manifest, err := json.Marshal(map[string]any{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata":   map[string]any{"name": maintenanceName(k.release), "labels": secretLabels(k.release)},
		"data":       map[string]string{journalKey: string(data)},
	})
	if err != nil {
		return fmt.Errorf("encode ConfigMap %s: %w", maintenanceName(k.release), err)
	}
	args := k.kubectlArgs([]string{"--namespace", k.namespace, "apply", maintenanceFieldManager, "--filename", "-"})
	if _, err := capture(ctx, bytes.NewReader(manifest), "kubectl apply", "kubectl", args...); err != nil {
		return fmt.Errorf("write the maintenance journal %s: %w", maintenanceName(k.release), err)
	}
	return nil
}

// finished reports whether the step is done or skipped.
func (j *journal) finished(step string) bool {
	return slices.ContainsFunc(j.Steps, func(s journalStep) bool {
		return s.Name == step && (s.State == stepDone || s.State == stepSkipped)
	})
}

// record sets the state of a step, replacing an earlier record of the step.
func (j *journal) record(step, state, detail string, now time.Time) {
	j.Steps = slices.DeleteFunc(j.Steps, func(s journalStep) bool { return s.Name == step })
	j.Steps = append(j.Steps, journalStep{Name: step, State: state, At: now.UTC(), Detail: detail})
}

// failedStep returns the name of the step that failed, or "".
func (j *journal) failedStep() string {
	for _, s := range j.Steps {
		if s.State == stepFailed {
			return s.Name
		}
	}
	return ""
}

// print writes the journal as text.
func (j *journal) print(w io.Writer) {
	_, _ = fmt.Fprintf(w, "operation %s by %s: %s (started %s, updated %s)\n", j.Operation, j.Holder, j.State,
		j.StartedAt.Format(time.RFC3339), j.UpdatedAt.Format(time.RFC3339))
	if j.From != "" || j.To != "" {
		_, _ = fmt.Fprintf(w, "  from %s to %s\n", firstNonEmpty(j.From, "unknown"), firstNonEmpty(j.To, j.ChartVersion, "unknown"))
	}
	if j.BackupDir != "" {
		_, _ = fmt.Fprintf(w, "  backup %s\n", j.BackupDir)
	}
	for _, s := range j.Steps {
		line := fmt.Sprintf("  %-8s %-10s %s", s.State, s.Name, s.At.Format(time.RFC3339))
		if s.Detail != "" {
			line += "  " + s.Detail
		}
		_, _ = fmt.Fprintln(w, line)
	}
	if j.Error != "" {
		_, _ = fmt.Fprintf(w, "  error: %s\n", j.Error)
	}
}
