package selfhostedtools

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"time"
)

const (
	// applyWait is how long a call waits for its operation before it returns
	// that the operation still runs. MCP clients often cancel a call after 60
	// seconds.
	applyWait = 45 * time.Second
	// applyTimeout bounds one change, from its start.
	applyTimeout = 6 * time.Hour
	// readTimeout bounds one read or plan. A toolbox Pod alone can take 15
	// minutes to start.
	readTimeout = time.Hour
	// closeWait is how long Close waits until the stopped commands deleted
	// their temporary objects.
	closeWait = 30 * time.Second
	// maxOperations is the most operations that apply_status remembers.
	maxOperations = 16
	// progressBytes is the most progress output that apply_status returns.
	progressBytes = 4 << 10
)

// Operation states.
const (
	stateRunning   = "running"
	stateSucceeded = "succeeded"
	stateFailed    = "failed"
)

// operation is one command that runs in the background.
type operation struct {
	id      string
	action  Action
	args    Args
	command string
	// changes is set for an apply. Any other operation is a read or a plan,
	// which can stop at any time.
	changes  bool
	started  time.Time
	progress capture

	// done is closed after out or plan, err and finished are set.
	done     chan struct{}
	out      Output
	plan     *Plan
	err      error
	finished time.Time
}

func (op *operation) ended() bool {
	select {
	case <-op.done:
		return true
	default:
		return false
	}
}

// OperationStatus is the answer of apply_status.
type OperationStatus struct {
	OperationID string     `json:"operation_id"`
	Action      string     `json:"action"`
	Command     string     `json:"command"`
	State       string     `json:"state"`
	StartedAt   time.Time  `json:"started_at"`
	FinishedAt  *time.Time `json:"finished_at,omitempty"`
	// Progress is the end of the progress output of the command, with
	// credentials masked.
	Progress string  `json:"progress,omitempty"`
	Result   *Output `json:"result,omitempty"`
	// Plan is the plan that a plan operation made.
	Plan  *Plan  `json:"plan,omitempty"`
	Error string `json:"error,omitempty"`
	// Journal is the output of maintenance status for a change that keeps
	// a maintenance journal in the cluster.
	Journal      *Output `json:"journal,omitempty"`
	JournalError string  `json:"journal_error,omitempty"`
	// JournalState is the state of the maintenance journal: running, held,
	// failed, interrupted, aborted, forced or done. JournalNote tells what the state
	// means for the change.
	JournalState string `json:"journal_state,omitempty"`
	JournalNote  string `json:"journal_note,omitempty"`
}

// journalNotes tells what each state of the maintenance journal means.
var journalNotes = map[string]string{
	"running":     "The change runs and holds the maintenance lock.",
	"held":        "The change holds the maintenance lock between steps. Do not start another change.",
	"failed":      "The change stopped at a failed step and can continue: maintenance_status names the command that continues or ends it.",
	"interrupted": "A signal or a cancel stopped the change in a step and it can continue: maintenance_status names the command that continues or ends it.",
	"aborted":     "The change stopped before helm upgrade and started the workloads again. It cannot continue; make a new plan.",
	"forced":      "maintenance off --force ended the change before it finished; the workloads run on the current helm revision. It cannot continue; make a new plan.",
	"done":        "The change ended.",
}

// journalState returns the state of the journal in the maintenance status
// envelope result, and its note.
func journalState(result json.RawMessage) (string, string) {
	var envelope struct {
		Data struct {
			Journal *struct {
				State string `json:"state"`
			} `json:"journal"`
		} `json:"data"`
	}
	if json.Unmarshal(result, &envelope) != nil || envelope.Data.Journal == nil {
		return "", ""
	}
	state := envelope.Data.Journal.State
	return state, journalNotes[state]
}

// launch starts work as op on a context that the cancel of ctx does not
// reach. applyTimeout bounds a change. readTimeout and Close bound any other
// operation.
func (r *Runner) launch(ctx context.Context, op *operation, work func(ctx context.Context, op *operation)) *operation {
	op.id, op.started, op.done = newOperationID(), r.now(), make(chan struct{})
	r.addOperation(op)

	timeout := readTimeout
	if op.changes {
		timeout = r.applyTimeout
	}
	runCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	detach := context.AfterFunc(r.session, func() {
		if !op.changes {
			cancel()
		}
	})
	go func() {
		defer cancel()
		defer detach()
		work(runCtx, op)
		op.finished = r.now()
		close(op.done)
	}()
	return op
}

// wait returns the output and the error of op when it ends before ctx ends
// and within applyWait, and else an Output that says that op still runs.
func (r *Runner) wait(ctx context.Context, op *operation) (Output, error) {
	timer := time.NewTimer(r.applyWait)
	defer timer.Stop()

	select {
	case <-op.done:
		out := op.out
		out.OperationID = op.id
		return out, op.err
	case <-ctx.Done():
	case <-timer.C:
	}
	return Output{Command: op.command, OperationID: op.id, Running: true, Text: runningText(op)}, nil
}

func runningText(op *operation) string {
	if !op.changes {
		return "The command still runs in the background. Cancelling this call does not stop it. " +
			"Read apply_status with operation_id " + op.id + " for its progress and its result; do not start it again. " +
			"Keep this session open until it ends: the end of the session stops it."
	}

	text := "The change still runs in the background. Cancelling this call does not stop it. " +
		"Read apply_status with operation_id " + op.id + " for its progress and its result. " +
		"Keep this session open until it ends: the change runs in this process, and a stop of the process stops it halfway."
	if op.action.Journaled {
		text += " maintenance_status shows the journal of the change in the cluster."
	}
	return text
}

func (r *Runner) addOperation(op *operation) {
	r.opMu.Lock()
	defer r.opMu.Unlock()

	r.operations = append(r.operations, op)
	for len(r.operations) > maxOperations && r.operations[0].ended() {
		r.operations = r.operations[1:]
	}
}

// running returns the change that still runs, or nil.
func (r *Runner) running() *operation {
	r.opMu.Lock()
	defer r.opMu.Unlock()

	for _, op := range r.operations {
		if op.changes && !op.ended() {
			return op
		}
	}
	return nil
}

// Close stops the reads and the plans that still run and waits until they
// deleted their temporary objects, at most closeWait. It does not stop a
// change: Drain waits for that.
func (r *Runner) Close() {
	r.endSession()

	r.opMu.Lock()
	operations := slices.Clone(r.operations)
	r.opMu.Unlock()

	timer := time.NewTimer(closeWait)
	defer timer.Stop()
	for _, op := range operations {
		if op.changes {
			continue
		}
		select {
		case <-op.done:
		case <-timer.C:
			return
		}
	}
}

// Drain waits for the change that still runs, so that the end of a session
// does not stop it halfway.
func (r *Runner) Drain(ctx context.Context) {
	op := r.running()
	if op == nil {
		return
	}
	select {
	case <-op.done:
	case <-ctx.Done():
	}
}

// operation returns the operation with id, or the newest one when id is
// empty.
func (r *Runner) operation(id string) (*operation, bool) {
	r.opMu.Lock()
	defer r.opMu.Unlock()

	for i := len(r.operations) - 1; i >= 0; i-- {
		if id == "" || r.operations[i].id == id {
			return r.operations[i], true
		}
	}
	return nil, false
}

// applyStatus returns the state, the progress and the result of an
// operation, and the maintenance journal of a journaled change.
func (r *Runner) applyStatus(ctx context.Context, args Args) (Output, error) {
	id, _ := args["operation_id"].(string)
	op, ok := r.operation(id)
	if !ok {
		return Output{}, ErrUnknownOperation
	}

	status := OperationStatus{OperationID: op.id, Action: op.action.Name, Command: op.command, State: stateRunning, StartedAt: op.started}
	status.Progress, _ = cutTo(clean(op.progress.String()), progressBytes, true)
	if op.ended() {
		finished := op.finished
		status.FinishedAt = &finished
		status.State = stateSucceeded
		switch {
		case op.err != nil:
			status.State, status.Error = stateFailed, op.err.Error()
		case op.plan != nil:
			status.Plan = op.plan
		default:
			result := op.out
			status.Result = &result
		}
	}
	if op.changes && op.action.Journaled {
		journal, err := r.Read(ctx, "maintenance_status", targetArgs(op.args))
		if err != nil {
			status.JournalError = err.Error()
		} else {
			status.Journal = &journal
			status.JournalState, status.JournalNote = journalState(journal.Result)
		}
	}

	data, err := json.Marshal(status)
	if err == nil && len(data) > MaxOutputBytes && status.Journal != nil {
		status.Journal, status.JournalError = nil, "the journal is too long to show here; read maintenance_status"
		data, err = json.Marshal(status)
	}
	if err != nil {
		return Output{}, fmt.Errorf("encode the operation status: %w", err)
	}
	return Output{Command: "apply_status " + op.id, Result: data}, nil
}

// targetArgs returns the arguments of args that select the installation.
func targetArgs(args Args) Args {
	target := Args{}
	for _, p := range targetParams {
		if v, ok := args[p.Name]; ok {
			target[p.Name] = v
		}
	}
	return target
}

func newOperationID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
