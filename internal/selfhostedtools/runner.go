package selfhostedtools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/nullify-platform/cli/internal/scanfile"
	"github.com/nullify-platform/cli/selfhosted/profile"
	"github.com/nullify-platform/cli/selfhosted/redact"
	"github.com/spf13/cobra"
)

const (
	// MaxOutputBytes is the most output that a call returns.
	MaxOutputBytes = 24 << 10
	// captureBytes is the most output of a command that is kept before it is
	// redacted and cut.
	captureBytes = 1 << 20
	// planTTL is how long a plan can be applied.
	planTTL = 10 * time.Minute
	// maxPlans is the most plans kept at one time.
	maxPlans = 32
)

// EnvelopeSchema is the schema of the JSON that every selfhosted command
// prints with --output json.
const EnvelopeSchema = "nullify.selfhosted/v1"

// factKeys are the fields of the status data that identify the installed
// release. A plan is stale when one of them changes. A fact that the status
// does not give is left out of the plan.
var factKeys = []string{"release", "namespace", "revision", "version", "chartVersion", "licenseId", "migrationVersion", "maintenance"}

// identifyingFacts are the facts of which the status must give at least one.
// The release and the namespace only repeat the target of the command.
var identifyingFacts = []string{"revision", "version", "chartVersion", "licenseId"}

// installedFact is the field of the dry run data of a NewRelease action that
// tells whether the release is installed.
const installedFact = "installed"

// envelope is the JSON that a selfhosted command prints with --output json.
type envelope struct {
	Schema string          `json:"schema"`
	Checks []check         `json:"checks"`
	OK     bool            `json:"ok"`
	Error  string          `json:"error"`
	Data   json.RawMessage `json:"data"`
	Output []string        `json:"output"`
}

// NewCommand returns a new `nullify selfhosted` command group.
type NewCommand func() *cobra.Command

// Output is the result of one command.
type Output struct {
	// Command is the command that ran, as a person would type it.
	Command string `json:"command"`
	// Result is the JSON envelope of the command: schema, ok, checks, data
	// and output.
	Result json.RawMessage `json:"result,omitempty"`
	// Text is the output when it is not JSON, or when it was cut.
	Text string `json:"text,omitempty"`
	// Truncated is set when the output was cut to MaxOutputBytes.
	Truncated bool `json:"truncated,omitempty"`
	// OperationID identifies the operation that the call started.
	// apply_status reads its progress and result.
	OperationID string `json:"operation_id,omitempty"`
	// Running is set when the call returned before the operation ended. The
	// operation keeps running.
	Running bool `json:"running,omitempty"`
}

// Plan is the dry run of a write action. Apply runs it with its ID, its
// action and its args.
type Plan struct {
	ID     string `json:"plan_id"`
	Action string `json:"action"`
	// Args are the arguments of the plan. An apply repeats them.
	Args Args `json:"args"`
	// Summary states the command and the installation that it changes.
	Summary string `json:"summary"`
	// Warning names the failed checks of an installation that is not healthy,
	// or is "". The ID does not depend on it.
	Warning   string    `json:"warning,omitempty"`
	Apply     string    `json:"apply_command"`
	ExpiresAt time.Time `json:"expires_at"`
	Preview   Output    `json:"preview"`
	// NeedsConfirmRelease is true for a change that cannot be undone: the
	// apply must give the value that the preview printed (ConfirmRelease).
	NeedsConfirmRelease bool   `json:"needs_confirm_release,omitempty"`
	ConfirmRelease      string `json:"-"`
}

// StartedPlan is the answer of StartPlan: the plan, or the operation that
// still makes it.
type StartedPlan struct {
	*Plan
	OperationID string `json:"operation_id,omitempty"`
	Running     bool   `json:"running,omitempty"`
	Text        string `json:"text,omitempty"`
}

// ApplyRequest is the apply of a plan. Action and Args repeat those of the
// plan, so that the approval dialog of a client shows what runs.
type ApplyRequest struct {
	PlanID  string
	Action  string
	Args    Args
	Confirm bool
	// Release is the value of the preview that confirms a change that cannot
	// be undone.
	Release string
}

type storedPlan struct {
	action  Action
	args    Args
	argv    []string
	expires time.Time
	// confirm is the value of the preview that the apply of a change that
	// cannot be undone must give, or "".
	confirm string
}

// Runner runs the selfhosted commands in this process. It is safe for
// concurrent use; applies run one at a time.
type Runner struct {
	newCommand NewCommand
	now        func() time.Time
	// applyWait is how long a call waits for its operation before it returns
	// that the operation still runs.
	applyWait time.Duration
	// applyTimeout bounds one change.
	applyTimeout time.Duration
	// kubeContext returns the kube context of a plan without kube_context:
	// $K8S_CONTEXT, else the context of the selected install profile.
	kubeContext func(install string) (string, error)

	applyMu sync.Mutex

	mu    sync.Mutex
	plans map[string]storedPlan

	opMu       sync.Mutex
	operations []*operation

	// session ends the reads and plans that still run when Close ends it.
	session    context.Context
	endSession context.CancelFunc
}

// NewRunner returns a runner that builds each command tree with newCommand.
func NewRunner(newCommand NewCommand) *Runner {
	session, endSession := context.WithCancel(context.Background())
	return &Runner{newCommand: newCommand, now: time.Now, applyWait: applyWait, applyTimeout: applyTimeout, kubeContext: selectedKubeContext, plans: map[string]storedPlan{},
		session: session, endSession: endSession}
}

// Read runs a read action until it ends or ctx ends.
func (r *Runner) Read(ctx context.Context, name string, args Args) (Output, error) {
	a, argv, err := readCommand(name, args)
	if err != nil {
		return Output{}, err
	}
	if a.Local {
		return r.applyStatus(ctx, args)
	}
	out, _, err := r.run(ctx, a, argv, &capture{})
	return out, err
}

// StartRead runs a read action as Read does. A read that creates objects can
// take many minutes: when it does not end before ctx ends or within applyWait,
// StartRead returns an Output with Running set and the operation ID that
// apply_status reads. Close stops it.
func (r *Runner) StartRead(ctx context.Context, name string, args Args) (Output, error) {
	a, argv, err := readCommand(name, args)
	switch {
	case err != nil:
		return Output{}, err
	case !a.CreatesObjects:
		return r.Read(ctx, name, args)
	}

	op := r.launch(ctx, &operation{action: a, args: args, command: display(argv)}, func(ctx context.Context, op *operation) {
		op.out, _, op.err = r.run(ctx, a, argv, &op.progress)
	})
	return r.wait(ctx, op)
}

// readCommand returns the read action name and its command line for args.
func readCommand(name string, args Args) (Action, []string, error) {
	a, ok := Lookup(name)
	switch {
	case !ok:
		return Action{}, nil, fmt.Errorf("%w %q", ErrUnknownAction, name)
	case a.Write:
		return Action{}, nil, fmt.Errorf("%s: %w", name, ErrWriteAction)
	}
	argv, err := a.argv(args)
	return a, argv, err
}

// Plan runs the dry run of a write action until it ends or ctx ends and
// returns a plan. The plan ID is a hash of the action, its arguments, the
// content of its local paths and the facts of the installed release.
func (r *Runner) Plan(ctx context.Context, name string, args Args) (Plan, error) {
	a, args, argv, err := r.writeCommand(name, args)
	if err != nil {
		return Plan{}, err
	}
	return r.plan(ctx, a, args, argv)
}

// StartPlan makes a plan as Plan does. When the dry run does not end before
// ctx ends or within applyWait, StartPlan returns the operation ID with which
// apply_status gives the plan. Close stops it.
func (r *Runner) StartPlan(ctx context.Context, name string, args Args) (StartedPlan, error) {
	a, args, argv, err := r.writeCommand(name, args)
	if err != nil {
		return StartedPlan{}, err
	}

	op := r.launch(ctx, &operation{action: a, args: args, command: display(argv)}, func(ctx context.Context, op *operation) {
		plan, err := r.plan(ctx, a, args, argv)
		if err != nil {
			op.err = err
			return
		}
		op.plan = &plan
	})
	out, err := r.wait(ctx, op)
	switch {
	case err != nil:
		return StartedPlan{}, err
	case out.Running:
		return StartedPlan{OperationID: out.OperationID, Running: true, Text: out.Text}, nil
	}
	return StartedPlan{Plan: op.plan}, nil
}

// writeCommand returns the write action name, args with the kube context, and
// its command line.
func (r *Runner) writeCommand(name string, args Args) (Action, Args, []string, error) {
	a, ok := Lookup(name)
	switch {
	case !ok:
		return Action{}, nil, nil, fmt.Errorf("%w %q", ErrUnknownAction, name)
	case !a.Write:
		return Action{}, nil, nil, fmt.Errorf("%s: %w", name, ErrReadAction)
	}
	args, err := r.withKubeContext(args)
	if err != nil {
		return Action{}, nil, nil, err
	}
	argv, err := a.argv(args)
	return a, args, argv, err
}

func (r *Runner) plan(ctx context.Context, a Action, args Args, argv []string) (Plan, error) {
	id, basis, err := r.planID(ctx, a, args, argv)
	if err != nil {
		return Plan{}, err
	}
	preview := basis.dryRun
	confirm := ""
	if preview == nil {
		out, e, err := r.run(ctx, a, argv, &capture{})
		if err != nil {
			return Plan{}, err
		}
		if confirm, err = confirmation(a, e.Data); err != nil {
			return Plan{}, err
		}
		preview = &out
	}

	expires := r.now().Add(planTTL)
	p := storedPlan{action: a, args: args, argv: argv, expires: expires, confirm: confirm}
	r.store(id, p)
	apply := display(p.applyArgv())
	return Plan{ID: id, Action: a.Name, Args: args, Summary: summary(apply, basis.facts), Warning: basis.warning, Apply: apply, ExpiresAt: expires, Preview: *preview,
		NeedsConfirmRelease: p.confirm != "", ConfirmRelease: p.confirm}, nil
}

// withKubeContext returns args with kube_context set, so that the plan and
// its apply name the cluster and do not follow a later change of the
// current context or the profile. A write with no kube_context,
// $K8S_CONTEXT or profile context is ErrNoKubeContext.
func (r *Runner) withKubeContext(args Args) (Args, error) {
	if s, _ := args["kube_context"].(string); s != "" {
		return args, nil
	}
	install, _ := args["install"].(string)
	name, err := r.kubeContext(install)
	if err != nil {
		return nil, fmt.Errorf("read the install profile: %w", err)
	}
	if name == "" {
		return nil, ErrNoKubeContext
	}
	pinned := maps.Clone(args)
	if pinned == nil {
		pinned = Args{}
	}
	pinned["kube_context"] = name
	return pinned, nil
}

// selectedKubeContext returns $K8S_CONTEXT, else the kube context of the
// selected install profile.
func selectedKubeContext(install string) (string, error) {
	if name := os.Getenv("K8S_CONTEXT"); name != "" {
		return name, nil
	}
	return profile.SelectedKubeContext(install)
}

// Apply starts a plan with --apply. A plan runs at most once; it stays when
// the check of the installed release or of the local paths does not finish,
// for example because ctx ended. Apply refuses
// a plan that this runner did not make, that expired, whose action or args
// differ from req, or whose installed release or local paths changed after
// the plan.
//
// The change runs on a context that the cancel of ctx does not reach, with
// its own deadline, so that a cancelled call does not stop helm or pg_dump
// in the middle of a step. When the change does not end before ctx ends or
// within applyWait, Apply returns an Output with Running set and the
// operation ID that apply_status reads.
func (r *Runner) Apply(ctx context.Context, req ApplyRequest) (Output, error) {
	if !req.Confirm {
		return Output{}, ErrNotConfirmed
	}
	op, err := r.startApply(ctx, req)
	if err != nil {
		return Output{}, err
	}
	return r.wait(ctx, op)
}

// startApply checks the plan of req and starts its change.
func (r *Runner) startApply(ctx context.Context, req ApplyRequest) (*operation, error) {
	r.applyMu.Lock()
	defer r.applyMu.Unlock()

	if running := r.running(); running != nil {
		return nil, fmt.Errorf("%w: operation_id %s", ErrApplyRunning, running.id)
	}
	p, ok := r.take(req.PlanID)
	if !ok {
		return nil, ErrUnknownPlan
	}
	if req.Action != p.action.Name {
		return nil, fmt.Errorf("%w: the plan is %s, the apply names %q", ErrPlanMismatch, p.action.Name, req.Action)
	}
	if argv, err := p.action.argv(req.Args); err != nil || !slices.Equal(argv, p.argv) {
		return nil, fmt.Errorf("%w: the plan runs %s", ErrPlanMismatch, display(p.argv))
	}

	if req.Release != p.confirm {
		return nil, fmt.Errorf("%w: %s", ErrReleaseNotConfirmed, p.action.Name)
	}

	current, _, err := r.planID(ctx, p.action, p.args, p.argv)
	if err != nil {
		r.store(req.PlanID, p)
		return nil, err
	}
	if current != req.PlanID {
		return nil, ErrStalePlan
	}

	apply := p.applyArgv()
	return r.launch(ctx, &operation{action: p.action, args: p.args, command: display(apply), changes: true}, func(ctx context.Context, op *operation) {
		op.out, _, op.err = r.run(ctx, p.action, apply, &op.progress)
	}), nil
}

func (r *Runner) store(id string, p storedPlan) {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.now()
	for k, v := range r.plans {
		if !now.Before(v.expires) {
			delete(r.plans, k)
		}
	}
	for len(r.plans) >= maxPlans {
		oldest := ""
		for k, v := range r.plans {
			if oldest == "" || v.expires.Before(r.plans[oldest].expires) {
				oldest = k
			}
		}
		delete(r.plans, oldest)
	}
	r.plans[id] = p
}

// take removes the plan and returns it when it has not expired.
func (r *Runner) take(id string) (storedPlan, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()

	p, ok := r.plans[id]
	delete(r.plans, id)
	return p, ok && r.now().Before(p.expires)
}

// planBasis is what a plan knows about the installation.
type planBasis struct {
	facts map[string]json.RawMessage
	// warning names the failed checks of the status, or is "".
	warning string
	// dryRun is the output of the dry run that gave the facts of a NewRelease
	// action, or nil.
	dryRun *Output
}

// planID returns the id of a plan and the basis of the plan. The id binds the
// facts of the basis.
func (r *Runner) planID(ctx context.Context, a Action, args Args, argv []string) (string, planBasis, error) {
	paths, err := pathDigests(ctx, a, args)
	if err != nil {
		return "", planBasis{}, err
	}
	var basis planBasis
	if a.NewRelease {
		var out Output
		out, basis.facts, err = r.newReleaseFacts(ctx, a, argv)
		basis.dryRun = &out
	} else {
		basis.facts, basis.warning, err = r.facts(ctx, args)
	}
	if err != nil {
		return "", planBasis{}, err
	}
	data, err := json.Marshal(struct {
		Action string                     `json:"action"`
		Argv   []string                   `json:"argv"`
		Paths  map[string]string          `json:"paths"`
		Facts  map[string]json.RawMessage `json:"facts"`
	}{a.Name, argv, paths, basis.facts})
	if err != nil {
		return "", planBasis{}, fmt.Errorf("encode plan: %w", err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:16]), basis, nil
}

// newReleaseFacts runs the dry run of a NewRelease action and returns its
// output and the facts of its data. The data must say that the release is
// not installed and give at least one identifying fact.
func (r *Runner) newReleaseFacts(ctx context.Context, a Action, argv []string) (Output, map[string]json.RawMessage, error) {
	out, e, err := r.run(ctx, a, argv, &capture{})
	if err != nil {
		return Output{}, nil, err
	}
	facts, err := factsOf(e.Data)
	if err != nil {
		return Output{}, nil, err
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(e.Data, &fields)
	if strings.TrimSpace(string(fields[installedFact])) != "false" {
		return Output{}, nil, ErrNoFacts
	}
	return out, facts, nil
}

// summary states the command of a plan and the facts of the installation
// that it changes.
func summary(apply string, facts map[string]json.RawMessage) string {
	var parts []string
	for _, k := range factKeys {
		if v, ok := facts[k]; ok {
			parts = append(parts, k+" "+strings.Trim(string(v), `"`))
		}
	}
	return "Runs " + apply + " on the installation with " + strings.Join(parts, ", ") + "."
}

// facts returns the fields of the status output that identify the installed
// release of the target that args select. A status fails on an installation
// that is not healthy, which is when a repair needs a plan: its facts then
// come with a warning that names the failed checks.
func (r *Runner) facts(ctx context.Context, args Args) (map[string]json.RawMessage, string, error) {
	status, _ := Lookup("status")
	argv, err := status.argv(targetArgs(args))
	if err != nil {
		return nil, "", err
	}
	_, e, runErr := r.run(ctx, status, argv, &capture{})
	if runErr != nil && (ctx.Err() != nil || e.Schema != EnvelopeSchema) {
		return nil, "", runErr
	}

	facts, err := factsOf(e.Data)
	switch {
	case runErr == nil:
		return facts, "", err
	case err != nil:
		return nil, "", runErr
	}
	return facts, unhealthyText(e), nil
}

// unhealthyText names the failed checks of a status that failed.
func unhealthyText(e envelope) string {
	var failed []string
	for _, c := range e.Checks {
		if c.Status == checkFailed {
			failed = append(failed, c.text(checkWidths[0]))
		}
	}
	if len(failed) == 0 {
		failed = []string{clean(firstNonEmpty(e.Error, "the status failed"))}
	}
	text, _ := cutTo("The installation is not healthy:\n"+strings.Join(failed, "\n"), progressBytes, false)
	return text
}

// factsOf returns the facts of the data of an envelope. The data must give
// at least one of identifyingFacts.
func factsOf(data json.RawMessage) (map[string]json.RawMessage, error) {
	var fields map[string]json.RawMessage
	if len(data) == 0 || json.Unmarshal(data, &fields) != nil {
		return nil, ErrNoFacts
	}
	facts := map[string]json.RawMessage{}
	for _, k := range factKeys {
		if v, ok := fields[k]; ok && !emptyJSON(v) {
			facts[k] = v
		}
	}
	if !slices.ContainsFunc(identifyingFacts, func(k string) bool { _, ok := facts[k]; return ok }) {
		return nil, ErrNoFacts
	}
	return facts, nil
}

// emptyJSON reports a JSON null, empty string or zero, which a status gives
// for a fact that it does not know.
func emptyJSON(v json.RawMessage) bool {
	switch strings.TrimSpace(string(v)) {
	case "", "null", `""`, "0":
		return true
	}
	return false
}

// run runs `nullify selfhosted <argv> --output json` in a new command tree.
// The command reads no input. It returns the output, redacted and cut, and
// the envelope as the command printed it. The standard error of the
// command goes to stderr. A command that fails, prints no envelope of
// EnvelopeSchema or prints ok false returns ErrCommandFailed.
func (r *Runner) run(ctx context.Context, a Action, argv []string, stderr *capture) (Output, envelope, error) {
	full := append(append([]string(nil), argv...), "--output", "json")
	out := Output{Command: display(full)}

	group := r.newCommand()
	root := &cobra.Command{Use: "nullify", SilenceUsage: true, SilenceErrors: true}
	root.AddCommand(group)
	root.SetArgs(append([]string{group.Name()}, full...))
	stdout := &capture{}
	root.SetIn(strings.NewReader(""))
	root.SetOut(stdout)
	root.SetErr(stderr)

	runErr := execute(ctx, root)
	raw := strings.TrimSpace(stdout.String())
	var e envelope
	decodeErr := json.Unmarshal([]byte(raw), &e)
	switch {
	case runErr != nil || (decodeErr == nil && e.Schema == EnvelopeSchema && !e.OK):
		reason := firstNonEmpty(e.Error, errorText(runErr))
		detail := reason
		if decodeErr == nil && e.Schema == EnvelopeSchema {
			detail += "\n" + raw
		}
		text, long := cut(clean(strings.TrimSpace(detail+"\n"+stderr.String())), true)
		if long && len(e.Checks) > 0 {
			reason, _ = cutTo(clean(reason), progressBytes, false)
			progress, _ := cutTo(clean(stderr.String()), progressBytes, true)
			text = strings.TrimSpace(reason + "\n" + checksText(e.Checks, MaxOutputBytes-2*progressBytes-2) + "\n" + progress)
		}
		return out, e, fmt.Errorf("%w: %s", ErrCommandFailed, text)
	case decodeErr != nil || e.Schema != EnvelopeSchema:
		text, _ := cut(clean(raw), false)
		return out, e, fmt.Errorf("%w: the command printed no %s JSON: %s", ErrCommandFailed, EnvelopeSchema, text)
	}

	text := clean(raw)
	if json.Valid([]byte(text)) && len(text) <= MaxOutputBytes && !stdout.truncated {
		out.Result = json.RawMessage(text)
		return out, e, nil
	}
	body := strings.Join(e.Output, "\n")
	if len(e.Data) > 0 && body == "" {
		body = string(e.Data)
	}
	body = clean(body)
	if len(e.Checks) > 0 {
		body = strings.TrimSpace(checksText(e.Checks, MaxOutputBytes) + "\n" + body)
	}
	out.Text, out.Truncated = cut(body, a.KeepTail)
	out.Truncated = out.Truncated || len(text) > MaxOutputBytes || stdout.truncated
	return out, e, nil
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// execute runs the command tree and returns a panic of a command as an
// error, so one failed command does not stop the MCP server or the chat.
func execute(ctx context.Context, root *cobra.Command) (err error) {
	defer func() {
		if v := recover(); v != nil {
			err = fmt.Errorf("%w: %v", errPanic, v)
		}
	}()
	return root.ExecuteContext(ctx)
}

func applyArgv(argv []string, extra ...string) []string {
	return append(append(append([]string(nil), argv...), "--apply", "--yes"), extra...)
}

// confirmation returns the value that the preview of an action that cannot be
// undone printed, or "" for any other action.
func confirmation(a Action, preview json.RawMessage) (string, error) {
	if !a.ConfirmRelease {
		return "", nil
	}
	var data struct {
		ConfirmRelease string `json:"confirmRelease"`
	}
	if err := json.Unmarshal(preview, &data); err != nil || data.ConfirmRelease == "" {
		return "", fmt.Errorf("%s: %w", a.Name, ErrNoConfirmation)
	}
	return data.ConfirmRelease, nil
}

// applyArgv returns the command line that applies the plan.
func (p storedPlan) applyArgv() []string {
	if p.confirm == "" {
		return applyArgv(p.argv)
	}
	return applyArgv(p.argv, "--confirm-release="+p.confirm)
}

// clean masks credentials: first the fields and labels that the selfhosted
// redaction knows, then the secrets that the secret scanner finds.
func clean(text string) string {
	text, _ = scanfile.Redact(redact.Text(text))
	return text
}

// cut returns text bounded to MaxOutputBytes on a rune boundary, keeping the
// end of the text when tail is set.
func cut(text string, tail bool) (string, bool) {
	return cutTo(text, MaxOutputBytes, tail)
}

// cutTo returns text bounded to limit bytes on a rune boundary, keeping the
// end of the text when tail is set.
func cutTo(text string, limit int, tail bool) (string, bool) {
	if len(text) <= limit {
		return text, false
	}
	if tail {
		i := len(text) - limit
		for i < len(text) && !utf8.RuneStart(text[i]) {
			i++
		}
		return text[i:], true
	}
	i := limit
	for i > 0 && !utf8.RuneStart(text[i]) {
		i--
	}
	return text[:i], true
}

func display(argv []string) string {
	words := []string{"nullify", "selfhosted"}
	for _, w := range argv {
		if strings.ContainsAny(w, " \t\"'\\$`") {
			w = strconv.Quote(w)
		}
		words = append(words, w)
	}
	return strings.Join(words, " ")
}

// capture keeps the first captureBytes of what is written to it. It is safe
// for one writer and concurrent readers.
type capture struct {
	mu        sync.Mutex
	buf       strings.Builder
	truncated bool
}

func (c *capture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	n := len(p)
	room := captureBytes - c.buf.Len()
	if n > room {
		c.truncated = true
		p = p[:max(room, 0)]
	}
	c.buf.Write(p)
	return n, nil
}

func (c *capture) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.String()
}
