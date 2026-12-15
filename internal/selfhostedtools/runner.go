package selfhostedtools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/nullify-platform/cli/internal/scanfile"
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

// factKeys are the fields of the status output that identify the installed
// release. A plan is stale when one of them changes.
var factKeys = []string{"release", "namespace", "revision", "version", "chartVersion", "licenseId", "migrationVersion", "maintenance"}

// NewCommand returns a new `nullify selfhosted` command group.
type NewCommand func() *cobra.Command

// Output is the result of one command.
type Output struct {
	// Command is the command that ran, as a person would type it.
	Command string `json:"command"`
	// Result is the JSON output of the command.
	Result json.RawMessage `json:"result,omitempty"`
	// Text is the output when it is not JSON, or when it was cut.
	Text string `json:"text,omitempty"`
	// Truncated is set when the output was cut to MaxOutputBytes.
	Truncated bool `json:"truncated,omitempty"`
}

// Plan is the dry run of a write action. Apply runs it with its ID.
type Plan struct {
	ID        string    `json:"plan_id"`
	Action    string    `json:"action"`
	Apply     string    `json:"apply_command"`
	ExpiresAt time.Time `json:"expires_at"`
	Preview   Output    `json:"preview"`
}

type storedPlan struct {
	action  Action
	args    Args
	argv    []string
	expires time.Time
}

// Runner runs the selfhosted commands in this process. It is safe for
// concurrent use; applies run one at a time.
type Runner struct {
	newCommand NewCommand
	now        func() time.Time

	applyMu sync.Mutex

	mu    sync.Mutex
	plans map[string]storedPlan
}

// NewRunner returns a runner that builds each command tree with newCommand.
func NewRunner(newCommand NewCommand) *Runner {
	return &Runner{newCommand: newCommand, now: time.Now, plans: map[string]storedPlan{}}
}

// Read runs a read action.
func (r *Runner) Read(ctx context.Context, name string, args Args) (Output, error) {
	a, ok := Lookup(name)
	switch {
	case !ok:
		return Output{}, fmt.Errorf("%w %q", ErrUnknownAction, name)
	case a.Write:
		return Output{}, fmt.Errorf("%s: %w", name, ErrWriteAction)
	}
	argv, err := a.argv(args)
	if err != nil {
		return Output{}, err
	}
	return r.exec(ctx, a, argv)
}

// Plan runs the dry run of a write action and returns a plan. The plan ID is
// a hash of the action, its arguments and the facts of the installed release.
func (r *Runner) Plan(ctx context.Context, name string, args Args) (Plan, error) {
	a, ok := Lookup(name)
	switch {
	case !ok:
		return Plan{}, fmt.Errorf("%w %q", ErrUnknownAction, name)
	case !a.Write:
		return Plan{}, fmt.Errorf("%s: %w", name, ErrReadAction)
	}
	argv, err := a.argv(args)
	if err != nil {
		return Plan{}, err
	}

	id, err := r.planID(ctx, a, args, argv)
	if err != nil {
		return Plan{}, err
	}
	preview, err := r.exec(ctx, a, argv)
	if err != nil {
		return Plan{}, err
	}

	expires := r.now().Add(planTTL)
	r.store(id, storedPlan{action: a, args: args, argv: argv, expires: expires})
	return Plan{ID: id, Action: a.Name, Apply: display(applyArgv(argv)), ExpiresAt: expires, Preview: preview}, nil
}

// Apply runs a plan with --apply. A plan runs at most once. Apply refuses a
// plan that this runner did not make, that expired, or whose installed
// release changed after the plan.
func (r *Runner) Apply(ctx context.Context, id string, confirm bool) (Output, error) {
	if !confirm {
		return Output{}, ErrNotConfirmed
	}
	r.applyMu.Lock()
	defer r.applyMu.Unlock()

	p, ok := r.take(id)
	if !ok {
		return Output{}, ErrUnknownPlan
	}
	current, err := r.planID(ctx, p.action, p.args, p.argv)
	if err != nil {
		return Output{}, err
	}
	if current != id {
		return Output{}, ErrStalePlan
	}
	return r.exec(ctx, p.action, applyArgv(p.argv))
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

func (r *Runner) planID(ctx context.Context, a Action, args Args, argv []string) (string, error) {
	facts, err := r.facts(ctx, args)
	if err != nil {
		return "", err
	}
	data, err := json.Marshal(struct {
		Action string                     `json:"action"`
		Argv   []string                   `json:"argv"`
		Facts  map[string]json.RawMessage `json:"facts"`
	}{a.Name, argv, facts})
	if err != nil {
		return "", fmt.Errorf("encode plan: %w", err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:16]), nil
}

// facts returns the fields of the status output that identify the installed
// release of the target that args select.
func (r *Runner) facts(ctx context.Context, args Args) (map[string]json.RawMessage, error) {
	status, _ := Lookup("status")
	target := Args{}
	for _, p := range targetParams {
		if v, ok := args[p.Name]; ok {
			target[p.Name] = v
		}
	}
	argv, err := status.argv(target)
	if err != nil {
		return nil, err
	}
	out, err := r.exec(ctx, status, argv)
	if err != nil {
		return nil, err
	}

	var fields map[string]json.RawMessage
	if out.Result == nil || json.Unmarshal(out.Result, &fields) != nil {
		return nil, ErrNoFacts
	}
	facts := map[string]json.RawMessage{}
	for _, k := range factKeys {
		if v, ok := fields[k]; ok {
			facts[k] = v
		}
	}
	if len(facts) == 0 {
		return nil, ErrNoFacts
	}
	return facts, nil
}

// exec runs `nullify selfhosted <argv> --output json` in a new command tree.
// The command reads no input. Its output is redacted, then cut.
func (r *Runner) exec(ctx context.Context, a Action, argv []string) (Output, error) {
	full := append(append([]string(nil), argv...), "--output", "json")
	out := Output{Command: display(full)}

	group := r.newCommand()
	root := &cobra.Command{Use: "nullify", SilenceUsage: true, SilenceErrors: true}
	root.AddCommand(group)
	root.SetArgs(append([]string{group.Name()}, full...))
	stdout, stderr := &capture{}, &capture{}
	root.SetIn(strings.NewReader(""))
	root.SetOut(stdout)
	root.SetErr(stderr)

	if err := execute(ctx, root); err != nil {
		detail := clean(strings.TrimSpace(err.Error() + "\n" + stderr.String()))
		text, _ := cut(detail, true)
		return out, fmt.Errorf("%w: %s", ErrCommandFailed, text)
	}

	text := clean(stdout.String())
	if json.Valid([]byte(text)) && len(text) <= MaxOutputBytes && !stdout.truncated {
		out.Result = json.RawMessage(text)
		return out, nil
	}
	out.Text, out.Truncated = cut(text, a.KeepTail)
	out.Truncated = out.Truncated || stdout.truncated
	return out, nil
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

func applyArgv(argv []string) []string {
	return append(append([]string(nil), argv...), "--apply", "--yes")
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
	if len(text) <= MaxOutputBytes {
		return text, false
	}
	if tail {
		i := len(text) - MaxOutputBytes
		for i < len(text) && !utf8.RuneStart(text[i]) {
			i++
		}
		return text[i:], true
	}
	i := MaxOutputBytes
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

// capture keeps the first captureBytes of what is written to it.
type capture struct {
	buf       strings.Builder
	truncated bool
}

func (c *capture) Write(p []byte) (int, error) {
	n := len(p)
	room := captureBytes - c.buf.Len()
	if n > room {
		c.truncated = true
		p = p[:max(room, 0)]
	}
	c.buf.Write(p)
	return n, nil
}

func (c *capture) String() string { return c.buf.String() }
