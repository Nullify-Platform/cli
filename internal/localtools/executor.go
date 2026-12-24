package localtools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/nullify-platform/cli/internal/permissions"
)

// preparedCall is a validated call that is ready to run once it has a grant.
type preparedCall struct {
	preview Preview
	run     func(ctx context.Context, progress func(string)) Result
	// change is the file content before and after a write or edit; nil for other calls.
	change *fileChange
}

// fileChange is the content of a file before and after a change. before is nil for a new file. mode and base are
// the permission bits and the hash of the file that the change replaces, and bom is set when the file starts with a
// UTF-8 byte order mark; before and after have no mark.
type fileChange struct {
	path   string
	before []byte
	after  []byte
	mode   *fs.FileMode
	base   *[32]byte
	bom    bool
}

// prompt returns the approval prompt of a prepared call.
func (p preparedCall) prompt(d permissions.Decision) Prompt {
	prompt := Prompt{Preview: p.preview, Decision: d}
	if p.change != nil {
		prompt.Change = &Change{Path: p.change.path, Proposed: string(p.change.after)}
		if p.change.before != nil {
			original := string(p.change.before)
			prompt.Change.Original = &original
		}
	}
	return prompt
}

// tool validates one kind of call. request resolves the paths without reading any file, so the engine can deny a
// call before the tool touches the file system. prepare reads what the preview needs.
type tool interface {
	request(x *executorImpl, raw json.RawMessage) (permissions.Request, error)
	prepare(ctx context.Context, x *executorImpl, d permissions.Decision) (preparedCall, error)
}

type executorImpl struct {
	engine *permissions.Engine
	env    Env

	mu      sync.Mutex // calls run one at a time
	ledger  ledger
	turn    string
	guards  Guards
	notices []string // notices of the current call
}

func newExecutor(engine *permissions.Engine, env Env) *Executor {
	if env.Cwd == "" {
		env.Cwd = env.Root
	}
	return &Executor{impl: &executorImpl{engine: engine, env: env, ledger: ledger{}}}
}

func (x *executorImpl) beginTurn(requestID string) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.turn = requestID
	x.ledger = ledger{}
	x.engine.BeginTurn()
}

// newTool returns a fresh validator for a declared tool name.
func (x *executorImpl) newTool(name string) (tool, bool) {
	if x.env.ReadOnly && !ReadOnlyTool(name) {
		return nil, false
	}
	switch name {
	case toolRead:
		return &readTool{}, true
	case toolWrite:
		return &writeTool{}, true
	case toolEdit:
		return &editTool{}, true
	case toolGlob:
		return &globTool{}, true
	case toolGrep:
		return &grepTool{}, true
	case toolShell:
		if hasShell(x.env.OS) {
			return &shellTool{}, true
		}
	case toolSelfhosted:
		if x.env.Selfhosted != nil {
			return &selfhostedTool{}, true
		}
	default:
		if x.env.Browser != nil {
			return newBrowserTool(name)
		}
	}
	return nil, false
}

func (x *executorImpl) handle(ctx context.Context, call Call, asker Asker, progress func(string)) Result {
	x.mu.Lock()
	defer x.mu.Unlock()

	x.notices = nil
	r := x.handleCall(ctx, call, asker, progress)
	r.Notices = append(r.Notices, x.notices...)
	return r
}

func (x *executorImpl) handleCall(ctx context.Context, call Call, asker Asker, progress func(string)) Result {
	// Checks before the call is looked at.
	if r, ok := checkTimeLeft(ctx); !ok {
		return r
	}
	if !x.env.ReadOnly {
		if err := x.checkTrust(); err != nil {
			return deniedResult("This folder is not trusted, so local tools cannot run here.", "Not trusted")
		}
	}
	if call.ID == "" || len(call.ID) > maxCallIDLen {
		return errorResult(fmt.Errorf("%w: the call ID must have 1 to %d characters", ErrInvalidInput, maxCallIDLen))
	}
	if len(call.Input) > maxInputBytes {
		return errorResult(fmt.Errorf("%w: the input is over %d bytes", ErrInvalidInput, maxInputBytes))
	}
	t, ok := x.newTool(call.Name)
	if !ok {
		return errorResult(fmt.Errorf("%w %q. Local tools: %s", ErrUnknownTool, call.Name, x.declaredNames()))
	}

	// Validate, decide, prepare.
	req, err := t.request(x, call.Input)
	if errors.Is(err, ErrCommandTooLong) {
		return deniedResult(fmt.Sprintf("local_%s: %s", call.Name, err), "Denied: the command is too long to show")
	}
	if err != nil {
		return errorResult(fmt.Errorf("local_%s: %w", call.Name, err))
	}
	d, grant := x.engine.Decide(ctx, call.ID, req)
	if d.Behavior == permissions.Deny {
		return deniedResult(denialText(d), "Denied: "+d.Reason)
	}
	p, err := t.prepare(ctx, x, d)
	if err != nil {
		err = fmt.Errorf("local_%s: %w", call.Name, err)
		if d.Behavior != permissions.Ask || req.Tool == permissions.ToolSelfhosted || req.Tool == permissions.ToolBrowser {
			return errorResult(err)
		}
		p = x.unprepared(call.Name, req, err)
	}
	if r, stop := x.guard(ctx, call, req, &d, p); stop {
		return r
	}

	var edited *string
	if d.Behavior == permissions.Ask {
		var r Result
		grant, edited, r, ok = x.askUser(ctx, call, req, d, p, asker)
		if !ok {
			return r
		}
	}
	if grant == nil || grant.CallID() != call.ID {
		return errorResult(errors.New("internal error: the call has no matching approval"))
	}
	if edited != nil && p.change != nil {
		if r, stop := x.guardEditorChange(ctx, call, req, p, *edited, asker); stop {
			return r
		}
	}
	if r, ok := checkTimeLeft(ctx); !ok {
		return r
	}
	var r Result
	if edited != nil && p.change != nil {
		r = x.commitEdited(*p.change, *edited)
	} else {
		r = p.run(ctx, progress)
	}
	r.Ran = !r.notStarted
	r.notStarted = false
	if r.Ran {
		x.postToolUse(ctx, call, &r)
	}
	return r
}

// unprepared returns a call that could not be prepared and needs approval. Its preview shows only the tool and the
// path of the request, and it returns err after the user approves it. Thus the model gets no facts about the file
// system before approval.
func (x *executorImpl) unprepared(name string, req permissions.Request, err error) preparedCall {
	subject := ""
	if len(req.Paths) > 0 {
		subject = x.changeSubject(req.Paths[0].Requested, req.Paths[0].Resolved)
	}
	preview := Preview{Kind: PreviewSearch, Title: "Search file contents", Subject: subject, Label: "Search(" + subject + ")"}
	switch name {
	case toolRead:
		preview = Preview{Kind: PreviewRead, Title: "Read file", Subject: subject, Label: "Read(" + subject + ")"}
	case toolWrite:
		preview = Preview{Kind: PreviewWrite, Title: "Write file", Subject: subject, Label: "Write(" + subject + ")"}
	case toolEdit:
		preview = Preview{Kind: PreviewEdit, Title: "Edit file", Subject: subject, Label: "Update(" + subject + ")"}
	case toolGlob:
		preview = Preview{Kind: PreviewSearch, Title: "Find files", Subject: subject, Label: "Search(" + subject + ")"}
	}
	return preparedCall{
		preview: preview,
		run: func(context.Context, func(string)) Result {
			r := errorResult(err)
			r.notStarted = true
			return r
		},
	}
}

// askUser shows the approval panel. The panel closes approvalMargin before the server stops waiting. edited is the
// content of a write or edit that the user accepted in the editor, or nil.
func (x *executorImpl) askUser(ctx context.Context, call Call, req permissions.Request, d permissions.Decision,
	p preparedCall, asker Asker) (grant *permissions.Grant, edited *string, r Result, ok bool) {
	if asker == nil {
		return nil, nil, deniedResult("This action needs the user's approval, and approval is not possible here.",
			"Needs approval"), false
	}
	askCtx := ctx
	if deadline, ok := ctx.Deadline(); ok {
		var cancel context.CancelFunc
		askCtx, cancel = context.WithDeadline(ctx, deadline.Add(-approvalMargin))
		defer cancel()
	}
	ans, err := asker.Ask(askCtx, p.prompt(d))
	switch {
	case ctx.Err() != nil:
		return nil, nil, deniedResult("Interrupted by the user.", "Interrupted"), false
	case askCtx.Err() != nil:
		return nil, nil, deniedResult("The approval timed out.", "Approval timed out"), false
	case err != nil:
		return nil, nil, deniedResult("The approval could not be shown: "+err.Error(), "Approval failed"), false
	case !ans.Allow:
		out := "The user declined this action."
		if fb := strings.TrimSpace(ans.Feedback); fb != "" {
			out += "\nUser's instructions: " + fb
		}
		return nil, nil, deniedResult(out, "Declined"), false
	}
	grant, err = x.engine.Approve(call.ID, req, d, ans.Suggestion)
	if err != nil {
		return nil, nil, deniedResult("Permission denied: "+err.Error(), "Denied"), false
	}
	return grant, ans.Content, Result{}, true
}

func denialText(d permissions.Decision) string {
	text := "Permission denied: " + d.Reason
	if d.Rule != nil || d.Source == permissions.SourceNullify {
		text += " Do not retry; ask the user if this is needed."
	}
	return text
}

// checkTimeLeft refuses to start work with less than minTimeLeft before the server stops waiting.
func checkTimeLeft(ctx context.Context) (Result, bool) {
	if ctx.Err() != nil {
		return deniedResult("Interrupted by the user.", "Interrupted"), false
	}
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < minTimeLeft {
		return deniedResult("There is no time left to run this tool before the reply times out.", "No time left"), false
	}
	return Result{}, true
}

// checkTrust confirms that the working directory is still trusted and belongs to the root the executor uses.
func (x *executorImpl) checkTrust() error {
	st, err := permissions.CheckTrust(x.env.Home, x.env.Cwd)
	if err != nil {
		return err
	}
	root, err := filepath.EvalSymlinks(x.env.Root)
	if err != nil {
		return err
	}
	if !st.Trusted || st.Root != root {
		return errors.New("not trusted")
	}
	return nil
}

func (x *executorImpl) declaredNames() string {
	var names []string
	for _, d := range definitions(x.env) {
		names = append(names, "local_"+d.Name)
	}
	return strings.Join(names, ", ")
}

func errorResult(err error) Result {
	msg := err.Error()
	return Result{Output: msg, Outcome: OutcomeError, Summary: cutRunes(displaySafe(msg, false), labelMaxRunes)}
}

func deniedResult(output, summary string) Result {
	return Result{Output: output, Outcome: OutcomeDenied, Summary: cutRunes(displaySafe(summary, false), labelMaxRunes)}
}

func okResult(output, summary string) Result {
	return Result{Output: output, Outcome: OutcomeOK, Summary: summary, Ran: true}
}

// resolve returns the absolute requested path and the path with links resolved.
func (x *executorImpl) resolve(p string) (requested, resolved string, err error) {
	switch {
	case p == "~":
		p = x.env.Home
	case strings.HasPrefix(p, "~/"):
		p = filepath.Join(x.env.Home, p[2:])
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(x.env.Cwd, p)
	}
	requested = filepath.Clean(p)
	resolved, err = permissions.ResolvePath(requested)
	if err != nil {
		return "", "", err
	}
	return requested, resolved, nil
}

// displayPath shows a path relative to the working directory when it is inside it, else with ~ for the home folder.
func (x *executorImpl) displayPath(p string) string {
	if rel, err := filepath.Rel(x.env.Cwd, p); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return displaySafe(filepath.ToSlash(rel), false)
	}
	if rel, err := filepath.Rel(x.env.Home, p); err == nil && !strings.HasPrefix(rel, "..") {
		return displaySafe("~/"+filepath.ToSlash(rel), false)
	}
	return displaySafe(p, false)
}

// changeSubject returns the display path of a change. When a link sends the change to a file at another place, it
// adds that file after an arrow, so the user sees the file that is written.
func (x *executorImpl) changeSubject(requested, resolved string) string {
	display := x.displayPath(requested)
	from, errFrom := filepath.Rel(x.env.Root, requested)
	to, errTo := filepath.Rel(x.writeBase(), resolved)
	if requested == resolved || (errFrom == nil && errTo == nil && from == to) {
		return display
	}
	return display + " → " + x.displayPath(resolved)
}

// writeBase is the folder that writes are confined to: the trusted root.
func (x *executorImpl) writeBase() string {
	if r, err := filepath.EvalSymlinks(x.env.Root); err == nil {
		return r
	}
	return x.env.Root
}
