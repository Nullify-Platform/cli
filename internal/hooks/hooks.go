// Package hooks runs the user's hook commands at points of a chat session, in the model of Claude Code hooks:
// PreToolUse, PostToolUse, UserPromptSubmit and Stop. Hooks come from the "hooks" key of ~/.nullify/settings.json,
// <project>/.nullify/settings.json and <project>/.nullify/settings.local.json. The project settings files load only
// in a folder that the user trusts. A hook in the project settings file can come from a cloned repository, so it runs
// only after the user approved that exact command and the content of the project files that the command runs.
package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
)

// Event is a point in a session where hooks run.
type Event string

const (
	PreToolUse       Event = "PreToolUse"
	PostToolUse      Event = "PostToolUse"
	UserPromptSubmit Event = "UserPromptSubmit"
	Stop             Event = "Stop"
)

var events = []Event{PreToolUse, PostToolUse, UserPromptSubmit, Stop}

// Source is the settings file a hook comes from.
type Source string

const (
	SourceManaged Source = "managed" // the organisation's managed settings; runs first and needs no approval
	SourceUser    Source = "user"    // ~/.nullify/settings.json
	SourceProject Source = "project" // <project>/.nullify/settings.json, committed with the project
	SourceLocal   Source = "local"   // <project>/.nullify/settings.local.json
)

const (
	defaultTimeout   = 60 * time.Second
	maxTimeout       = 10 * time.Minute
	maxSettingsBytes = 1 << 20
)

var (
	// ErrInvalidSettings is returned for a hooks section that cannot be read.
	ErrInvalidSettings = errors.New("invalid hooks settings")
	// ErrNotProjectHook is returned by Approve for a hook that needs no approval.
	ErrNotProjectHook = errors.New("only project hooks need approval")
	// ErrUnsafeCommand is returned by Approve for a command with control or invisible characters, which can make a
	// terminal show a command that is not the one that runs.
	ErrUnsafeCommand = errors.New("the command holds control or invisible characters")
)

// Hook is one hook command.
type Hook struct {
	Event   Event
	Matcher string
	Command string
	Timeout time.Duration
	Source  Source
	File    string
	// Approved is false for a project hook that the user did not approve yet. Such a hook does not run.
	Approved bool
	// Pinned are the files in the project folder that the command names as a path, relative to the project folder.
	// The approval of a project hook covers their content, so a change to one of them needs a new approval.
	Pinned []string
	// Changed is true for a project hook whose command the user approved before, when the content of a pinned file
	// is not the content that the user approved.
	Changed bool

	match *regexp.Regexp
	pins  []pin
}

// Config configures Load.
type Config struct {
	Home string
	// Root is the project folder: the trusted root.
	Root string
	// SessionID is sent to every hook as session_id.
	SessionID string
	// Managed is the hooks key of the organisation's managed settings, or nil. Managed hooks run first and need no
	// approval.
	Managed json.RawMessage
	// ManagedFile is the managed settings file of Managed, for messages.
	ManagedFile string
	// ManagedOnly runs only the managed hooks: the hooks of the user, project and local settings do not run.
	ManagedOnly bool
	// Trusted reads the user's settings file and the project and local settings files of Root. Set it only when the
	// user trusts Root, or to list the hooks for approval. Without it, only the managed hooks load: every other hook
	// runs in Root with NULLIFY_PROJECT_DIR set, so even the user's own hook could run a script of the repository.
	Trusted bool
}

// Runner runs hooks. It is safe for concurrent use.
type Runner struct {
	cfg   Config
	hooks []Hook

	mu        sync.Mutex
	project   bool            // the project settings files were read
	approvals approvals       // the approvals of the project hooks; Approve replaces it, and never changes its maps
	notices   []string        // problems to report in the next run of hooks
	warned    map[string]bool // unapproved hooks already reported in this session
}

type settingsFile struct {
	Hooks map[string][]struct {
		Matcher string `json:"matcher"`
		Hooks   []struct {
			Type    string `json:"type"`
			Command string `json:"command"`
			Timeout *int   `json:"timeout"`
		} `json:"hooks"`
	} `json:"hooks"`
}

// Load reads the managed hooks and, with Trusted, the hooks of the settings files: the user's and the project and
// local settings files of Root. A settings file with an invalid hooks section returns an error that names the file.
// With ManagedOnly, the settings files are not read.
func Load(cfg Config) (*Runner, error) {
	r := &Runner{cfg: cfg, warned: map[string]bool{}}
	if len(cfg.Managed) > 0 {
		managed, err := parseHooks(cfg.ManagedFile, SourceManaged, []byte(`{"hooks":`+string(cfg.Managed)+`}`))
		if err != nil {
			return nil, err
		}
		for _, h := range managed {
			h.Approved = true
			r.hooks = append(r.hooks, h)
		}
	}
	if cfg.ManagedOnly || !cfg.Trusted {
		return r, nil
	}
	user, project, approved, err := r.settingsHooks()
	if err != nil {
		return nil, err
	}
	r.hooks, r.project, r.approvals = append(append(r.hooks, user...), project...), true, approved
	return r, nil
}

// settingsHooks reads the hooks of the user's settings file and of the project and local settings files.
func (r *Runner) settingsHooks() (user, project []Hook, approved approvals, err error) {
	user, err = readHooks(filepath.Join(r.cfg.Home, ".nullify", "settings.json"), SourceUser)
	if err != nil {
		return nil, nil, approvals{}, err
	}
	for i := range user {
		user[i].Approved = true
	}
	project, approved, err = r.projectHooks()
	if err != nil {
		return nil, nil, approvals{}, err
	}
	return user, project, approved, nil
}

// TrustProject loads the hooks of the user's settings file and of the project and local settings files, after the
// user trusted the project folder. It does nothing when they are loaded already, or with ManagedOnly. When a settings
// file cannot be read, these hooks stay off and the next run of hooks reports why in its notices.
func (r *Runner) TrustProject() {
	r.mu.Lock()
	if r.project || r.cfg.ManagedOnly {
		r.mu.Unlock()
		return
	}
	r.project = true
	r.mu.Unlock()

	user, project, approved, err := r.settingsHooks()

	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		r.notices = append(r.notices, "Your hooks and the project hooks are off, because they could not be read: "+err.Error())
		return
	}
	r.hooks, r.approvals = append(append(r.hooks, user...), project...), approved
}

// projectHooks reads the hooks of the project and local settings files. A project hook runs only after the user
// approved it. A hook in the local settings file needs approval too, unless git confirms that it does not track the
// file.
func (r *Runner) projectHooks() ([]Hook, approvals, error) {
	approved, err := readApprovals(r.cfg.Home)
	if err != nil {
		return nil, approvals{}, err
	}
	local := filepath.Join(r.cfg.Root, ".nullify", "settings.local.json")
	localSource := SourceProject
	if untracked(r.cfg.Root, local) {
		localSource = SourceLocal
	}
	files := []struct {
		path   string
		source Source
	}{
		{filepath.Join(r.cfg.Root, ".nullify", "settings.json"), SourceProject},
		{local, localSource},
	}

	var out []Hook
	for _, f := range files {
		hooks, err := readHooks(f.path, f.source)
		if err != nil {
			return nil, approvals{}, err
		}
		for _, h := range hooks {
			if h.Source == SourceProject {
				h = r.current(h, approved)
			} else {
				h.Approved = true
			}
			out = append(out, h)
		}
	}
	return out, approved, nil
}

// current returns the project hook h with its pinned files and its approval as they are now. When a file that h runs
// changed after the user approved h, h is not approved and Changed is true.
func (r *Runner) current(h Hook, approved approvals) Hook {
	h.pins = pinnedFiles(r.cfg.Root, h.Command)
	h.Pinned = nil
	for _, p := range h.pins {
		h.Pinned = append(h.Pinned, p.rel)
	}
	h.Approved = approved.keys[approvalKey(r.cfg.Root, h)]
	h.Changed = !h.Approved && approved.commands[commandKey(r.cfg.Root, h)]
	return h
}

// untracked reports whether git confirms that it does not track file. A local settings file that is committed can
// come from a cloned repository, so its hooks need approval as project hooks do. When git cannot tell, for example
// in a folder that is not a git repository, the file counts as tracked.
func untracked(root, file string) bool {
	if _, err := os.Lstat(file); err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", "-c", "core.fsmonitor=false", "-C", root, "ls-files", "--error-unmatch", "--", file)
	cmd.Env = append(os.Environ(), "GIT_OPTIONAL_LOCKS=0", "GIT_TERMINAL_PROMPT=0")
	var exitErr *exec.ExitError
	return errors.As(cmd.Run(), &exitErr) && exitErr.ExitCode() == 1
}

func readHooks(path string, source Source) ([]Hook, error) {
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrInvalidSettings, path, err)
	}
	if !info.Mode().IsRegular() || info.Size() > maxSettingsBytes {
		return nil, fmt.Errorf("%w: %s: not a regular file of at most %d bytes", ErrInvalidSettings, path, maxSettingsBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrInvalidSettings, path, err)
	}
	return parseHooks(path, source, data)
}

// parseHooks reads the hooks key of the settings in data, which come from path.
func parseHooks(path string, source Source, data []byte) ([]Hook, error) {
	var s settingsFile
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrInvalidSettings, path, err)
	}

	var out []Hook
	for _, ev := range events {
		for _, group := range s.Hooks[string(ev)] {
			match, err := compileMatcher(group.Matcher)
			if err != nil {
				return nil, fmt.Errorf("%w: %s: %s matcher %q: %w", ErrInvalidSettings, path, ev, group.Matcher, err)
			}
			for _, h := range group.Hooks {
				if h.Type != "command" || strings.TrimSpace(h.Command) == "" {
					return nil, fmt.Errorf("%w: %s: %s hooks need type \"command\" and a command", ErrInvalidSettings, path, ev)
				}
				timeout := defaultTimeout
				if h.Timeout != nil {
					timeout = min(time.Duration(*h.Timeout)*time.Second, maxTimeout)
				}
				if timeout <= 0 {
					return nil, fmt.Errorf("%w: %s: %s timeout must be a positive number of seconds", ErrInvalidSettings, path, ev)
				}
				out = append(out, Hook{Event: ev, Matcher: group.Matcher, Command: h.Command, Timeout: timeout,
					Source: source, File: path, match: match})
			}
		}
	}
	for name := range s.Hooks {
		if !knownEvent(name) {
			return nil, fmt.Errorf("%w: %s: unknown hook event %q (use PreToolUse, PostToolUse, UserPromptSubmit or Stop)",
				ErrInvalidSettings, path, name)
		}
	}
	return out, nil
}

func knownEvent(name string) bool {
	for _, ev := range events {
		if string(ev) == name {
			return true
		}
	}
	return false
}

func compileMatcher(m string) (*regexp.Regexp, error) {
	if m == "" || m == "*" {
		return nil, nil
	}
	return regexp.Compile("^(?:" + m + ")$")
}

// toolNames maps the names of the local tools to the names of the Claude Code tools, so hooks written for Claude
// Code match.
var toolNames = map[string]string{"read": "Read", "write": "Write", "edit": "Edit", "glob": "Glob", "grep": "Grep", "shell": "Bash"}

func (h Hook) matches(tool string) bool {
	if h.match == nil {
		return true
	}
	return h.match.MatchString(tool) || h.match.MatchString(toolNames[tool])
}

// Hooks returns every hook, in the order they run.
func (r *Runner) Hooks() []Hook {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Hook(nil), r.hooks...)
}

// Pending returns the project hooks that the user has not approved.
func (r *Runner) Pending() []Hook {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []Hook
	for _, h := range r.hooks {
		if !h.Approved {
			out = append(out, h)
		}
	}
	return out
}

// Approve records that the user approved a project hook, and lets it run in this session. The approval covers the
// content of the pinned files of h. Before each run, the pinned files are read again, and a hook whose files changed
// does not run. It refuses a command for which CheckCommand fails.
func (r *Runner) Approve(h Hook) error {
	if h.Source != SourceProject {
		return ErrNotProjectHook
	}
	if err := CheckCommand(h.Command); err != nil {
		return err
	}
	if err := saveApproval(r.cfg.Home, r.cfg.Root, h); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.approvals = r.approvals.with(approvalKey(r.cfg.Root, h), commandKey(r.cfg.Root, h))
	for i := range r.hooks {
		if approvalKey(r.cfg.Root, r.hooks[i]) == approvalKey(r.cfg.Root, h) {
			r.hooks[i].Approved, r.hooks[i].Changed = true, false
		}
	}
	return nil
}

// Result is what the hooks of one event decided.
type Result struct {
	// Block stops the action: the tool call, the prompt or the end of the reply. Reason says why.
	Block bool
	// Ask makes a tool call ask the user, even when a rule allows it. PreToolUse only.
	Ask    bool
	Reason string
	// Context is extra text for the model.
	Context string
	// Notices are messages for the user, such as a hook that failed or a project hook that is not approved.
	Notices []string
}

// PreToolUse runs the PreToolUse hooks that match tool. A hook blocks the call with exit code 2, or with
// permissionDecision "deny" or decision "block" in its JSON output; "ask" makes the call ask the user. "allow" does
// not skip the user's approval.
func (r *Runner) PreToolUse(ctx context.Context, tool string, input json.RawMessage) Result {
	return r.run(ctx, PreToolUse, tool, map[string]any{"tool_name": claudeName(tool), "tool_input": input})
}

// PostToolUse runs the PostToolUse hooks that match tool, after the tool ran. Their output and the reason of a
// block go to the model as extra context.
func (r *Runner) PostToolUse(ctx context.Context, tool string, input json.RawMessage, response string) Result {
	return r.run(ctx, PostToolUse, tool, map[string]any{"tool_name": claudeName(tool), "tool_input": input,
		"tool_response": response})
}

// UserPromptSubmit runs the UserPromptSubmit hooks before a prompt is sent. Block stops the prompt; Context is
// text to add to it.
func (r *Runner) UserPromptSubmit(ctx context.Context, prompt string) (Result, error) {
	return r.run(ctx, UserPromptSubmit, "", map[string]any{"prompt": prompt}), nil
}

// Stop runs the Stop hooks when a reply ends. Block asks for the reply to go on, with Reason as the instruction.
func (r *Runner) Stop(ctx context.Context, chatID string) (Result, error) {
	return r.run(ctx, Stop, "", map[string]any{"chat_id": chatID, "stop_hook_active": false}), nil
}

func claudeName(tool string) string {
	if n, ok := toolNames[tool]; ok {
		return n
	}
	return tool
}

func (r *Runner) run(ctx context.Context, ev Event, tool string, fields map[string]any) Result {
	var res Result
	r.mu.Lock()
	hooks := append([]Hook(nil), r.hooks...)
	approved := r.approvals
	res.Notices, r.notices = r.notices, nil
	r.mu.Unlock()

	fields["session_id"] = r.cfg.SessionID
	fields["cwd"] = r.cfg.Root
	fields["hook_event_name"] = string(ev)
	input, err := json.Marshal(fields)
	if err != nil {
		res.Notices = append(res.Notices, fmt.Sprintf("%s hooks did not run: %s", ev, err))
		return res
	}

	for i, h := range hooks {
		if h.Event != ev || ((ev == PreToolUse || ev == PostToolUse) && !h.matches(tool)) {
			continue
		}
		if h.Source == SourceProject {
			h = r.current(h, approved)
			r.mu.Lock()
			r.hooks[i] = h
			r.mu.Unlock()
		}
		if !h.Approved {
			r.warnUnapproved(&res, h)
			continue
		}
		out := r.exec(ctx, h, input)
		res.merge(out)
		if res.Block {
			break
		}
	}
	return res
}

func (r *Runner) warnUnapproved(res *Result, h Hook) {
	key := approvalKey(r.cfg.Root, h)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.warned[key] {
		return
	}
	r.warned[key] = true
	why := "you have not approved it"
	switch {
	case h.Changed && len(h.Pinned) > 0:
		why = "a file that it runs changed after you approved it (" + strings.Join(h.Pinned, ", ") + ")"
	case h.Changed:
		why = "a file that it ran is gone or changed after you approved it"
	}
	res.Notices = append(res.Notices, fmt.Sprintf("A %s hook in %s did not run, because %s: %s. "+
		"Run 'nullify hooks approve' in this project to review it.", h.Event, displayFile(r.cfg.Root, h.File), why, oneLine(h.Command)))
}

// CheckCommand returns ErrUnsafeCommand for a command with a character that a terminal does not show as itself:
// a control character other than tab and newline, or an invisible or bidirectional formatting character.
func CheckCommand(command string) error {
	unsafe := strings.ContainsFunc(command, func(r rune) bool {
		return r != '\n' && r != '\t' && r != ' ' && !unicode.IsPrint(r)
	})
	if unsafe {
		return ErrUnsafeCommand
	}
	return nil
}

func (res *Result) merge(o Result) {
	res.Block = res.Block || o.Block
	res.Ask = res.Ask || o.Ask
	res.Reason = joinText(res.Reason, o.Reason, " ")
	res.Context = joinText(res.Context, o.Context, "\n")
	res.Notices = append(res.Notices, o.Notices...)
}

func joinText(a, b, sep string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	return a + sep + b
}

func displayFile(root, file string) string {
	if rel, err := filepath.Rel(root, file); err == nil && !strings.HasPrefix(rel, "..") {
		return filepath.ToSlash(rel)
	}
	return file
}

func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len([]rune(s)) > 200 {
		s = string([]rune(s)[:200]) + "…"
	}
	return s
}

// hookOutput is the JSON that a hook can write to stdout, as in Claude Code.
type hookOutput struct {
	Continue           *bool  `json:"continue"`
	StopReason         string `json:"stopReason"`
	Decision           string `json:"decision"`
	Reason             string `json:"reason"`
	AdditionalContext  string `json:"additionalContext"`
	HookSpecificOutput struct {
		PermissionDecision       string `json:"permissionDecision"`
		PermissionDecisionReason string `json:"permissionDecisionReason"`
		AdditionalContext        string `json:"additionalContext"`
	} `json:"hookSpecificOutput"`
}

// interpret turns the exit code and output of a hook into a Result.
func interpret(h Hook, code int, stdout, stderr string) Result {
	name := oneLine(h.Command)
	switch code {
	case 0:
	case 2:
		reason := strings.TrimSpace(stderr)
		if reason == "" {
			reason = "the hook " + name + " stopped it"
		}
		if h.Event == PostToolUse {
			return Result{Context: "A hook reported: " + reason}
		}
		return Result{Block: true, Reason: reason}
	default:
		return Result{Notices: []string{fmt.Sprintf("The %s hook %s failed with exit code %d: %s", h.Event, name, code,
			oneLine(strings.TrimSpace(stderr)))}}
	}

	trimmed := strings.TrimSpace(stdout)
	var out hookOutput
	if !strings.HasPrefix(trimmed, "{") || json.Unmarshal([]byte(trimmed), &out) != nil {
		if h.Event == PostToolUse || h.Event == UserPromptSubmit {
			return Result{Context: trimmed}
		}
		return Result{}
	}

	res := Result{Context: joinText(out.AdditionalContext, out.HookSpecificOutput.AdditionalContext, "\n")}
	if out.Continue != nil && !*out.Continue {
		res.Block, res.Reason = true, joinText(out.StopReason, out.Reason, " ")
	}
	switch strings.ToLower(out.Decision) {
	case "block", "deny":
		res.Block, res.Reason = true, joinText(res.Reason, out.Reason, " ")
	}
	switch strings.ToLower(out.HookSpecificOutput.PermissionDecision) {
	case "deny":
		res.Block, res.Reason = true, joinText(res.Reason, out.HookSpecificOutput.PermissionDecisionReason, " ")
	case "ask":
		res.Ask, res.Reason = true, joinText(res.Reason, out.HookSpecificOutput.PermissionDecisionReason, " ")
	}
	if h.Event == PostToolUse && res.Block {
		res.Block, res.Context = false, joinText(res.Context, "A hook reported: "+res.Reason, "\n")
		res.Reason = ""
	}
	if res.Block && res.Reason == "" {
		res.Reason = "the hook " + name + " stopped it"
	}
	return res
}

// boundedBuffer keeps the first limit bytes written to it.
type boundedBuffer struct {
	buf   bytes.Buffer
	limit int
	cut   bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	room := b.limit - b.buf.Len()
	if len(p) > room {
		b.cut = true
	}
	if room > 0 {
		b.buf.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

func (b *boundedBuffer) String() string {
	if b.cut {
		return b.buf.String() + "\n[output cut]"
	}
	return b.buf.String()
}
