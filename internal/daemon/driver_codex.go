package daemon

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/providerhome"
)

// The codex app-server speaks JSON-RPC 2.0 without the "jsonrpc" member, one
// message per line, on stdin and stdout.
const (
	codexInitialize      = "initialize"
	codexInitialized     = "initialized"
	codexThreadStart     = "thread/start"
	codexTurnStart       = "turn/start"
	codexTurnSteer       = "turn/steer"
	codexTurnStarted     = "turn/started"
	codexTurnCompleted   = "turn/completed"
	codexItemStarted     = "item/started"
	codexItemCompleted   = "item/completed"
	codexAgentDelta      = "item/agentMessage/delta"
	codexPlanUpdated     = "turn/plan/updated"
	codexError           = "error"
	codexRequestResolved = "serverRequest/resolved"
	codexCommandApproval = "item/commandExecution/requestApproval"
	codexFileApproval    = "item/fileChange/requestApproval"
	codexPermApproval    = "item/permissions/requestApproval"

	// codexApprovalPolicy makes codex ask before it runs anything that is not
	// a known safe read, so that every change reaches the owner as a request.
	codexApprovalPolicy = "untrusted"
	codexSandbox        = "workspace-write"
	codexCallTimeout    = 60 * time.Second
	codexMaxLine        = 8 << 20
	codexMaxOutput      = 16 << 10
	codexMethodMissing  = -32601
)

var errCodexClosed = errors.New("codex app-server closed")

type codexMessage struct {
	ID     json.RawMessage `json:"id,omitempty"`
	Method string          `json:"method,omitempty"`
	Params json.RawMessage `json:"params,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *codexRPCError  `json:"error,omitempty"`
}

type codexRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *codexRPCError) Error() string {
	return "codex app-server error " + strconv.Itoa(e.Code) + ": " + e.Message
}

type codexItem struct {
	Type             string            `json:"type"`
	ID               string            `json:"id"`
	Content          json.RawMessage   `json:"content,omitempty"`
	Text             string            `json:"text,omitempty"`
	Summary          []string          `json:"summary,omitempty"`
	Command          string            `json:"command,omitempty"`
	Cwd              string            `json:"cwd,omitempty"`
	Status           string            `json:"status,omitempty"`
	AggregatedOutput *string           `json:"aggregatedOutput,omitempty"`
	ExitCode         *int              `json:"exitCode,omitempty"`
	DurationMS       *int64            `json:"durationMs,omitempty"`
	CommandActions   []codexCmdAction  `json:"commandActions,omitempty"`
	Changes          []codexFileChange `json:"changes,omitempty"`
	Server           string            `json:"server,omitempty"`
	Tool             string            `json:"tool,omitempty"`
	Arguments        json.RawMessage   `json:"arguments,omitempty"`
	Result           json.RawMessage   `json:"result,omitempty"`
	Query            string            `json:"query,omitempty"`
}

type codexCmdAction struct {
	Command string `json:"command"`
}

type codexFileChange struct {
	Path string          `json:"path"`
	Kind json.RawMessage `json:"kind"`
	Diff string          `json:"diff"`
	// RealPath is where a change through a symbolic link lands, and
	// MoveRealPath where the file that an update moves lands.
	RealPath     string `json:"real_path,omitempty"`
	MoveRealPath string `json:"move_real_path,omitempty"`
}

// movePath returns the path that an update moves the file to, or "".
func (c codexFileChange) movePath() string {
	var kind struct {
		MovePath      string `json:"move_path"`
		MovePathCamel string `json:"movePath"`
	}
	_ = json.Unmarshal(c.Kind, &kind)
	return cmp.Or(kind.MovePath, kind.MovePathCamel)
}

// linksMoved reports an error when a change no longer lands where the
// request showed.
func linksMoved(changes []codexFileChange) error {
	for _, c := range changes {
		if err := linkMoved(c.Path, c.RealPath); err != nil {
			return err
		}
		if move := c.movePath(); move != "" {
			if err := linkMoved(move, c.MoveRealPath); err != nil {
				return err
			}
		}
	}
	return nil
}

type codexApproval struct {
	ItemID             string            `json:"itemId"`
	TurnID             string            `json:"turnId"`
	Reason             *string           `json:"reason"`
	Command            *string           `json:"command"`
	Cwd                *string           `json:"cwd"`
	CommandActions     []codexCmdAction  `json:"commandActions"`
	AvailableDecisions []json.RawMessage `json:"availableDecisions"`
}

// codexOpen is a request that codex waits on.
type codexOpen struct {
	requestID string
	turnID    string
	rpcID     json.RawMessage
}

// codexDriver runs `codex app-server` for one session.
type codexDriver struct {
	browserURL      string
	skipPermissions bool
	argv            []string
	cwd             string
	model           string
	env             []string

	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stderr bytes.Buffer
	r      Report

	writeMu sync.Mutex

	mu       sync.Mutex
	nextID   int64
	pending  map[string]chan codexMessage
	threadID string
	turnID   string
	streamed map[string]bool
	titles   map[string]string
	// changes are the file changes of each fileChange item that started.
	changes  map[string][]codexFileChange
	open     map[string]codexOpen
	readDone chan struct{}
	stopped  bool
	waitOnce sync.Once
	waitErr  error
	// exited is true once Wait collected the exit of the app server.
	exited bool
}

func (s *Server) newCodexDriver(req CreateSessionRequest, id string) (Driver, error) {
	baseEnv := os.Environ()
	extra := map[string]string{}
	if !req.ViaGateway && s.guest == nil {
		home, err := providerhome.Resolve("codex")
		if err != nil {
			return nil, err
		}
		if home.Dir != "" {
			extra[home.Key] = home.Dir
			if home.Named {
				baseEnv = stripProviderKeys(baseEnv, "codex")
			}
		}
	}
	argv := s.wrapViaGateway(req.ViaGateway, "codex", []string{"codex", "app-server"})
	driver := newCodexAppServer(argv, req.WorkDir, req.Model, buildSessionEnv(baseEnv, mergeEnv(req.Env, extra)))
	driver.skipPermissions = req.SkipPermissions
	if browser := s.sessionBrowser(id); browser != nil {
		driver.browserURL = browser.url
	}
	return driver, nil
}

func newCodexAppServer(argv []string, cwd, model string, env []string) *codexDriver {
	return &codexDriver{
		argv:     argv,
		cwd:      cwd,
		model:    model,
		env:      env,
		pending:  map[string]chan codexMessage{},
		streamed: map[string]bool{},
		titles:   map[string]string{},
		changes:  map[string][]codexFileChange{},
		open:     map[string]codexOpen{},
		readDone: make(chan struct{}),
	}
}

func (d *codexDriver) Start(ctx context.Context, r Report) error {
	d.r = r
	cmd := exec.Command(d.argv[0], d.argv[1:]...)
	cmd.Dir = d.cwd
	cmd.Env = d.env
	cmd.Stderr = &capped{buf: &d.stderr, max: codexMaxOutput}
	configureProcessGroup(cmd)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("codex stdin: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("codex stdout: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start codex app-server: %w; check the codex installation", err)
	}
	d.cmd, d.stdin = cmd, stdin
	go d.read(stdout)

	if _, err := d.call(ctx, codexInitialize, map[string]any{
		"clientInfo":   map[string]any{"name": "nullify_daemon", "title": "Nullify daemon", "version": "1"},
		"capabilities": map[string]any{"experimentalApi": false},
	}); err != nil {
		_ = d.Stop(true)
		return err
	}
	if err := d.notify(codexInitialized); err != nil {
		_ = d.Stop(true)
		return err
	}
	params := map[string]any{"cwd": d.cwd, "approvalPolicy": codexApprovalPolicy, "sandbox": codexSandbox}
	if d.browserURL != "" {
		params["config"] = map[string]any{"mcp_servers": map[string]any{browserMCPName: map[string]string{"url": d.browserURL}}}
	}
	if d.skipPermissions {
		params["approvalPolicy"] = "never"
		params["sandbox"] = "danger-full-access"
	}
	if d.model != "" {
		params["model"] = d.model
	}
	raw, err := d.call(ctx, codexThreadStart, params)
	if err != nil {
		_ = d.Stop(true)
		return err
	}
	var started struct {
		Thread struct {
			ID string `json:"id"`
		} `json:"thread"`
	}
	if err := json.Unmarshal(raw, &started); err != nil || started.Thread.ID == "" {
		_ = d.Stop(true)
		return fmt.Errorf("codex thread/start returned no thread id")
	}
	d.mu.Lock()
	d.threadID = started.Thread.ID
	d.mu.Unlock()
	return nil
}

// Send starts a turn, or steers the turn that runs.
func (d *codexDriver) Send(ctx context.Context, text string) error {
	d.mu.Lock()
	thread, turn := d.threadID, d.turnID
	d.mu.Unlock()
	input := []map[string]any{{"type": "text", "text": text, "text_elements": []any{}}}
	if turn != "" {
		_, err := d.call(ctx, codexTurnSteer, map[string]any{"threadId": thread, "input": input, "expectedTurnId": turn})
		return err
	}
	_, err := d.call(ctx, codexTurnStart, map[string]any{"threadId": thread, "input": input})
	return err
}

// PID is the pid of the app server while it runs, and 0 once Wait has
// collected its exit, because the system can then give the pid to another
// process.
func (d *codexDriver) PID() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.exited || d.cmd == nil || d.cmd.Process == nil {
		return 0
	}
	return d.cmd.Process.Pid
}

func (d *codexDriver) Wait() error {
	d.waitOnce.Do(func() {
		<-d.readDone
		err := d.cmd.Wait()
		d.mu.Lock()
		stopped := d.stopped
		d.exited = true
		d.mu.Unlock()
		if err != nil && !stopped {
			d.waitErr = fmt.Errorf("codex app-server exited: %w: %s", err, strings.TrimSpace(d.stderr.String()))
		}
	})
	return d.waitErr
}

func (d *codexDriver) Stop(force bool) error {
	d.mu.Lock()
	d.stopped = true
	d.mu.Unlock()
	if d.stdin != nil {
		_ = d.stdin.Close()
	}
	if d.cmd == nil || d.cmd.Process == nil {
		return nil
	}
	if !force {
		select {
		case <-d.readDone:
			return nil
		case <-time.After(200 * time.Millisecond):
		}
	}
	err := terminateProcessGroup(d.cmd.Process.Pid, force, defaultStopGrace)
	if err != nil {
		select {
		case <-d.readDone:
			return nil
		default:
		}
	}
	return err
}

func (d *codexDriver) write(m codexMessage) error {
	line, err := json.Marshal(m)
	if err != nil {
		return fmt.Errorf("encode codex message: %w", err)
	}
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	if _, err := d.stdin.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("write to codex app-server: %w", err)
	}
	return nil
}

func (d *codexDriver) notify(method string) error {
	return d.write(codexMessage{Method: method})
}

func (d *codexDriver) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	raw, err := json.Marshal(params)
	if err != nil {
		return nil, fmt.Errorf("encode %s: %w", method, err)
	}
	d.mu.Lock()
	d.nextID++
	id := strconv.FormatInt(d.nextID, 10)
	reply := make(chan codexMessage, 1)
	d.pending[id] = reply
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		delete(d.pending, id)
		d.mu.Unlock()
	}()

	if err := d.write(codexMessage{ID: json.RawMessage(id), Method: method, Params: raw}); err != nil {
		return nil, err
	}
	timer := time.NewTimer(codexCallTimeout)
	defer timer.Stop()
	select {
	case m := <-reply:
		if m.Error != nil {
			return nil, fmt.Errorf("%s: %w", method, m.Error)
		}
		return m.Result, nil
	case <-d.readDone:
		return nil, fmt.Errorf("%s: %w", method, errCodexClosed)
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
		return nil, fmt.Errorf("%s: no reply from codex in %s", method, codexCallTimeout)
	}
}

func (d *codexDriver) read(stdout io.Reader) {
	defer close(d.readDone)
	br := bufio.NewReaderSize(stdout, 64<<10)
	for {
		line, err := br.ReadBytes('\n')
		if line = bytes.TrimSpace(line); len(line) > 0 && len(line) <= codexMaxLine {
			var m codexMessage
			if json.Unmarshal(line, &m) == nil {
				d.handle(m)
			}
		}
		if err != nil {
			return
		}
	}
}

func (d *codexDriver) handle(m codexMessage) {
	switch {
	case m.Method == "" && len(m.ID) > 0:
		d.mu.Lock()
		reply := d.pending[string(m.ID)]
		d.mu.Unlock()
		if reply != nil {
			reply <- m
		}
	case len(m.ID) > 0:
		d.serverRequest(m)
	default:
		d.notification(m)
	}
}

func (d *codexDriver) serverRequest(m codexMessage) {
	switch m.Method {
	case codexCommandApproval, codexFileApproval, codexPermApproval:
		d.approval(m)
	default:
		d.r.Output(fmt.Sprintf("\n[codex asked %s, which the Nullify daemon cannot answer yet]\n", m.Method))
		_ = d.write(codexMessage{ID: m.ID, Error: &codexRPCError{Code: codexMethodMissing, Message: "the Nullify daemon does not support " + m.Method}})
	}
}

func (d *codexDriver) approval(m codexMessage) {
	var p codexApproval
	if err := json.Unmarshal(m.Params, &p); err != nil {
		_ = d.write(codexMessage{ID: m.ID, Error: &codexRPCError{Code: codexMethodMissing, Message: "unreadable approval request"}})
		return
	}
	options, decisions := codexOptions(p.AvailableDecisions)
	requestID := "cx_" + strings.Trim(string(m.ID), `"`)

	title, question := "Codex wants to change files", ""
	toolCall, note := m.Params, ""
	switch m.Method {
	case codexCommandApproval:
		title = "Codex wants to run a command"
		question = codexCommandTitle(deref(p.Command), p.CommandActions)
	case codexPermApproval:
		title = "Codex wants more permissions"
	}
	d.mu.Lock()
	if question == "" {
		question = d.titles[p.ItemID]
	}
	var shown []codexFileChange
	if m.Method == codexFileApproval {
		changes, seen := d.changes[p.ItemID]
		var partial bool
		toolCall, note, partial = codexFileApprovalCall(m.Params, changes, seen)
		if partial {
			options = denyOnly(options)
		}
		shown = slices.Clone(changes)
	}
	d.open[requestID] = codexOpen{requestID: requestID, turnID: p.TurnID, rpcID: m.ID}
	d.mu.Unlock()
	if reason := deref(p.Reason); reason != "" {
		question = strings.TrimSpace(question + " (" + reason + ")")
	}
	question = withNote(question, note)

	d.r.Ask(agentwire.Request{
		RequestID:  requestID,
		Kind:       agentwire.RequestPermission,
		Title:      title,
		Question:   question,
		AnswerType: agentwire.AnswerApproveDeny,
		Options:    options,
		ToolCall:   toolCall,
	}, func(_ context.Context, value agentlink.AnswerValue) error {
		decision, ok := decisions[value.OptionID]
		if !ok {
			return fmt.Errorf("%w: codex does not offer %q here", ErrInvalidAction, value.OptionID)
		}
		if strings.HasPrefix(value.OptionID, "allow") {
			if err := linksMoved(shown); err != nil {
				return err
			}
		}
		d.mu.Lock()
		delete(d.open, requestID)
		d.mu.Unlock()
		return d.write(codexMessage{ID: m.ID, Result: mustJSON(map[string]json.RawMessage{"decision": decision})})
	})
}

// codexFileApprovalCall returns the tool call of a file change approval:
// the request of codex with the full change of each file, the diff or the
// new content, and the real path of a file that is a link. seen is false
// when codex did not report the change before it asked. A change over
// approvalMaxBytes keeps only its paths. note says what the request leaves
// out or where a link goes, and partial is true when the request does not
// show the whole change, so that it offers only Deny.
func codexFileApprovalCall(params json.RawMessage, changes []codexFileChange, seen bool) (call json.RawMessage, note string, partial bool) {
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(params, &fields); err != nil {
		return params, "Codex sent an approval that could not be read, so this request cannot show the change and offers only Deny.", true
	}
	if !seen {
		return params, "Codex did not report the change before it asked, so this request cannot show it and offers only Deny.", true
	}

	var links []string
	for i, c := range changes {
		real, note, known := linkNote(c.Path)
		changes[i].RealPath = real
		links = append(links, note)
		partial = partial || !known
		if move := c.movePath(); move != "" {
			real, note, known = linkNote(move)
			changes[i].MoveRealPath = real
			links = append(links, note)
			partial = partial || !known
		}
	}
	links = slices.DeleteFunc(links, func(l string) bool { return l == "" })

	full := mustJSON(changes)
	if len(full) > approvalMaxBytes {
		type changedPath struct {
			Path         string          `json:"path"`
			Kind         json.RawMessage `json:"kind,omitempty"`
			RealPath     string          `json:"real_path,omitempty"`
			MoveRealPath string          `json:"move_real_path,omitempty"`
		}
		paths := make([]changedPath, 0, len(changes))
		for _, c := range changes {
			paths = append(paths, changedPath{Path: c.Path, Kind: c.Kind, RealPath: c.RealPath, MoveRealPath: c.MoveRealPath})
		}
		links = append(links, approvalTooLarge("The change", len(full)))
		full, partial = mustJSON(paths), true
	}
	fields["changes"] = full
	return mustJSON(fields), strings.Join(links, "\n"), partial
}

// codexOptions maps the decisions that codex offers to request options and
// keeps the raw decision of each option.
func codexOptions(available []json.RawMessage) ([]agentwire.RequestOption, map[string]json.RawMessage) {
	if len(available) == 0 {
		available = []json.RawMessage{json.RawMessage(`"accept"`), json.RawMessage(`"acceptForSession"`), json.RawMessage(`"decline"`), json.RawMessage(`"cancel"`)}
	}
	names := map[string]json.RawMessage{}
	for _, raw := range available {
		names[decisionName(raw)] = raw
	}

	var options []agentwire.RequestOption
	decisions := map[string]json.RawMessage{}
	add := func(id, label string, raw json.RawMessage) {
		options = append(options, agentlink.PermissionOption(id, label))
		decisions[id] = raw
	}
	if raw, ok := names["accept"]; ok {
		add(agentlink.OptionAllowOnce, "Yes", raw)
	}
	for _, name := range []string{"acceptForSession", "acceptWithExecpolicyAmendment"} {
		if raw, ok := names[name]; ok {
			add(agentlink.OptionAllowAlways, "Yes, and do not ask again for this", raw)
			break
		}
	}
	decline, hasDecline := names["decline"]
	cancel, hasCancel := names["cancel"]
	switch {
	case hasDecline && hasCancel:
		add(agentlink.OptionRejectOnce, "No", decline)
		add(agentlink.OptionRejectAlways, "No, and stop the turn", cancel)
		options[len(options)-1].Kind = agentwire.OptionRejectOnce
	case hasDecline:
		add(agentlink.OptionRejectOnce, "No", decline)
	case hasCancel:
		add(agentlink.OptionRejectOnce, "No, and stop the turn", cancel)
	}
	return options, decisions
}

func decisionName(raw json.RawMessage) string {
	var name string
	if json.Unmarshal(raw, &name) == nil {
		return name
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil || len(obj) != 1 {
		return ""
	}
	for k := range obj {
		name = k
	}
	return name
}

func (d *codexDriver) notification(m codexMessage) {
	switch m.Method {
	case codexTurnStarted:
		var n struct {
			Turn struct {
				ID string `json:"id"`
			} `json:"turn"`
		}
		_ = json.Unmarshal(m.Params, &n)
		d.mu.Lock()
		d.turnID = n.Turn.ID
		d.mu.Unlock()

	case codexTurnCompleted:
		var n struct {
			Turn struct {
				ID     string `json:"id"`
				Status string `json:"status"`
				Error  *struct {
					Message string `json:"message"`
				} `json:"error"`
			} `json:"turn"`
		}
		_ = json.Unmarshal(m.Params, &n)
		d.mu.Lock()
		d.turnID = ""
		var withdrawn []string
		for id, o := range d.open {
			if o.turnID == n.Turn.ID {
				withdrawn = append(withdrawn, id)
				delete(d.open, id)
			}
		}
		d.mu.Unlock()
		for _, id := range withdrawn {
			d.r.Withdraw(id)
		}
		if n.Turn.Error != nil {
			d.r.Output("\n[turn failed: " + n.Turn.Error.Message + "]\n")
		}
		d.r.Output("\n")

	case codexRequestResolved:
		var n struct {
			RequestID json.RawMessage `json:"requestId"`
		}
		_ = json.Unmarshal(m.Params, &n)
		id := "cx_" + strings.Trim(string(n.RequestID), `"`)
		d.mu.Lock()
		_, open := d.open[id]
		delete(d.open, id)
		d.mu.Unlock()
		if open {
			d.r.Withdraw(id)
		}

	case codexAgentDelta:
		var n struct {
			ItemID string `json:"itemId"`
			Delta  string `json:"delta"`
		}
		if json.Unmarshal(m.Params, &n) != nil || n.Delta == "" {
			return
		}
		d.mu.Lock()
		d.streamed[n.ItemID] = true
		d.mu.Unlock()
		d.r.Update(codexText(agentwire.UpdateAgentMessage, n.Delta))
		d.r.Output(n.Delta)

	case codexItemStarted:
		it, ok := codexItemOf(m.Params)
		if !ok || !codexIsTool(it.Type) {
			return
		}
		u := codexToolCall(it)
		d.mu.Lock()
		d.titles[it.ID] = u.Title
		if it.Type == "fileChange" {
			d.changes[it.ID] = it.Changes
		}
		d.mu.Unlock()
		d.r.Update(u)
		d.r.Output("\n$ " + u.Title + "\n")

	case codexItemCompleted:
		it, ok := codexItemOf(m.Params)
		if !ok {
			return
		}
		if codexIsTool(it.Type) {
			d.mu.Lock()
			delete(d.changes, it.ID)
			d.mu.Unlock()
			d.r.Update(codexToolUpdate(it))
			return
		}
		d.mu.Lock()
		streamed := d.streamed[it.ID]
		delete(d.streamed, it.ID)
		d.mu.Unlock()
		if u, ok := codexMessageUpdate(it, streamed); ok {
			d.r.Update(u)
			if it.Type == "userMessage" {
				d.r.Output("\n> " + u.Content.Text + "\n")
			}
		}

	case codexPlanUpdated:
		var n struct {
			Plan []struct {
				Step   string `json:"step"`
				Status string `json:"status"`
			} `json:"plan"`
		}
		if json.Unmarshal(m.Params, &n) != nil {
			return
		}
		entries := make([]agentwire.PlanEntry, 0, len(n.Plan))
		for _, s := range n.Plan {
			status := "pending"
			switch s.Status {
			case "inProgress":
				status = "in_progress"
			case "completed":
				status = "completed"
			}
			entries = append(entries, agentwire.PlanEntry{Content: s.Step, Priority: "medium", Status: status})
		}
		d.r.Update(agentwire.SessionUpdate{SessionUpdate: agentwire.UpdatePlan, Entries: entries})

	case codexError:
		var n struct {
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
			WillRetry bool `json:"willRetry"`
		}
		_ = json.Unmarshal(m.Params, &n)
		d.r.Output("\n[codex error: " + n.Error.Message + "]\n")
	}
}

func codexItemOf(params json.RawMessage) (codexItem, bool) {
	var n struct {
		Item codexItem `json:"item"`
	}
	if json.Unmarshal(params, &n) != nil || n.Item.ID == "" {
		return codexItem{}, false
	}
	return n.Item, true
}

func codexIsTool(t string) bool {
	switch t {
	case "commandExecution", "fileChange", "mcpToolCall", "dynamicToolCall", "webSearch":
		return true
	}
	return false
}

func codexToolCall(it codexItem) agentwire.SessionUpdate {
	u := agentwire.SessionUpdate{SessionUpdate: agentwire.UpdateToolCall, ToolCallID: it.ID, Status: agentwire.ToolInProgress}
	switch it.Type {
	case "commandExecution":
		u.Kind = agentwire.ToolKindExecute
		u.Title = codexCommandTitle(it.Command, it.CommandActions)
		u.RawInput = mustJSON(map[string]string{"command": it.Command, "cwd": it.Cwd})
	case "fileChange":
		u.Kind = agentwire.ToolKindEdit
		u.Title = codexChangesTitle(it.Changes)
		u.ToolContent = codexDiffs(it.Changes)
		for _, c := range it.Changes {
			u.Locations = append(u.Locations, agentwire.ToolLocation{Path: c.Path})
		}
	case "mcpToolCall":
		u.Kind = agentwire.ToolKindOther
		u.Title = it.Server + "." + it.Tool
		u.RawInput = it.Arguments
	case "dynamicToolCall":
		u.Kind = agentwire.ToolKindOther
		u.Title = it.Tool
		u.RawInput = it.Arguments
	case "webSearch":
		u.Kind = agentwire.ToolKindFetch
		u.Title = "Search: " + it.Query
		u.RawInput = mustJSON(map[string]string{"query": it.Query})
	}
	return u
}

func codexToolUpdate(it codexItem) agentwire.SessionUpdate {
	u := agentwire.SessionUpdate{SessionUpdate: agentwire.UpdateToolCallUpdate, ToolCallID: it.ID, Status: agentwire.ToolCompleted}
	meta := agentwire.UpdateNullify{}
	switch it.Status {
	case "failed":
		u.Status = agentwire.ToolFailed
	case "declined":
		u.Status = agentwire.ToolFailed
		meta.Reason = "declined"
	}
	switch it.Type {
	case "commandExecution":
		out := map[string]any{}
		if it.ExitCode != nil {
			out["exit_code"] = *it.ExitCode
		}
		u.RawOutput = mustJSON(out)
		if it.AggregatedOutput != nil && *it.AggregatedOutput != "" {
			text := cutUTF8(*it.AggregatedOutput, codexMaxOutput)
			meta.Truncated = len(text) < len(*it.AggregatedOutput)
			u.ToolContent = []agentwire.ToolCallContent{{Type: "content", Content: &agentwire.ContentBlock{Type: "text", Text: text}}}
		}
		if it.DurationMS != nil {
			meta.DurationMS = *it.DurationMS
		}
	case "fileChange":
		u.ToolContent = codexDiffs(it.Changes)
	case "mcpToolCall", "dynamicToolCall":
		u.RawOutput = it.Result
	}
	if meta != (agentwire.UpdateNullify{}) {
		u.Meta = &agentwire.UpdateMeta{Nullify: meta}
	}
	return u
}

func codexMessageUpdate(it codexItem, streamed bool) (agentwire.SessionUpdate, bool) {
	switch it.Type {
	case "userMessage":
		var blocks []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		}
		_ = json.Unmarshal(it.Content, &blocks)
		var texts []string
		for _, b := range blocks {
			if b.Type == "text" {
				texts = append(texts, b.Text)
			}
		}
		return codexText(agentwire.UpdateUserMessage, strings.Join(texts, "\n")), len(texts) > 0
	case "agentMessage", "plan":
		if streamed || strings.TrimSpace(it.Text) == "" {
			return agentwire.SessionUpdate{}, false
		}
		return codexText(agentwire.UpdateAgentMessage, it.Text), true
	case "reasoning":
		if len(it.Summary) == 0 {
			return agentwire.SessionUpdate{}, false
		}
		return codexText(agentwire.UpdateAgentThought, strings.Join(it.Summary, "\n\n")), true
	}
	return agentwire.SessionUpdate{}, false
}

func codexText(kind, text string) agentwire.SessionUpdate {
	return agentwire.SessionUpdate{SessionUpdate: kind, Content: &agentwire.ContentBlock{Type: "text", Text: text}}
}

func codexCommandTitle(command string, actions []codexCmdAction) string {
	if len(actions) == 0 {
		return command
	}
	parts := make([]string, 0, len(actions))
	for _, a := range actions {
		parts = append(parts, a.Command)
	}
	return strings.Join(parts, " && ")
}

func codexChangesTitle(changes []codexFileChange) string {
	switch len(changes) {
	case 0:
		return "Edit files"
	case 1:
		return "Edit " + changes[0].Path
	}
	return "Edit " + strconv.Itoa(len(changes)) + " files"
}

func codexDiffs(changes []codexFileChange) []agentwire.ToolCallContent {
	out := make([]agentwire.ToolCallContent, 0, len(changes))
	for _, c := range changes {
		var kind struct {
			Type string `json:"type"`
		}
		_ = json.Unmarshal(c.Kind, &kind)
		var oldText, newText string
		switch {
		case codexIsUnified(c.Diff):
			oldText, newText = codexHunkTexts(c.Diff)
		case kind.Type == "delete":
			oldText = c.Diff
		default:
			newText = c.Diff
		}
		content := agentwire.ToolCallContent{Type: "diff", Path: c.Path, NewText: newText}
		if kind.Type != "add" {
			content.OldText = &oldText
		}
		out = append(out, content)
	}
	return out
}

func codexIsUnified(diff string) bool {
	return strings.HasPrefix(diff, "@@") || strings.HasPrefix(diff, "--- ") || strings.Contains(diff, "\n@@")
}

// codexHunkTexts returns the old and the new text that the hunks of a
// unified diff show.
func codexHunkTexts(diff string) (string, string) {
	var oldText, newText strings.Builder
	inHunk := false
	for _, line := range strings.SplitAfter(diff, "\n") {
		switch {
		case strings.HasPrefix(line, "@@"):
			inHunk = true
		case !inHunk, strings.HasPrefix(line, `\`):
		case strings.HasPrefix(line, "-"):
			oldText.WriteString(line[1:])
		case strings.HasPrefix(line, "+"):
			newText.WriteString(line[1:])
		case strings.HasPrefix(line, " "):
			oldText.WriteString(line[1:])
			newText.WriteString(line[1:])
		case line == "\n":
			oldText.WriteString(line)
			newText.WriteString(line)
		}
	}
	return oldText.String(), newText.String()
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// capped keeps at most max bytes of a stream.
type capped struct {
	mu  sync.Mutex
	buf *bytes.Buffer
	max int
}

func (c *capped) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if room := c.max - c.buf.Len(); room > 0 {
		c.buf.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}
