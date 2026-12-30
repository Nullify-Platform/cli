package daemon

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/agentwire"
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
	codexMaxOutput      = 16 << 10

	// codexRelay is the model provider of a sandbox in the settings of codex.
	codexRelay = "nullify_relay"
)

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
	browserURL string
	gatewayURL string
	// modelURL is the model relay of a sandbox. Codex reads no address from its
	// environment.
	modelURL        string
	instructions    string
	skipPermissions bool
	argv            []string
	cwd             string
	model           string
	env             []string
	self            []string

	run  *agentRun
	peer *rpcPeer
	r    Report

	mu       sync.Mutex
	threadID string
	turnID   string
	streamed map[string]bool
	titles   map[string]string
	// changes are the file changes of each fileChange item that started.
	changes map[string][]codexFileChange
	open    map[string]codexOpen
}

func (s *Server) newCodexDriver(req CreateSessionRequest, id string) (Driver, error) {
	baseEnv := os.Environ()
	extra := map[string]string{}
	if !req.ViaGateway && s.guest == nil {
		home, err := req.providerHome("codex")
		if err != nil {
			return nil, err
		}
		if home.Dir != "" {
			extra[home.Key] = home.Dir
			if home.Named {
				baseEnv = stripProviderKeys(baseEnv, "codex", req.subscriptionHome.Named)
			}
		}
	}
	argv := s.wrapViaGateway(req.ViaGateway, "codex", []string{"codex", "app-server"})
	driver := newCodexAppServer(s.self, argv, req.WorkDir, req.Model, buildSessionEnv(baseEnv, mergeEnv(req.Env, extra)))
	driver.skipPermissions = req.SkipPermissions
	if browser := s.sessionBrowser(id); browser != nil {
		driver.browserURL = browser.url
	}
	driver.gatewayURL, driver.instructions = s.guestGateway()
	if s.guest != nil {
		driver.modelURL = req.Env["OPENAI_BASE_URL"]
	}
	return driver, nil
}

func newCodexAppServer(self, argv []string, cwd, model string, env []string) *codexDriver {
	return &codexDriver{
		self:     self,
		argv:     argv,
		cwd:      cwd,
		model:    model,
		env:      env,
		streamed: map[string]bool{},
		titles:   map[string]string{},
		changes:  map[string][]codexFileChange{},
		open:     map[string]codexOpen{},
	}
}

func (d *codexDriver) Start(ctx context.Context, r Report) error {
	d.r = r
	run, err := startAgentRun(d.self, processSpec{argv: d.argv, dir: d.cwd, env: d.env})
	if err != nil {
		return err
	}
	d.run, d.peer = run, newRPCPeer("", run.proc.stdin, d.handle)
	go d.peer.read(run.proc.stdout)

	if _, err := d.call(ctx, codexInitialize, map[string]any{
		"clientInfo":   map[string]any{"name": "nullify_daemon", "title": "Nullify daemon", "version": "1"},
		"capabilities": map[string]any{"experimentalApi": false},
	}); err != nil {
		_ = d.Stop(true)
		return err
	}
	if err := d.peer.notify(codexInitialized, nil); err != nil {
		_ = d.Stop(true)
		return err
	}
	raw, err := d.call(ctx, codexThreadStart, d.threadParams())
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

func (d *codexDriver) threadParams() map[string]any {
	params := map[string]any{"cwd": d.cwd, "approvalPolicy": codexApprovalPolicy, "sandbox": codexSandbox}
	servers := map[string]any{}
	for name, url := range map[string]string{browserMCPName: d.browserURL, gatewayMCPName: d.gatewayURL} {
		if url != "" {
			servers[name] = map[string]string{"url": url}
		}
	}
	config := map[string]any{}
	if len(servers) > 0 {
		config["mcp_servers"] = servers
	}
	if d.modelURL != "" {
		config["model_provider"] = codexRelay
		config["model_providers"] = map[string]any{codexRelay: map[string]any{
			"name": "Nullify", "base_url": d.modelURL, "env_key": "OPENAI_API_KEY", "wire_api": "responses",
		}}
	}
	if len(config) > 0 {
		params["config"] = config
	}
	if d.instructions != "" {
		params["developerInstructions"] = d.instructions
	}
	if d.skipPermissions {
		params["approvalPolicy"] = "never"
		params["sandbox"] = "danger-full-access"
	}
	if d.model != "" {
		params["model"] = d.model
	}
	return params
}

// errCodexTurn means that a message asks for another model while a turn runs.
const errCodexTurn = ModelRefused("Codex changes its model only between turns. Send the message again when this turn ends.")

// Send starts a turn, or steers the turn that runs.
func (d *codexDriver) Send(ctx context.Context, text, model string) error {
	d.mu.Lock()
	thread, turn := d.threadID, d.turnID
	d.mu.Unlock()
	params := map[string]any{"threadId": thread, "input": []map[string]any{{"type": "text", "text": text, "text_elements": []any{}}}}
	switch {
	case turn != "" && model != "":
		return errCodexTurn
	case turn != "":
		params["expectedTurnId"] = turn
		_, err := d.call(ctx, codexTurnSteer, params)
		return err
	case model != "":
		params["model"] = model
	}
	_, err := d.call(ctx, codexTurnStart, params)
	return err
}

// PID is the pid of the app server, or 0 when it does not run.
func (d *codexDriver) PID() int { return d.run.PID() }

// Wait returns when the app server ended.
func (d *codexDriver) Wait() error {
	if err := d.run.Wait(); err != nil {
		return fmt.Errorf("codex app-server: %w", err)
	}
	return nil
}

// Stop ends the app server.
func (d *codexDriver) Stop(force bool) error { return d.run.Stop(force, d.peer.closed) }

func (d *codexDriver) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	return d.peer.call(ctx, method, params, rpcCallTimeout)
}

func (d *codexDriver) handle(m peerMessage) {
	if len(m.ID) > 0 {
		d.serverRequest(m)
		return
	}
	d.notification(m)
}

func (d *codexDriver) serverRequest(m peerMessage) {
	switch m.Method {
	case codexCommandApproval, codexFileApproval, codexPermApproval:
		d.approval(m)
	default:
		d.r.Output(fmt.Sprintf("\n[codex asked %s, which the Nullify daemon cannot answer yet]\n", m.Method))
		_ = d.peer.refuse(m.ID, "the Nullify daemon does not support "+m.Method)
	}
}

func (d *codexDriver) approval(m peerMessage) {
	var p codexApproval
	if err := json.Unmarshal(m.Params, &p); err != nil {
		_ = d.peer.refuse(m.ID, "unreadable approval request")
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
		return d.peer.reply(m.ID, map[string]json.RawMessage{"decision": decision})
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

// waits reports whether codex runs no turn. A turn of a subagent has a thread
// of its own.
func (d *codexDriver) waits() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.turnID == ""
}

func (d *codexDriver) notification(m peerMessage) {
	switch m.Method {
	case codexTurnStarted:
		var n struct {
			ThreadID string `json:"threadId"`
			Turn     struct {
				ID string `json:"id"`
			} `json:"turn"`
		}
		_ = json.Unmarshal(m.Params, &n)
		d.mu.Lock()
		if n.ThreadID == d.threadID {
			d.turnID = n.Turn.ID
		}
		d.mu.Unlock()
		d.r.Turn(d.waits)

	case codexTurnCompleted:
		var n struct {
			ThreadID string `json:"threadId"`
			Turn     struct {
				ID     string `json:"id"`
				Status string `json:"status"`
				Error  *struct {
					Message string `json:"message"`
				} `json:"error"`
			} `json:"turn"`
		}
		_ = json.Unmarshal(m.Params, &n)
		d.mu.Lock()
		if n.ThreadID == d.threadID {
			d.turnID = ""
		}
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
		d.r.Turn(d.waits)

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
