package daemon

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/providerhome"
)

// The Agent Client Protocol: JSON-RPC 2.0, one message on each line.
const (
	acpVersion         = 1
	acpInitialize      = "initialize"
	acpAuthenticate    = "authenticate"
	acpSessionNew      = "session/new"
	acpSessionPrompt   = "session/prompt"
	acpSessionUpdate   = "session/update"
	acpSetModel        = "session/set_model"
	acpSetConfigOption = "session/set_config_option"
	acpPermission      = "session/request_permission"

	acpAuthRequired = -32000
	acpModelOption  = "model"
	// acpStoredLogin is the sign-in method of Cursor that uses the login which
	// `cursor-agent login` stored.
	acpStoredLogin = "cursor_login"
	acpEndTurn     = "end_turn"
)

// acpUpdates are the session updates that the daemon passes on. The daemon
// reports the messages of the person itself.
var acpUpdates = []string{
	agentwire.UpdateAgentMessage, agentwire.UpdateAgentThought, agentwire.UpdateToolCall, agentwire.UpdateToolCallUpdate, agentwire.UpdatePlan,
}

// acpModels are the models that an agent offers for a session.
type acpModels struct {
	Models struct {
		Available []struct {
			ID string `json:"modelId"`
		} `json:"availableModels"`
	} `json:"models"`
	Options []struct {
		ID       string `json:"id"`
		Category string `json:"category"`
		Options  []struct {
			Value string `json:"value"`
		} `json:"options"`
	} `json:"configOptions"`
}

// choose returns the call that selects model.
func (m acpModels) choose(session, model string) (method string, params map[string]any, err error) {
	var names []string
	for _, offered := range m.Models.Available {
		if offered.ID == model {
			return acpSetModel, map[string]any{"sessionId": session, "modelId": model}, nil
		}
		names = append(names, offered.ID)
	}
	for _, option := range m.Options {
		if option.Category != acpModelOption && option.ID != acpModelOption {
			continue
		}
		for _, offered := range option.Options {
			if offered.Value == model {
				return acpSetConfigOption, map[string]any{"sessionId": session, "configId": option.ID, "value": model}, nil
			}
			names = append(names, offered.Value)
		}
	}
	if len(names) == 0 {
		return "", nil, ModelRefused("This agent does not let Nullify choose its model.")
	}
	return "", nil, ModelRefused(fmt.Sprintf("This agent does not offer the model %q. It offers %s.", model, strings.Join(names, ", ")))
}

type acpPrompt struct{ text, model string }

// acpDriver runs an agent that speaks the Agent Client Protocol: Cursor,
// Antigravity or Devin. One process serves the whole session. A message that
// comes while a turn runs waits for the end of the turn.
type acpDriver struct {
	agent           string
	skipPermissions bool
	browserURL      string
	model           string
	self            []string
	spec            processSpec

	run    *agentRun
	peer   *rpcPeer
	r      Report
	ctx    context.Context
	cancel context.CancelFunc

	mu      sync.Mutex
	session string
	models  acpModels
	queue   []acpPrompt
	turning bool
	// tools holds the fields of each tool call, because a permission request can
	// name a call by its id alone.
	tools map[string]map[string]json.RawMessage
	asks  map[string]bool
}

func (s *Server) newACPDriver(req CreateSessionRequest, id string) (Driver, error) {
	baseEnv := os.Environ()
	extra := map[string]string{}
	if !req.ViaGateway {
		home, err := providerhome.Resolve(req.Agent)
		if err != nil {
			return nil, err
		}
		if home.Dir != "" {
			extra[home.Key] = home.Dir
			if home.Named {
				baseEnv = stripProviderKeys(baseEnv, req.Agent, false)
			}
		}
	}
	argv := s.wrapViaGateway(req.ViaGateway, req.Agent, acpArgs(req.Agent))
	d := newACPDriver(s.self, req.Agent, processSpec{argv: argv, dir: req.WorkDir, env: buildSessionEnv(baseEnv, mergeEnv(req.Env, extra))})
	d.model, d.skipPermissions = strings.TrimSpace(req.Model), req.SkipPermissions
	if browser := s.sessionBrowser(id); browser != nil {
		d.browserURL = browser.url
	}
	return d, nil
}

func newACPDriver(self []string, agent string, spec processSpec) *acpDriver {
	ctx, cancel := context.WithCancel(context.Background())
	return &acpDriver{agent: agent, self: self, spec: spec, ctx: ctx, cancel: cancel, tools: map[string]map[string]json.RawMessage{}, asks: map[string]bool{}}
}

// acpArgs returns the command that starts agent as an ACP server.
func acpArgs(agent string) []string {
	if agent != "antigravity" {
		return []string{agent, "acp"}
	}
	return []string{antigravityBin(), "acp"}
}

func antigravityBin() string {
	if _, err := exec.LookPath("antigravity"); err == nil {
		return "antigravity"
	}
	return "agy"
}

func (d *acpDriver) Start(ctx context.Context, r Report) error {
	d.r = r
	run, err := startAgentRun(d.self, d.spec)
	if err != nil {
		return err
	}
	d.run, d.peer = run, newRPCPeer("2.0", run.proc.stdin, d.handle)
	go d.peer.read(run.proc.stdout)

	if err := d.open(ctx); err != nil {
		_ = d.Stop(true)
		return errors.Join(err, run.said())
	}
	return nil
}

func (d *acpDriver) open(ctx context.Context) error {
	raw, err := d.peer.call(ctx, acpInitialize, map[string]any{
		"protocolVersion":    acpVersion,
		"clientCapabilities": map[string]any{"fs": map[string]bool{"readTextFile": false, "writeTextFile": false}, "terminal": false},
		"clientInfo":         map[string]string{"name": "nullify_daemon", "title": "Nullify daemon", "version": "1"},
	}, rpcCallTimeout)
	if err != nil {
		return fmt.Errorf("%s does not speak the Agent Client Protocol; update it: %w", d.agent, err)
	}
	var hello struct {
		Capabilities struct {
			MCP struct {
				HTTP bool `json:"http"`
			} `json:"mcpCapabilities"`
		} `json:"agentCapabilities"`
		AuthMethods []struct {
			ID string `json:"id"`
		} `json:"authMethods"`
	}
	if err := json.Unmarshal(raw, &hello); err != nil {
		return fmt.Errorf("read the reply of %s: %w", d.agent, err)
	}

	servers := []any{}
	if d.browserURL != "" && hello.Capabilities.MCP.HTTP {
		servers = append(servers, map[string]any{"type": "http", "name": browserMCPName, "url": d.browserURL, "headers": []any{}})
	}
	session := map[string]any{"cwd": d.spec.dir, "mcpServers": servers}
	raw, err = d.peer.call(ctx, acpSessionNew, session, rpcCallTimeout)
	if needsLogin(err) {
		if !slices.ContainsFunc(hello.AuthMethods, func(m struct {
			ID string `json:"id"`
		}) bool {
			return m.ID == acpStoredLogin
		}) {
			return fmt.Errorf("%s is not signed in on this machine; sign in with its own login command: %w", d.agent, err)
		}
		if _, err := d.peer.call(ctx, acpAuthenticate, map[string]string{"methodId": acpStoredLogin}, rpcCallTimeout); err != nil {
			return fmt.Errorf("%s is not signed in on this machine; run `%s login`: %w", d.agent, d.agent, err)
		}
		raw, err = d.peer.call(ctx, acpSessionNew, session, rpcCallTimeout)
	}
	if err != nil {
		return err
	}
	var opened struct {
		SessionID string `json:"sessionId"`
	}
	if err := errors.Join(json.Unmarshal(raw, &opened), json.Unmarshal(raw, &d.models)); err != nil {
		return fmt.Errorf("read the session of %s: %w", d.agent, err)
	}
	if opened.SessionID == "" {
		return fmt.Errorf("%s opened a session with no id", d.agent)
	}
	d.session = opened.SessionID
	return d.setModel(ctx, d.model)
}

func needsLogin(err error) bool {
	var refused *peerError
	return errors.As(err, &refused) && refused.Code == acpAuthRequired
}

// setModel changes the model of the session. It does nothing for "".
func (d *acpDriver) setModel(ctx context.Context, model string) error {
	if model == "" {
		return nil
	}
	method, params, err := d.models.choose(d.session, model)
	if err != nil {
		return err
	}
	_, err = d.peer.call(ctx, method, params, rpcCallTimeout)
	return err
}

// Send starts a turn, or queues text until the turn that runs ends.
func (d *acpDriver) Send(_ context.Context, text, model string) error {
	if model != "" {
		if _, _, err := d.models.choose(d.session, model); err != nil {
			return err
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ctx.Err() != nil {
		return fmt.Errorf("%w: the %s session has ended", ErrInvalidAction, d.agent)
	}
	d.queue = append(d.queue, acpPrompt{text: text, model: model})
	if !d.turning {
		d.turning = true
		go d.turns()
	}
	return nil
}

func (d *acpDriver) waits() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return !d.turning
}

// turns runs the queued messages, one turn for each.
func (d *acpDriver) turns() {
	d.r.Turn(d.waits)
	for {
		d.mu.Lock()
		if len(d.queue) == 0 || d.ctx.Err() != nil {
			d.turning = false
			d.mu.Unlock()
			d.r.Turn(d.waits)
			return
		}
		next := d.queue[0]
		d.queue = d.queue[1:]
		d.mu.Unlock()

		if err := d.turn(next); err != nil && d.ctx.Err() == nil {
			d.notice("The agent did not finish this turn: " + err.Error())
		}
		d.withdrawAll()
		d.r.Output("\n")
	}
}

func (d *acpDriver) turn(p acpPrompt) error {
	d.r.Update(agentwire.SessionUpdate{SessionUpdate: agentwire.UpdateUserMessage, Content: &agentwire.ContentBlock{Type: "text", Text: p.text}})
	d.r.Output("\n> " + p.text + "\n")
	if err := d.setModel(d.ctx, p.model); err != nil {
		return err
	}
	raw, err := d.peer.call(d.ctx, acpSessionPrompt, map[string]any{
		"sessionId": d.session,
		"prompt":    []map[string]string{{"type": "text", "text": p.text}},
	}, 0)
	if err != nil {
		return err
	}
	var end struct {
		StopReason string `json:"stopReason"`
	}
	if err := json.Unmarshal(raw, &end); err != nil {
		return fmt.Errorf("read the end of the turn: %w", err)
	}
	if end.StopReason != acpEndTurn {
		d.notice("The agent stopped this turn: " + strings.ReplaceAll(end.StopReason, "_", " ") + ".")
	}
	return nil
}

func (d *acpDriver) notice(text string) {
	d.r.Update(agentwire.SessionUpdate{SessionUpdate: agentwire.UpdateAgentMessage, Content: &agentwire.ContentBlock{Type: "text", Text: text},
		Meta: &agentwire.UpdateMeta{Nullify: agentwire.UpdateNullify{Reason: ReasonNotice}}})
	d.r.Output("\n[" + text + "]\n")
}

// PID is the pid of the agent, or 0 when it does not run.
func (d *acpDriver) PID() int { return d.run.PID() }

// Wait returns when the agent ended.
func (d *acpDriver) Wait() error {
	err := d.run.Wait()
	d.cancel()
	d.withdrawAll()
	if err != nil {
		return fmt.Errorf("%s: %w", d.agent, err)
	}
	return nil
}

// Stop ends the agent.
func (d *acpDriver) Stop(force bool) error {
	d.cancel()
	return d.run.Stop(force, d.peer.closed)
}

func (d *acpDriver) handle(m peerMessage) {
	switch {
	case m.Method == acpSessionUpdate:
		d.update(m.Params)
	case m.Method == acpPermission:
		d.permission(m)
	case len(m.ID) > 0:
		_ = d.peer.refuse(m.ID, "the Nullify daemon does not support "+m.Method)
	}
}

func (d *acpDriver) update(params json.RawMessage) {
	var p struct {
		Update json.RawMessage `json:"update"`
	}
	var u agentwire.SessionUpdate
	if json.Unmarshal(params, &p) != nil || json.Unmarshal(p.Update, &u) != nil || !slices.Contains(acpUpdates, u.SessionUpdate) {
		return
	}
	switch u.SessionUpdate {
	case agentwire.UpdateToolCall, agentwire.UpdateToolCallUpdate:
		d.keepTool(u.ToolCallID, p.Update)
	}
	d.r.Update(u)

	switch {
	case u.SessionUpdate == agentwire.UpdateAgentMessage && u.Content != nil:
		d.r.Output(u.Content.Text)
	case u.SessionUpdate == agentwire.UpdateToolCall:
		d.r.Output("\n$ " + u.Title + "\n")
	}
}

// keepTool adds the fields of a tool call to those that came before and returns
// them. A call that ended is forgotten.
func (d *acpDriver) keepTool(id string, raw json.RawMessage) map[string]json.RawMessage {
	d.mu.Lock()
	defer d.mu.Unlock()
	merged := map[string]json.RawMessage{}
	for _, fields := range []json.RawMessage{mustJSON(d.tools[id]), raw} {
		_ = json.Unmarshal(fields, &merged)
	}
	d.tools[id] = merged
	if ended := []string{`"` + agentwire.ToolCompleted + `"`, `"` + agentwire.ToolFailed + `"`}; slices.Contains(ended, string(merged["status"])) {
		delete(d.tools, id)
	}
	return merged
}

type acpOption struct {
	ID   string `json:"optionId"`
	Name string `json:"name"`
	Kind string `json:"kind"`
}

// permission opens a request for a question of the agent. A session with no
// approvals allows the call once and asks nobody.
func (d *acpDriver) permission(m peerMessage) {
	var p struct {
		ToolCall json.RawMessage `json:"toolCall"`
		Options  []acpOption     `json:"options"`
	}
	var call agentwire.SessionUpdate
	if json.Unmarshal(m.Params, &p) != nil || len(p.Options) == 0 {
		_ = d.peer.refuse(m.ID, "unreadable permission request")
		return
	}
	choose := func(id string) error {
		return d.peer.reply(m.ID, map[string]any{"outcome": map[string]string{"outcome": "selected", "optionId": id}})
	}
	if d.skipPermissions {
		for _, kind := range []string{agentwire.OptionAllowOnce, agentwire.OptionAllowAlways} {
			if i := slices.IndexFunc(p.Options, func(o acpOption) bool { return o.Kind == kind }); i >= 0 {
				_ = choose(p.Options[i].ID)
				return
			}
		}
	}

	var named struct {
		ID string `json:"toolCallId"`
	}
	_ = json.Unmarshal(p.ToolCall, &named)
	fields := d.keepTool(named.ID, p.ToolCall)
	fields["sessionUpdate"] = mustJSON(agentwire.UpdateToolCall)
	shown := mustJSON(fields)
	_ = json.Unmarshal(shown, &call)

	options, chosen := acpOptions(p.Options)
	paths, notes, partial := acpPaths(call)
	if len(call.RawInput) == 0 && len(call.ToolContent) == 0 && call.Kind != agentwire.ToolKindRead {
		partial = true
		notes = append(notes, "The agent did not say what it wants to do, so this request offers only Deny.")
	}
	if len(shown) > approvalMaxBytes {
		partial = true
		notes = append(notes, approvalTooLarge("The tool call", len(shown)))
		shown = mustJSON(map[string]any{"toolCallId": call.ToolCallID, "title": cutUTF8(call.Title, 512), "kind": call.Kind, "locations": call.Locations})
	}
	if partial {
		options = denyOnly(options)
	}

	requestID := "acp_" + d.session + "_" + strings.Trim(string(m.ID), `"`)
	d.mu.Lock()
	d.asks[requestID] = true
	d.mu.Unlock()
	d.r.Ask(agentwire.Request{
		RequestID:  requestID,
		Kind:       agentwire.RequestPermission,
		Title:      acpAgentName(d.agent) + " wants to use a tool",
		Question:   withNote(cmp.Or(call.Title, "The agent wants to use a tool"), strings.Join(notes, "\n")),
		AnswerType: agentwire.AnswerApproveDeny,
		Options:    options,
		ToolCall:   shown,
	}, func(_ context.Context, value agentlink.AnswerValue) error {
		id, ok := chosen[value.OptionID]
		if !ok {
			return fmt.Errorf("%w: %s does not offer %q here", ErrInvalidAction, d.agent, value.OptionID)
		}
		if strings.HasPrefix(value.OptionID, "allow") {
			for path, real := range paths {
				if err := linkMoved(path, real); err != nil {
					return err
				}
			}
		}
		d.mu.Lock()
		delete(d.asks, requestID)
		d.mu.Unlock()
		return choose(id)
	})
}

func acpAgentName(agent string) string {
	names := map[string]string{"cursor-agent": "Cursor", "antigravity": "Antigravity", "devin": "Devin"}
	return cmp.Or(names[agent], agent)
}

// acpOptions maps the options of the agent to request options, and each request
// option back to the id that the agent knows. The first option of a kind has
// the name of the kind, which `nullify session approve` uses.
func acpOptions(offered []acpOption) ([]agentwire.RequestOption, map[string]string) {
	var options []agentwire.RequestOption
	ids := map[string]string{}
	for _, o := range offered {
		option := agentwire.RequestOption{ID: o.Kind, Label: cmp.Or(o.Name, o.ID), Kind: o.Kind}
		if !slices.Contains(agentwire.OptionKinds, o.Kind) {
			option.ID, option.Kind = o.ID, agentwire.OptionChoice
		}
		if _, taken := ids[option.ID]; taken {
			option.ID = o.ID
		}
		ids[option.ID] = o.ID
		options = append(options, option)
	}
	return options, ids
}

// acpPaths returns the files that call changes and where each one lands, what a
// request says about their links, and whether a landing place is unknown.
func acpPaths(call agentwire.SessionUpdate) (paths map[string]string, notes []string, partial bool) {
	paths = map[string]string{}
	add := func(path string) {
		if _, seen := paths[path]; seen || path == "" {
			return
		}
		real, note, known := linkNote(path)
		paths[path] = real
		partial = partial || !known
		if note != "" {
			notes = append(notes, note)
		}
	}
	for _, c := range call.ToolContent {
		add(c.Path)
	}
	if slices.Contains([]string{agentwire.ToolKindEdit, agentwire.ToolKindDelete, agentwire.ToolKindMove}, call.Kind) {
		for _, l := range call.Locations {
			add(l.Path)
		}
	}
	return paths, notes, partial
}

func (d *acpDriver) withdrawAll() {
	d.mu.Lock()
	open := d.asks
	d.asks = map[string]bool{}
	d.mu.Unlock()
	for id := range open {
		d.r.Withdraw(id)
	}
}
