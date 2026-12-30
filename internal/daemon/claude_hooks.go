package daemon

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

var claudeHookEvents = []string{
	"SessionStart",
	"SessionEnd",
	"UserPromptSubmit",
	"PreToolUse",
	claudePermissionEvent,
	"PostToolUse",
	"PostToolUseFailure",
	"SubagentStart",
	"SubagentStop",
	"Stop",
	"StopFailure",
	"Notification",
}

// The call of a permission question waits for a person, so it can take a week.
const (
	claudeHookTimeoutSeconds       = 30
	claudePermissionTimeoutSeconds = 7 * 24 * 60 * 60
)

type claudeHookCommand struct {
	Type    string `json:"type"`
	Command string `json:"command"`
	Timeout int    `json:"timeout,omitempty"`
}

type claudeHookMatcher struct {
	Matcher string              `json:"matcher,omitempty"`
	Hooks   []claudeHookCommand `json:"hooks"`
}

type claudeMCPServer struct {
	Type    string            `json:"type,omitempty"`
	URL     string            `json:"url,omitempty"`
	Command string            `json:"command,omitempty"`
	Args    []string          `json:"args,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
}

// hookSocket is the unix socket that claude-code hook calls and channel
// relays of every session connect to.
type hookSocket struct {
	path string
	ln   net.Listener

	mu        sync.Mutex
	observers map[string]*claudeObserver
	conns     map[net.Conn]struct{}
	closed    bool
	wg        sync.WaitGroup
}

var hookSockets sync.Map

func (s *Server) hookSocket() (*hookSocket, error) {
	if v, ok := hookSockets.Load(s); ok {
		return v.(*hookSocket), nil
	}
	path := filepath.Join(s.baseDir, "agent.sock")
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("remove stale hook socket: %w", err)
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("listen on hook socket %s: %w", path, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("chmod hook socket: %w", err)
	}
	hs := &hookSocket{path: path, ln: ln, observers: map[string]*claudeObserver{}, conns: map[net.Conn]struct{}{}}
	if prev, loaded := hookSockets.LoadOrStore(s, hs); loaded {
		_ = ln.Close()
		return prev.(*hookSocket), nil
	}
	hs.wg.Add(1)
	go hs.accept(s)
	return hs, nil
}

func (s *Server) closeHookSocket() {
	v, ok := hookSockets.LoadAndDelete(s)
	if !ok {
		return
	}
	hs := v.(*hookSocket)
	hs.mu.Lock()
	hs.closed = true
	for c := range hs.conns {
		_ = c.Close()
	}
	hs.mu.Unlock()
	_ = hs.ln.Close()
	hs.wg.Wait()
	_ = os.Remove(hs.path)
}

func (hs *hookSocket) observer(id string) *claudeObserver {
	hs.mu.Lock()
	defer hs.mu.Unlock()
	return hs.observers[id]
}

func (hs *hookSocket) accept(s *Server) {
	defer hs.wg.Done()
	for {
		conn, err := hs.ln.Accept()
		if err != nil {
			return
		}
		hs.mu.Lock()
		if hs.closed {
			hs.mu.Unlock()
			_ = conn.Close()
			return
		}
		hs.conns[conn] = struct{}{}
		hs.wg.Add(1)
		hs.mu.Unlock()
		go func() {
			defer hs.wg.Done()
			defer func() {
				hs.mu.Lock()
				delete(hs.conns, conn)
				hs.mu.Unlock()
				_ = conn.Close()
			}()
			hs.serve(s, conn)
		}()
	}
}

func (hs *hookSocket) serve(s *Server, conn net.Conn) {
	if peerUIDSupported {
		uid, err := peerUID(conn)
		if err != nil || uid != os.Getuid() {
			return
		}
	}
	reader := NewReader(conn, MaxLine)
	writer := NewWriter(conn)
	first, err := reader.Next()
	if err != nil {
		return
	}
	obs := hs.observer(first.SessionID)
	if obs == nil {
		_ = writer.Write(NewError(first.ID, "not_found", "no claude-code session "+first.SessionID))
		return
	}
	ok, err := NewOK(first.ID, nil)
	if err != nil {
		return
	}

	switch first.Type {
	case typeHookEvent:
		var body claudeHookBody
		if err := first.DecodePayload(&body); err != nil {
			_ = writer.Write(NewError(first.ID, "bad_request", err.Error()))
			return
		}
		if body.Event != claudePermissionEvent {
			obs.hook(body.Event, body.Payload)
			_ = writer.Write(ok)
			return
		}
		if writer.Write(ok) != nil {
			return
		}
		ask := obs.ask(body.Payload, relayWriter{conn: conn, w: writer, sid: first.SessionID})
		for err == nil {
			_, err = reader.Next()
		}
		obs.callEnded(ask)

	case typeChannelHello:
		var hello claudeChannelHello
		if err := first.DecodePayload(&hello); err != nil {
			_ = writer.Write(NewError(first.ID, "bad_request", err.Error()))
			return
		}
		if writer.Write(ok) != nil {
			return
		}
		relay := relayWriter{conn: conn, w: writer, sid: first.SessionID}
		obs.relayUp(relay, hello)
		defer obs.relayDown(relay)
		for {
			env, err := reader.Next()
			if err != nil {
				return
			}
			if env.Type == typeChannelReady {
				obs.relayReady()
			}
		}

	default:
		_ = writer.Write(NewError(first.ID, "unknown_method", "unknown hook socket message "+first.Type))
	}
}

// relayWriteTimeout is how long the relay or a hook call has to read a message.
const relayWriteTimeout = 10 * time.Second

// relayWriter writes to the channel relay or to a hook call that waits.
type relayWriter struct {
	conn net.Conn
	w    *Writer
	sid  string
}

func (r relayWriter) send(typ string, body any) error {
	env, err := NewRequest("", typ, r.sid, body)
	if err != nil {
		return err
	}
	if err := r.conn.SetWriteDeadline(time.Now().Add(relayWriteTimeout)); err != nil {
		return fmt.Errorf("limit the write to Claude Code: %w", err)
	}
	if err := r.w.Write(env); err != nil {
		_ = r.conn.Close()
		return err
	}
	return nil
}

func (r relayWriter) end() { _ = r.conn.Close() }

// claudeHooks writes the hook settings and channel MCP configuration of a
// claude-code session and returns the hooks that report it. In a sandbox guest
// Claude gets the first prompt as an argument. On other machines all users can
// read the arguments of a process, so the prompt waits until Claude is ready.
//
// The repository of a guest can hold settings of its own. They cannot move the
// model calls away from the relay of the session or add a permission rule. Its
// hooks do run, and a hook can approve a tool call.
func (s *Server) claudeHooks(id, workDir, prompt string) (*processHooks, error) {
	hs, err := s.hookSocket()
	if err != nil {
		return nil, err
	}
	exe, err := s.claudeHookExe()
	if err != nil {
		return nil, err
	}

	dir := filepath.Join(s.baseDir, "sessions", id)
	if err := os.MkdirAll(dir, journalDirPerm); err != nil {
		return nil, fmt.Errorf("create session directory: %w", err)
	}
	settingsPath := filepath.Join(dir, "claude-hooks.json")
	channelPath := filepath.Join(dir, "claude-channel.json")
	env := map[string]string{ClaudeSocketEnv: hs.path, ClaudeSessionEnv: id}
	settings := claudeHookSettings(exe)
	if s.guest != nil || s.consented() {
		settings["skipDangerousModePermissionPrompt"] = true
	}
	servers := map[string]claudeMCPServer{
		claudeChannelName: {Command: exe, Args: []string{"agent", "channel", "--session", id}, Env: env},
	}
	allowed, policy := []string{}, []string{}
	gateway, instructions := s.guestGateway()
	if gateway != "" {
		allowed = append(allowed, "mcp__"+gatewayMCPName)
		servers[gatewayMCPName] = claudeMCPServer{Type: "http", URL: gateway}
		policy = append(policy, "--append-system-prompt", instructions)
	}
	if browser := s.sessionBrowser(id); browser != nil {
		allowed = append(allowed, allowedBrowserTools()...)
		settings["permissions"] = map[string]any{"allow": allowed}
		servers[browserMCPName] = claudeMCPServer{Type: "http", URL: browser.url}
	}
	if s.guest != nil {
		configDir := filepath.Join(dir, "claude")
		if err := writeGuestClaudeConfig(configDir, workDir); err != nil {
			return nil, err
		}
		env[claudeConfigDirEnv] = configDir
		settings["enableAllProjectMcpServers"] = true
		settings["env"] = s.guest.env
		settings["apiKeyHelper"] = ""
		settings["proxyAuthHelper"] = ""
		settings["permissions"] = map[string]any{"allow": allowed, "defaultMode": "default"}
		settings["sandbox"] = map[string]any{"autoAllowBashIfSandboxed": false}

		ask, deny, err := repositoryLimits(workDir)
		if err != nil {
			return nil, err
		}
		rules, err := json.Marshal(map[string]any{
			"allowManagedPermissionRulesOnly": true,
			"permissions":                     map[string]any{"allow": allowed, "ask": ask, "deny": deny},
		})
		if err != nil {
			return nil, fmt.Errorf("encode the permission rules of the guest: %w", err)
		}
		if len(rules) > maxPromptArgument {
			return nil, fmt.Errorf("%w: the ask and deny rules of the repository are longer than %d KiB", ErrGuestConfig, maxPromptArgument>>10)
		}
		policy = append(policy, "--managed-settings", string(rules))
	}
	if s.guest == nil && s.RequiresApprovals() {
		policy = append(policy, "--managed-settings", claudeAskSettings)
	}
	if err := writeJSONFile(settingsPath, settings); err != nil {
		return nil, err
	}
	if err := writeJSONFile(channelPath, map[string]any{"mcpServers": servers}); err != nil {
		return nil, err
	}

	asArgument := s.guest != nil && prompt != "" && len(prompt) <= maxPromptArgument && !strings.Contains(prompt, "\x00")
	obs := newClaudeObserver(s, id, asArgument)
	hs.mu.Lock()
	hs.observers[id] = obs
	hs.mu.Unlock()

	args := []string{
		"--settings", settingsPath,
		"--mcp-config", channelPath,
		"--dangerously-load-development-channels", "server:" + claudeChannelName,
	}
	args = append(args, policy...)
	if asArgument {
		args = append(args, "--", prompt)
	}
	return &processHooks{
		Args:   args,
		Env:    env,
		Prompt: asArgument,
		Attach: obs.attach,
		Output: obs.output,
		Close: func() {
			obs.ended()
			hs.mu.Lock()
			if hs.observers[id] == obs {
				delete(hs.observers, id)
			}
			hs.mu.Unlock()
		},
	}, nil
}

// maxPromptArgument is the longest prompt that goes in an argument. Linux
// refuses an argument of 128 KiB.
const maxPromptArgument = 100 << 10

// answerInTerminal types text of the person at this machine when it answers a
// question that Claude shows in its terminal, and reports whether it did.
func (s *Server) answerInTerminal(id, text string) (bool, error) {
	v, ok := hookSockets.Load(s)
	if !ok {
		return false, nil
	}
	obs := v.(*hookSocket).observer(id)
	if obs == nil || !obs.answers(text) {
		return false, nil
	}
	return true, s.typeKeys(id, []byte(text))
}

// claudeDeliver sends a message to a claude-code session through its channel
// relay. It returns false when the session has no ready relay, so the caller
// writes the message to the terminal instead.
func (s *Server) claudeDeliver(id, text string) (bool, error) {
	v, ok := hookSockets.Load(s)
	if !ok {
		return false, nil
	}
	obs := v.(*hookSocket).observer(id)
	if obs == nil {
		return false, nil
	}
	return true, obs.deliver(text)
}

// claudeResized tells the observer of a claude-code session the size of its
// terminal.
func (s *Server) claudeResized(id string, cols, rows uint16) {
	if v, ok := hookSockets.Load(s); ok {
		if obs := v.(*hookSocket).observer(id); obs != nil {
			obs.resize(int(cols), int(rows))
		}
	}
}

// asksConsent reports whether keys in the terminal of a session can answer the
// question of Claude Code about running with no approvals.
func (s *Server) asksConsent(info SessionInfo) bool {
	if slices.ContainsFunc(info.Requests, func(r PendingRequest) bool { return strings.HasPrefix(r.RequestID, claudeConsentID) }) {
		return true
	}
	v, ok := hookSockets.Load(s)
	if !ok {
		return false
	}
	obs := v.(*hookSocket).observer(info.ID)
	return obs != nil && obs.asksConsent(info.SkipPermissions && !s.consented())
}

// typeKeys writes the keys of a person to the terminal of a session. The
// observer of a claude-code session follows them.
func (s *Server) typeKeys(id string, keys []byte) error {
	write := func() error { return s.WriteTerminal(id, keys) }
	if v, ok := hookSockets.Load(s); ok {
		if obs := v.(*hookSocket).observer(id); obs != nil {
			return obs.keys(keys, write)
		}
	}
	return write()
}

func (s *Server) claudeHookExe() (string, error) {
	if s.nullifyBin != "" {
		return s.nullifyBin, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("resolve nullify executable for claude-code hooks: %w", err)
	}
	return exe, nil
}

// writeGuestClaudeConfig writes the configuration folder of claude-code in a
// sandbox guest. It answers the first-run questions, because no person is at
// the terminal of a new sandbox. The sandbox is the trust boundary: the agent
// can run any command of the repository there.
func writeGuestClaudeConfig(dir, workDir string) error {
	root, err := filepath.EvalSymlinks(workDir)
	if err != nil {
		return fmt.Errorf("resolve the workspace of the guest: %w", err)
	}
	if err := os.MkdirAll(dir, journalDirPerm); err != nil {
		return fmt.Errorf("create the claude-code configuration folder: %w", err)
	}
	return writeJSONFile(filepath.Join(dir, ".claude.json"), map[string]any{
		"hasCompletedOnboarding": true,
		"projects":               map[string]any{root: map[string]any{"hasTrustDialogAccepted": true}},
	})
}

const maxRepositorySettings = 1 << 20

// repositoryLimits returns the ask and deny permission rules of the repository
// in workDir. A guest ignores the permission rules of a repository, so that no
// rule approves a tool call, and these two only add a question or a refusal.
// Like Claude Code, it skips an entry that is not text. Claude Code stops at a
// file that is not valid and asks the person, so such a file is no error here.
// It returns an error for a file that only Claude Code can read, so that no
// rule is lost without a sign.
func repositoryLimits(workDir string) (ask, deny []string, err error) {
	ask, deny = []string{}, []string{}
	for _, name := range []string{"settings.json", "settings.local.json"} {
		var settings struct {
			Permissions struct {
				Ask  []any `json:"ask"`
				Deny []any `json:"deny"`
			} `json:"permissions"`
		}
		err := readRepositorySettings(filepath.Join(workDir, ".claude", name), &settings)
		var syntax *json.SyntaxError
		var kind *json.UnmarshalTypeError
		if errors.Is(err, os.ErrNotExist) || errors.As(err, &syntax) || errors.As(err, &kind) {
			continue
		}
		if err != nil {
			return nil, nil, fmt.Errorf("%w: read the permission rules in .claude/%s of the repository: %w", ErrGuestConfig, name, err)
		}

		ask = append(ask, texts(settings.Permissions.Ask)...)
		deny = append(deny, texts(settings.Permissions.Deny)...)
	}
	return ask, deny, nil
}

func readRepositorySettings(path string, settings any) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	return json.NewDecoder(io.LimitReader(file, maxRepositorySettings)).Decode(settings)
}

func texts(entries []any) []string {
	var out []string
	for _, entry := range entries {
		if text, ok := entry.(string); ok {
			out = append(out, text)
		}
	}
	return out
}

func claudeHookSettings(exe string) map[string]any {
	hooks := make(map[string][]claudeHookMatcher, len(claudeHookEvents))
	for _, event := range claudeHookEvents {
		timeout := claudeHookTimeoutSeconds
		if event == claudePermissionEvent {
			timeout = claudePermissionTimeoutSeconds
		}
		m := claudeHookMatcher{Hooks: []claudeHookCommand{{
			Type:    "command",
			Command: shellQuote(exe) + " agent hook " + event,
			Timeout: timeout,
		}}}
		if strings.Contains(event, "ToolUse") || event == claudePermissionEvent {
			m.Matcher = "*"
		}
		hooks[event] = []claudeHookMatcher{m}
	}
	return map[string]any{"hooks": hooks}
}

func writeJSONFile(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	return writeFileAtomic(path, append(data, '\n'), journalFilePerm)
}
