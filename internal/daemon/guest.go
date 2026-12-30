package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/childenv"
	"github.com/nullify-platform/cli/internal/guestcli"
)

// Environment of the daemon in a sandbox guest. The guest server sets it
// before it starts `nullify daemon serve --guest`.
const (
	GuestLinkURLEnv     = "NULLIFY_AGENT_LINK_URL"
	GuestSessionFileEnv = "NULLIFY_AGENT_SESSION_FILE"
	GuestWorkspaceEnv   = "NULLIFY_AGENT_WORKSPACE"
	GuestModelURLPrefix = "NULLIFY_MODEL_URL_"
)

// Model providers that the session relay serves to a guest.
const (
	ProviderAnthropic = "anthropic"
	ProviderFireworks = "fireworks"
	ProviderOpenAI    = "openai"
)

// guestRelayToken is the bearer that claude-code sends to the model relay.
// Claude Code does not start without one. It is not a credential: the relay
// removes it and adds the session's own credential.
const guestRelayToken = "nullify-sandbox-relay"

const maxGuestStartBytes = 1 << 20

// guestLinkInstance names the one agent link of a guest; its session
// belongs to it.
const guestLinkInstance = "sandbox-guest"

// guestEnvNames are the environment variables a guest daemon keeps. Every
// other variable is removed, so no credential in the guest reaches a
// backend. The proxy and certificate variables let git, npm and the model
// clients reach the network through the sandbox egress.
var guestEnvNames = childenv.New(runtime.GOOS,
	"NO_PROXY", "no_proxy",
	"SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS", "GIT_SSL_CAINFO", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
	GuestLinkURLEnv, GuestSessionFileEnv, GuestWorkspaceEnv, guestcli.EnvGatewayMode, guestcli.EnvGatewayURL,
)

// guestProxyNames are the proxy URL variables a guest daemon keeps, with
// any user name and password removed.
var guestProxyNames = []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"}

// GuestEnv returns the entries of environ that a guest daemon keeps: the
// names in an allow-list, the proxy addresses without their credentials and
// the model relay addresses.
func GuestEnv(environ []string) []string {
	var out []string
	for _, entry := range environ {
		name, value, _ := strings.Cut(entry, "=")
		switch {
		case guestEnvNames.Has(name), strings.HasPrefix(name, GuestModelURLPrefix) && name != GuestModelURLPrefix:
			out = append(out, entry)
		case slices.Contains(guestProxyNames, name):
			out = append(out, name+"="+withoutUserinfo(value))
		}
	}
	return out
}

// guestProxyEnv returns each proxy variable of the sandbox, empty when the
// sandbox has none, so that no other settings can add one. The model relay is
// on loopback, which never goes through a proxy.
func guestProxyEnv(getenv func(string) string) map[string]string {
	env := map[string]string{}
	for _, name := range guestProxyNames {
		env[name] = getenv(name)
	}
	for _, name := range []string{"NO_PROXY", "no_proxy"} {
		env[name] = strings.TrimPrefix(getenv(name)+",127.0.0.1,localhost", ",")
	}
	return env
}

// withoutUserinfo removes the user name and password from a proxy URL, with
// or without a scheme.
func withoutUserinfo(proxy string) string {
	start := 0
	if i := strings.Index(proxy, "://"); i >= 0 {
		start = i + len("://")
	}
	end := len(proxy)
	if i := strings.IndexAny(proxy[start:], "/?#"); i >= 0 {
		end = start + i
	}
	at := strings.LastIndex(proxy[start:end], "@")
	if at < 0 {
		return proxy
	}
	return proxy[:start] + proxy[start+at+1:]
}

// GuestBackends are the agent backends a guest daemon runs.
var GuestBackends = []string{AgentNullify, "claude-code", "codex"}

// ErrGuestConfig means the guest environment or session file is not valid.
var ErrGuestConfig = errors.New("invalid sandbox guest configuration")

// ErrGuestDenied means Nullify refused the session of the guest.
var ErrGuestDenied = errors.New("nullify refused the sandbox guest session")

// guestEndCheck is how often a guest checks whether its session ended and
// Nullify has every event of it.
const guestEndCheck = time.Second

// GuestStart is the session start request in the guest's session file.
type GuestStart struct {
	SkipPermissions bool              `json:"skipPermissions,omitempty"`
	SessionID       string            `json:"sessionId"`
	Mode            string            `json:"mode"`
	Backend         string            `json:"backend"`
	Model           string            `json:"model,omitempty"`
	Prompt          string            `json:"prompt"`
	Title           string            `json:"title,omitempty"`
	Repo            agentwire.RepoRef `json:"repo"`
	Providers       []string          `json:"providers"`
	Snapshot        bool              `json:"snapshot"`
	ExpiresAt       time.Time         `json:"expiresAt"`
}

// Guest is the configuration of a daemon in a sandbox guest. Every address
// is a loopback address of the session relay.
type Guest struct {
	Start     GuestStart
	LinkURL   string
	Workspace string
	// ModelURLs maps each model provider to the base URL of its relay.
	ModelURLs map[string]string
}

// LoadGuest reads the guest configuration from environ. It refuses an
// address that is not loopback, a backend that a guest does not run, and a
// provider of the session that has no model relay.
func LoadGuest(environ []string) (Guest, error) {
	env := map[string]string{}
	models := map[string]string{}
	for _, entry := range environ {
		name, value, _ := strings.Cut(entry, "=")
		env[name] = value
		if provider, ok := strings.CutPrefix(name, GuestModelURLPrefix); ok && provider != "" {
			models[strings.ToLower(provider)] = value
		}
	}

	link, err := agentlink.GuestLinkURL(env[GuestLinkURLEnv])
	if err != nil {
		return Guest{}, fmt.Errorf("%w: %s: %w", ErrGuestConfig, GuestLinkURLEnv, err)
	}
	for provider, raw := range models {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "http" || !agentlink.Loopback(u.Host) {
			return Guest{}, fmt.Errorf("%w: the model relay of %s is not a loopback http:// URL", ErrGuestConfig, provider)
		}
	}
	workspace := env[GuestWorkspaceEnv]
	if info, err := os.Stat(workspace); !filepath.IsAbs(workspace) || err != nil || !info.IsDir() {
		return Guest{}, fmt.Errorf("%w: %s %q is not a folder", ErrGuestConfig, GuestWorkspaceEnv, workspace)
	}

	start, err := readGuestStart(env[GuestSessionFileEnv])
	if err != nil {
		return Guest{}, err
	}
	for _, provider := range start.Providers {
		if _, ok := models[provider]; !ok {
			return Guest{}, fmt.Errorf("%w: the session uses %s, which has no model relay", ErrGuestConfig, provider)
		}
	}
	return Guest{Start: start, LinkURL: link, Workspace: workspace, ModelURLs: models}, nil
}

// ApplyGuestEnv keeps only the GuestEnv entries in the environment of this
// process, so the daemon and everything it starts see no other variable.
func ApplyGuestEnv() error {
	kept := GuestEnv(os.Environ())
	os.Clearenv()
	for _, entry := range kept {
		name, value, _ := strings.Cut(entry, "=")
		if err := os.Setenv(name, value); err != nil {
			return fmt.Errorf("set the guest environment: %w", err)
		}
	}
	return nil
}

func readGuestStart(path string) (GuestStart, error) {
	f, err := os.Open(path)
	if err != nil {
		return GuestStart{}, fmt.Errorf("%w: read the session file: %w", ErrGuestConfig, err)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxGuestStartBytes+1))
	if err != nil {
		return GuestStart{}, fmt.Errorf("%w: read the session file: %w", ErrGuestConfig, err)
	}
	if len(raw) > maxGuestStartBytes {
		return GuestStart{}, fmt.Errorf("%w: the session file is over %d bytes", ErrGuestConfig, maxGuestStartBytes)
	}

	var start GuestStart
	if err := json.Unmarshal(raw, &start); err != nil {
		return GuestStart{}, fmt.Errorf("%w: decode the session file: %w", ErrGuestConfig, err)
	}
	switch {
	case start.SessionID == "" || !ValidSessionID(guestLocalID(start.SessionID)):
		return GuestStart{}, fmt.Errorf("%w: session id %q", ErrGuestConfig, start.SessionID)
	case !slices.Contains(GuestBackends, start.Backend):
		return GuestStart{}, fmt.Errorf("%w: a sandbox guest does not run the %q backend", ErrGuestConfig, start.Backend)
	case start.Backend == "codex" && !slices.Equal(start.Providers, []string{ProviderOpenAI}):
		return GuestStart{}, fmt.Errorf("%w: codex requires the OpenAI relay", ErrGuestConfig)
	case !slices.Contains(agentwire.Modes, start.Mode):
		return GuestStart{}, fmt.Errorf("%w: mode %q", ErrGuestConfig, start.Mode)
	}
	return start, nil
}

func guestLocalID(sessionID string) string { return "nl-" + strings.ToLower(sessionID) }

// sessionRequest is the daemon session of the guest. claude-code sends its
// model calls to the anthropic relay, and no provider key reaches it.
func (g Guest) sessionRequest() CreateSessionRequest {
	req := CreateSessionRequest{
		ID:              guestLocalID(g.Start.SessionID),
		Agent:           g.Start.Backend,
		SkipPermissions: g.Start.SkipPermissions,
		WorkDir:         g.Workspace,
		Prompt:          g.Start.Prompt,
		RemoteID:        g.Start.SessionID,
		LinkInstance:    guestLinkInstance,
		Title:           g.Start.Title,
		Mode:            g.Start.Mode,
		Model:           g.Start.Model,
		Env: map[string]string{
			"ANTHROPIC_API_KEY":       "",
			"ANTHROPIC_AUTH_TOKEN":    "",
			"CLAUDE_CODE_OAUTH_TOKEN": "",
			"OPENAI_API_KEY":          "",
			"FIREWORKS_API_KEY":       "",
			"GEMINI_API_KEY":          "",
			"GOOGLE_API_KEY":          "",
		},
	}
	maps.Copy(req.Env, guestProxyEnv(os.Getenv))
	maps.Copy(req.Env, guestcli.SessionEnv(os.Getenv))
	if req.Agent == "codex" {
		req.Env["OPENAI_BASE_URL"] = strings.TrimRight(g.ModelURLs[ProviderOpenAI], "/") + "/v1"
		req.Env["OPENAI_API_KEY"] = guestRelayToken
		req.Env["CODEX_API_KEY"] = guestRelayToken
	}
	if anthropic, ok := g.ModelURLs[ProviderAnthropic]; ok && req.Agent == "claude-code" {
		req.Env["ANTHROPIC_BASE_URL"] = anthropic
		req.Env["ANTHROPIC_AUTH_TOKEN"] = guestRelayToken
		req.Env["CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST"] = "1"
		req.Env["CLAUDE_CODE_USE_BEDROCK"] = ""
		req.Env["CLAUDE_CODE_USE_VERTEX"] = ""
		req.Env["CLAUDE_CODE_USE_FOUNDRY"] = ""
		req.Env["CLAUDE_CODE_ENABLE_TELEMETRY"] = ""
	}
	return req
}

// gatewayMCPName is the MCP server of the tool gateway in the settings of an
// agent.
const gatewayMCPName = "nullify"

// guestGateway returns the MCP address of the tool gateway and the text that
// tells an agent about it. Both are empty outside a sandbox guest and in a
// guest with no gateway.
func (s *Server) guestGateway() (mcpURL, instructions string) {
	if s.guest == nil {
		return "", ""
	}
	mcpURL, err := guestcli.MCPURL(os.Getenv)
	if err != nil {
		return "", ""
	}
	return mcpURL, guestcli.AgentInstructions()
}

func (g Guest) config() (agentlink.Config, error) {
	return agentlink.Config{AllowedRoots: []string{g.Workspace}}, nil
}

func (g Guest) hostInfo() agentwire.HostInfo {
	info := LocalHostInfo()
	info.Backends = []string{g.Start.Backend}
	return info
}

// guestSlot is the one session that a guest daemon runs. The commands of the
// agent reach the socket of the daemon too, and the session relay closes the
// agent link when the guest names another session.
type guestSlot struct {
	id    string
	taken bool
	// env is the environment that the settings of a repository cannot change.
	env map[string]string
}

func (g *guestSlot) take(id string) error {
	if g.taken || id != g.id {
		return fmt.Errorf("%w: a sandbox runs one session", ErrTooManySessions)
	}
	g.taken = true
	return nil
}

// RunGuest starts the session of a sandbox guest and reports it over the
// guest's agent link. It reads no host token, login or model key: the
// session relay adds every credential. It returns once the session ended
// and Nullify has every event and cancel of it, so the daemon
// exits and the guest status route reports the exit. It returns when ctx
// ends too. With a chrome, the agent and the people in the session share
// one browser. After it starts, the daemon creates no other session.
func (s *Server) RunGuest(ctx context.Context, g Guest, chrome *agentlink.ChromeLauncher) error {
	var streams agentlink.CDPLauncher
	if chrome != nil && chrome.CanOpenPort() {
		browser, err := s.startGuestBrowser(chrome.Path, guestLocalID(g.Start.SessionID))
		if err != nil {
			return err
		}
		defer browser.stop()
		s.browser = browser
		streams = chrome
	}

	request := g.sessionRequest()
	s.mu.Lock()
	s.guest = &guestSlot{id: request.ID, env: request.Env}
	s.mu.Unlock()
	info, err := s.CreateSession(request)
	if err != nil {
		return fmt.Errorf("start the guest session %s: %w", g.Start.SessionID, err)
	}

	host := &LinkHost{s: s, config: g.config, info: g.hostInfo, instance: guestLinkInstance, defaultInstance: func() string { return guestLinkInstance }, workspace: true}
	link := agentlink.New(agentlink.Options{
		Creds:  agentlink.Guest{SessionID: g.Start.SessionID},
		Local:  host,
		Config: g.config,
		Logf:   func(m string) { s.logf("%s", m) },
		URL:    func(string, agentlink.LinkToken) string { return g.LinkURL },
		CDP:    streams,
	})
	s.SetChangeObserver(func(string) { link.Wake() })
	defer s.SetChangeObserver(nil)

	linkCtx, stopLink := context.WithCancel(ctx)
	defer stopLink()
	linkDone := make(chan error, 1)
	go func() { linkDone <- link.Run(linkCtx) }()

	tick := time.NewTicker(guestEndCheck)
	defer tick.Stop()
	for {
		select {
		case err := <-linkDone:
			return err
		case <-tick.C:
		}
		sess, err := s.lookupSession(info.ID)
		if err != nil {
			return fmt.Errorf("read the guest session %s: %w", g.Start.SessionID, err)
		}
		ended, err := guestEnded(sess)
		if !ended {
			continue
		}
		s.logf("guest session %s ended and Nullify has all of it; the daemon exits", g.Start.SessionID)
		stopLink()
		<-linkDone
		return err
	}
}

// guestEnded reports whether the session of a guest ended and Nullify has
// every event and cancel of it, as LinkHost.Sessions decides. A session
// that Nullify refused ends with ErrGuestDenied.
func guestEnded(sess *managedSession) (bool, error) {
	info := sess.journal.Info()
	if info.LinkDenied != "" {
		return true, fmt.Errorf("%w: %s", ErrGuestDenied, info.LinkDenied)
	}
	if isActiveStatus(info.Status) || sess.acp == nil {
		return false, nil
	}
	reported := info.LinkAcked.Seq >= int64(sess.acp.Info().LastSeq) && len(info.OutboundCancels) == 0
	return reported, nil
}
