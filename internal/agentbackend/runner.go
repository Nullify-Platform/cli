package agentbackend

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/gateway"
	"github.com/nullify-platform/cli/internal/providerhome"
)

const maxOutput = 4 << 20

// Config selects the provider executable. Adapter uses the documented stdin /
// stdout contract, with literal argv and no shell interpolation.
type Config struct {
	Name         string
	Adapter      []string
	Handler      http.Handler
	ToolProvider BridgeToolProvider
	Tools        []string
	// ViaGateway routes external CLI LLM requests through GatewayProxy instead of direct provider credentials.
	ViaGateway bool
	// GatewayProxy is the loopback AI Gateway reverse proxy used when ViaGateway is true.
	GatewayProxy *gateway.Proxy
	// CloseProxyOnClose closes GatewayProxy when a Session built from this Config closes.
	CloseProxyOnClose bool
	// CodingMode runs the external CLI in WorkDir with workspace tools enabled instead of a read-only temp dir.
	CodingMode bool
	// WorkDir is the repository directory used when CodingMode is true.
	WorkDir string
	// SessionID resumes a previous provider session when supported by the provider CLI.
	SessionID string
	// OnUpdate receives live streaming output updates from the provider subprocess.
	OnUpdate func(StreamUpdate)
	// LookPath overrides exec.LookPath for binary detection in tests.
	LookPath func(string) (string, error)
}

// Run invokes one provider turn. It never passes tenant credentials, inherited
// Nullify environment variables, or the unrestricted tool registry.
func Run(ctx context.Context, cfg Config, prompt string) (string, error) {
	res, err := RunStream(ctx, cfg, prompt)
	if err != nil {
		return "", err
	}
	return res.Answer, nil
}

// RunStream invokes one provider turn, emitting live StreamUpdate deltas to cfg.OnUpdate
// and returning the final answer and optional provider session ID.
func RunStream(ctx context.Context, cfg Config, prompt string) (RunResult, error) {
	env, err := launchEnvironment(cfg.Name)
	if err != nil {
		return RunResult{}, err
	}
	return runStream(ctx, cfg, prompt, env)
}

func run(ctx context.Context, cfg Config, prompt string, env []string) (string, error) {
	res, err := runStream(ctx, cfg, prompt, env)
	if err != nil {
		return "", err
	}
	return res.Answer, nil
}

func runStream(ctx context.Context, cfg Config, prompt string, env []string) (RunResult, error) {
	if err := validateBackendConfig(cfg); err != nil {
		return RunResult{}, err
	}

	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	provider := cfg.ToolProvider
	if provider == nil {
		provider = NewStaticToolProvider(cfg.Handler, cfg.Tools)
	}
	bridge, err := StartBridgeWithProvider(ctx, provider)
	if err != nil {
		return RunResult{}, fmt.Errorf("start defensive bridge: %w", err)
	}
	defer bridge.Close()

	tempDir, err := os.MkdirTemp("", "nullify-agent-")
	if err != nil {
		return RunResult{}, err
	}
	defer func() { _ = os.RemoveAll(tempDir) }()

	if len(cfg.Tools) == 0 && len(bridge.Tools) > 0 {
		cfg.Tools = bridge.Tools
	}

	argv, err := invocation(cfg, bridge, tempDir)
	if err != nil {
		return RunResult{}, err
	}

	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	if cfg.CodingMode && strings.TrimSpace(cfg.WorkDir) != "" {
		cmd.Dir = cfg.WorkDir
	} else {
		cmd.Dir = tempDir // Never discover project hooks, skills or MCP servers in defensive mode.
	}

	childEnv := append(env[:len(env):len(env)],
		"NULLIFY_AGENT_MCP_URL="+bridge.URL,
		"NULLIFY_AGENT_MCP_TOKEN="+bridge.Token,
	)
	if cfg.ViaGateway {
		childEnv = applyEnvOverrides(childEnv, gatewayEnvOverrides(cfg.GatewayProxy, cfg.Name))
	}
	cmd.Env = childEnv
	cmd.Stdin = strings.NewReader(prompt)

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return RunResult{}, fmt.Errorf("open %s stdout: %w", cfg.Name, err)
	}
	stderr := &limitedOutput{cancel: cancel}
	cmd.Stderr = stderr
	cmd.WaitDelay = 2 * time.Second
	containProcess(cmd)

	if err := cmd.Start(); err != nil {
		return RunResult{}, fmt.Errorf("%s failed: %w; check its installation and provider login", cfg.Name, err)
	}

	parser := newStreamParser(cfg.Name, cfg.OnUpdate)
	var (
		rawAdapterBuf bytes.Buffer
		stdoutOver    bool
		parseErr      error
	)

	if cfg.Name == "adapter" {
		buf := make([]byte, 32*1024)
		for {
			n, rerr := stdoutPipe.Read(buf)
			if n > 0 {
				if rawAdapterBuf.Len()+n > maxOutput {
					stdoutOver = true
					cancel()
					break
				}
				rawAdapterBuf.Write(buf[:n])
			}
			if errors.Is(rerr, io.EOF) {
				break
			}
			if rerr != nil {
				break
			}
		}
	} else {
		br := bufio.NewReaderSize(stdoutPipe, 64*1024)
		totalBytes := 0
		for {
			line, rerr := br.ReadString('\n')
			if len(line) > 0 {
				totalBytes += len(line)
				if totalBytes > maxOutput {
					stdoutOver = true
					cancel()
					break
				}
				if parseErr == nil {
					if ferr := parser.FeedLine(strings.TrimRight(line, "\r\n")); ferr != nil {
						parseErr = ferr
					}
				}
			}
			if errors.Is(rerr, io.EOF) {
				break
			}
			if rerr != nil {
				break
			}
		}
	}

	waitErr := cmd.Wait()
	if stdoutOver || stderr.overflow {
		return RunResult{}, fmt.Errorf("%s output exceeds 4 MiB", cfg.Name)
	}
	if ctx.Err() != nil {
		return RunResult{}, ctx.Err()
	}

	apiStatus := parser.APIErrorStatus()
	if apiStatus == 0 {
		apiStatus = detectBudgetErrorStatus(stderr.Bytes())
	}
	if err := formatProviderAPIError(cfg.Name, apiStatus); err != nil {
		return RunResult{}, err
	}

	if waitErr != nil {
		return RunResult{}, fmt.Errorf("%s failed: %w; check its installation and provider login", cfg.Name, waitErr)
	}

	if cfg.Name == "adapter" {
		answer := rawAdapterBuf.String()
		if strings.TrimSpace(answer) == "" {
			return RunResult{}, fmt.Errorf("%s returned no answer", cfg.Name)
		}
		return RunResult{Answer: answer}, nil
	}

	if parseErr != nil {
		return RunResult{}, parseErr
	}
	return parser.Finalize()
}

func validateBackendConfig(cfg Config) error {
	switch cfg.Name {
	case "cursor-agent", "antigravity":
		if !cfg.CodingMode {
			return fmt.Errorf("%s cannot run in defensive read-only mode because it lacks verified read-only tool-restriction flags; enable --coding-mode or use gateway, claude-code, or codex", cfg.Name)
		}
	}
	if cfg.ViaGateway {
		if !supportsGatewayProxy(cfg.Name) {
			return fmt.Errorf("%s cannot route requests through the Nullify AI Gateway loopback proxy (--via-gateway); use gateway, claude-code, or codex", cfg.Name)
		}
		if cfg.GatewayProxy == nil {
			return fmt.Errorf("via-gateway is enabled for %s, but no gateway proxy is configured", cfg.Name)
		}
	}
	return nil
}

func supportsGatewayProxy(name string) bool {
	switch name {
	case "claude-code", "codex":
		return true
	default:
		return false
	}
}

func gatewayEnvOverrides(proxy *gateway.Proxy, name string) map[string]string {
	overrides := map[string]string{
		"ANTHROPIC_API_KEY":       "",
		"CLAUDE_CODE_OAUTH_TOKEN": "",
		"OPENAI_API_KEY":          "",
		"CURSOR_API_KEY":          "",
		"ANTIGRAVITY_API_KEY":     "",
		"GEMINI_API_KEY":          "",
		"GOOGLE_API_KEY":          "",
		"FIREWORKS_API_KEY":       "",
	}
	if proxy != nil {
		for k, v := range proxy.EnvForChild(gatewayProviderForBackend(name)) {
			overrides[k] = v
		}
	}
	return overrides
}

func formatProviderAPIError(name string, status int) error {
	switch status {
	case http.StatusPaymentRequired:
		return fmt.Errorf("%w: %s returned HTTP 402 (AI budget limit reached). Run 'nullify usage status' to inspect your limits", gateway.ErrBudgetExceeded, name)
	case http.StatusTooManyRequests:
		if name == "claude-code" {
			return fmt.Errorf("claude-code returned HTTP 429. Check the selected profile and its /usage report before retrying")
		}
		return fmt.Errorf("%s returned HTTP 429 (rate limited). Wait and try again", name)
	case http.StatusUnauthorized:
		if name == "claude-code" {
			return fmt.Errorf("claude-code authentication failed (401). Sign in to Claude Code and try again")
		}
		return fmt.Errorf("%s authentication failed (401). Check provider credentials and try again", name)
	case 529:
		if name == "claude-code" {
			return fmt.Errorf("claude-code is overloaded (529). Try again later")
		}
		return fmt.Errorf("%s is overloaded (529). Try again later", name)
	default:
		return nil
	}
}

func detectBudgetErrorStatus(raw []byte) int {
	if len(raw) == 0 {
		return 0
	}
	return inferAPIStatusFromText(string(raw))
}

func inferAPIStatusFromText(text string) int {
	lower := strings.ToLower(text)
	if strings.Contains(lower, "ai budget limit reached") ||
		strings.Contains(lower, "budget exceeded") ||
		(strings.Contains(lower, "402") && (strings.Contains(lower, "payment required") || strings.Contains(lower, "budget") || strings.Contains(lower, "limit") || strings.Contains(lower, "quota"))) {
		return http.StatusPaymentRequired
	}
	return 0
}

func gatewayProviderForBackend(name string) string {
	switch name {
	case "claude-code":
		return "anthropic"
	case "codex":
		return "openai"
	default:
		return "all"
	}
}

func applyEnvOverrides(base []string, overrides map[string]string) []string {
	if len(overrides) == 0 {
		return base
	}
	out := make([]string, 0, len(base)+len(overrides))
	for _, entry := range base {
		key, _, _ := strings.Cut(entry, "=")
		if _, replaced := overrides[key]; replaced {
			continue
		}
		out = append(out, entry)
	}
	for k, v := range overrides {
		if v == "" {
			continue
		}
		out = append(out, k+"="+v)
	}
	return out
}

func detectBinary(lookPath func(string) (string, error), candidates ...string) string {
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	for _, c := range candidates {
		if _, err := lookPath(c); err == nil {
			return c
		}
	}
	if len(candidates) > 0 {
		return candidates[0]
	}
	return ""
}

func writeMCPConfig(dir string, b *Bridge) (string, error) {
	data, err := json.Marshal(map[string]any{"mcpServers": map[string]any{
		"nullify": map[string]any{
			"type": "http",
			"url":  b.URL,
			"headers": map[string]string{
				"Authorization": "Bearer " + b.Token,
			},
		},
	}})
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, "mcp.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		return "", err
	}
	return path, nil
}

func invocation(cfg Config, b *Bridge, dir string) ([]string, error) {
	switch cfg.Name {
	case "claude-code":
		path, err := writeMCPConfig(dir, b)
		if err != nil {
			return nil, err
		}
		if cfg.CodingMode {
			args := []string{"claude", "-p", "--output-format", "stream-json",
				"--verbose", "--include-partial-messages",
				"--mcp-config", path}
			if cfg.SessionID != "" {
				args = append(args, "--resume", cfg.SessionID)
			}
			return args, nil
		}
		args := []string{"claude", "-p", "--output-format", "stream-json",
			"--verbose", "--include-partial-messages",
			"--no-session-persistence", "--restricted", "--tools", "",
			"--disable-slash-commands", "--setting-sources", "",
			"--strict-mcp-config", "--mcp-config", path,
			"--permission-mode", "dontAsk"}
		for _, name := range cfg.Tools {
			args = append(args, "--allowedTools", "mcp__nullify__"+name)
		}
		return args, nil

	case "codex":
		urlJSON, _ := json.Marshal(b.URL)
		if cfg.CodingMode {
			if cfg.SessionID != "" {
				return []string{"codex", "exec",
					"--sandbox", "workspace-write",
					"resume", "--json",
					"-c", "mcp_servers.nullify.url=" + string(urlJSON),
					"-c", `mcp_servers.nullify.bearer_token_env_var="NULLIFY_AGENT_MCP_TOKEN"`,
					"-c", `mcp_servers.nullify.required=true`,
					cfg.SessionID, "-"}, nil
			}
			return []string{"codex", "exec", "--json",
				"--sandbox", "workspace-write",
				"-c", "mcp_servers.nullify.url=" + string(urlJSON),
				"-c", `mcp_servers.nullify.bearer_token_env_var="NULLIFY_AGENT_MCP_TOKEN"`,
				"-c", `mcp_servers.nullify.required=true`, "-"}, nil
		}
		return []string{"codex", "exec", "--json", "--ephemeral",
			"--ignore-user-config", "--ignore-rules", "--skip-git-repo-check",
			"--sandbox", "read-only", "--disable", "shell_tool",
			"--disable", "shell_snapshot", "--disable", "multi_agent",
			"-c", `web_search="disabled"`,
			"-c", "mcp_servers.nullify.url=" + string(urlJSON),
			"-c", `mcp_servers.nullify.bearer_token_env_var="NULLIFY_AGENT_MCP_TOKEN"`,
			"-c", `mcp_servers.nullify.required=true`, "-"}, nil

	case "cursor-agent":
		if !cfg.CodingMode {
			return nil, fmt.Errorf("cursor-agent cannot run in defensive read-only mode because it lacks verified read-only tool-restriction flags; enable --coding-mode or use gateway, claude-code, or codex")
		}
		path, err := writeMCPConfig(dir, b)
		if err != nil {
			return nil, err
		}
		bin := detectBinary(cfg.LookPath, "cursor-agent", "agent")
		args := []string{bin, "--print", "--output-format", "stream-json", "--mcp-config", path}
		if strings.TrimSpace(cfg.WorkDir) != "" {
			args = append(args, "--workspace", cfg.WorkDir)
		}
		if cfg.SessionID != "" {
			args = append(args, "--resume", cfg.SessionID)
		}
		return args, nil

	case "antigravity":
		if !cfg.CodingMode {
			return nil, fmt.Errorf("antigravity cannot run in defensive read-only mode because it lacks verified read-only tool-restriction flags; enable --coding-mode or use gateway, claude-code, or codex")
		}
		path, err := writeMCPConfig(dir, b)
		if err != nil {
			return nil, err
		}
		bin := detectBinary(cfg.LookPath, "antigravity", "agy")
		args := []string{bin, "--print", "--output-format", "stream-json", "--mcp-config", path}
		if cfg.SessionID != "" {
			args = append(args, "--resume", cfg.SessionID)
		}
		return args, nil

	case "adapter":
		if len(cfg.Adapter) > 0 && cfg.Adapter[0] != "" {
			return append([]string(nil), cfg.Adapter...), nil
		}
	}
	return nil, fmt.Errorf("invalid external backend %q", cfg.Name)
}

func launchEnvironment(name string) ([]string, error) {
	home, err := providerhome.Resolve(name)
	if err != nil {
		return nil, err
	}
	env := providerEnvironment(name, os.Environ())
	if home.Dir == "" {
		return env, nil
	}
	out := env[:0]
	for _, entry := range env {
		key, _, _ := strings.Cut(entry, "=")
		if key == home.Key || home.Named && (key == "ANTHROPIC_API_KEY" || key == "CLAUDE_CODE_OAUTH_TOKEN" || key == "OPENAI_API_KEY") {
			continue
		}
		out = append(out, entry)
	}
	return append(out, home.Key+"="+home.Dir), nil
}

// Only provider login and basic process settings are inherited. In particular,
// no NULLIFY_*, cloud, GitHub, proxy, or dynamic-loader credentials are passed.
func providerEnvironment(name string, env []string) []string {
	allowed := map[string]bool{"PATH": true, "HOME": true, "USERPROFILE": true,
		"USER": true, "LOGNAME": true,
		"SystemRoot": true, "TMPDIR": true, "TEMP": true, "LANG": true}
	switch name {
	case "claude-code":
		allowed["CLAUDE_CONFIG_DIR"] = true
		allowed["ANTHROPIC_API_KEY"] = true
		allowed["CLAUDE_CODE_OAUTH_TOKEN"] = true
	case "codex":
		allowed["CODEX_HOME"] = true
		allowed["OPENAI_API_KEY"] = true
	case "cursor-agent":
		allowed["CURSOR_API_KEY"] = true
		allowed["CURSOR_CONFIG_DIR"] = true
		allowed["ANTHROPIC_API_KEY"] = true
		allowed["OPENAI_API_KEY"] = true
	case "antigravity":
		allowed["ANTIGRAVITY_API_KEY"] = true
		allowed["ANTIGRAVITY_CONFIG_DIR"] = true
		allowed["GEMINI_API_KEY"] = true
		allowed["GOOGLE_API_KEY"] = true
	}
	var out []string
	for _, entry := range env {
		key, _, _ := strings.Cut(entry, "=")
		if allowed[key] {
			out = append(out, entry)
		}
	}
	return out
}

type limitedOutput struct {
	buffer   bytes.Buffer
	cancel   context.CancelFunc
	overflow bool
}

func (b *limitedOutput) Bytes() []byte { return b.buffer.Bytes() }

func (b *limitedOutput) Write(p []byte) (int, error) {
	if b.buffer.Len()+len(p) > maxOutput {
		b.overflow = true
		b.cancel()
		return 0, fmt.Errorf("provider output exceeds limit")
	}
	return b.buffer.Write(p)
}
