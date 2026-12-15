package agentbackend

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/providerhome"
)

const maxOutput = 4 << 20

// Config selects the provider executable. Adapter uses the documented stdin /
// stdout contract, with literal argv and no shell interpolation.
type Config struct {
	Name    string
	Adapter []string
	Handler http.Handler
	Tools   []string
}

// Run invokes one provider turn. It never passes tenant credentials, inherited
// Nullify environment variables, or the unrestricted tool registry.
func Run(ctx context.Context, cfg Config, prompt string) (string, error) {
	env, err := launchEnvironment(cfg.Name)
	if err != nil {
		return "", err
	}
	return run(ctx, cfg, prompt, env)
}

func run(ctx context.Context, cfg Config, prompt string, env []string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	bridge, err := StartBridge(ctx, cfg.Handler)
	if err != nil {
		return "", fmt.Errorf("start defensive bridge: %w", err)
	}
	defer bridge.Close()
	dir, err := os.MkdirTemp("", "nullify-agent-")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	argv, err := invocation(cfg, bridge, dir)
	if err != nil {
		return "", err
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir = dir // Never discover project hooks, skills or MCP servers.
	cmd.Env = append(env[:len(env):len(env)], "NULLIFY_AGENT_MCP_URL="+bridge.URL,
		"NULLIFY_AGENT_MCP_TOKEN="+bridge.Token)
	cmd.Stdin = strings.NewReader(prompt)
	stdout, stderr := &limitedOutput{cancel: cancel}, &limitedOutput{cancel: cancel}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.WaitDelay = 2 * time.Second
	containProcess(cmd)
	err = cmd.Run()
	if stdout.overflow || stderr.overflow {
		return "", fmt.Errorf("%s output exceeds 4 MiB", cfg.Name)
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if cfg.Name == "claude-code" {
		var failure struct {
			Status int `json:"api_error_status"`
		}
		if json.Unmarshal(stdout.Bytes(), &failure) == nil {
			switch failure.Status {
			case http.StatusTooManyRequests:
				return "", fmt.Errorf("claude-code returned HTTP 429. Check the selected profile and its /usage report before retrying")
			case http.StatusUnauthorized:
				return "", fmt.Errorf("claude-code authentication failed (401). Sign in to Claude Code and try again")
			case 529:
				return "", fmt.Errorf("claude-code is overloaded (529). Try again later")
			}
		}
	}
	if err != nil {
		return "", fmt.Errorf("%s failed: %w; check its installation and provider login", cfg.Name, err)
	}
	return decodeOutput(cfg.Name, stdout.Bytes())
}

func invocation(cfg Config, b *Bridge, dir string) ([]string, error) {
	switch cfg.Name {
	case "claude-code":
		data, err := json.Marshal(map[string]any{"mcpServers": map[string]any{
			"nullify": map[string]any{"type": "http", "url": b.URL,
				"headers": map[string]string{"Authorization": "Bearer " + b.Token}},
		}})
		if err != nil {
			return nil, err
		}
		path := filepath.Join(dir, "mcp.json")
		if err := os.WriteFile(path, data, 0600); err != nil {
			return nil, err
		}
		args := []string{"claude", "-p", "--output-format", "json",
			"--no-session-persistence", "--restricted", "--tools", "",
			"--disable-slash-commands", "--setting-sources", "",
			"--strict-mcp-config", "--mcp-config", path,
			"--permission-mode", "dontAsk"}
		for _, name := range cfg.Tools {
			args = append(args, "--allowedTools", "mcp__nullify__"+name)
		}
		return args, nil
	case "codex":
		url, _ := json.Marshal(b.URL)
		return []string{"codex", "exec", "--json", "--ephemeral",
			"--ignore-user-config", "--ignore-rules", "--skip-git-repo-check",
			"--sandbox", "read-only", "--disable", "shell_tool",
			"--disable", "shell_snapshot", "--disable", "multi_agent",
			"-c", `web_search="disabled"`,
			"-c", "mcp_servers.nullify.url=" + string(url),
			"-c", `mcp_servers.nullify.bearer_token_env_var="NULLIFY_AGENT_MCP_TOKEN"`,
			"-c", `mcp_servers.nullify.required=true`, "-"}, nil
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

func decodeOutput(name string, data []byte) (string, error) {
	var answer string
	switch name {
	case "adapter":
		answer = string(data)
	case "claude-code":
		var result struct {
			Type    string `json:"type"`
			Result  string `json:"result"`
			IsError bool   `json:"is_error"`
		}
		if err := json.Unmarshal(data, &result); err != nil || result.Type != "result" || result.IsError {
			return "", fmt.Errorf("claude-code returned an invalid or failed result")
		}
		answer = result.Result
	case "codex":
		dec := json.NewDecoder(bytes.NewReader(data))
		completed := false
		for {
			var event struct {
				Type string `json:"type"`
				Item struct {
					Type string `json:"type"`
					Text string `json:"text"`
				} `json:"item"`
			}
			err := dec.Decode(&event)
			if err == io.EOF {
				break
			}
			if err != nil {
				return "", fmt.Errorf("codex returned invalid JSON: %w", err)
			}
			switch event.Type {
			case "turn.failed", "error":
				return "", fmt.Errorf("codex reported a failed turn")
			case "turn.completed":
				completed = true
			case "item.completed":
				if event.Item.Type == "agent_message" {
					answer = event.Item.Text
				}
			}
		}
		if !completed {
			return "", fmt.Errorf("codex did not complete the turn")
		}
	}
	if strings.TrimSpace(answer) == "" {
		return "", fmt.Errorf("%s returned no answer", name)
	}
	return answer, nil
}
