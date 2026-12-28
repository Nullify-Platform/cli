package seccmd

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/output"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
)

const (
	// doctorCheckTimeout bounds each check of Doctor.
	doctorCheckTimeout = 10 * time.Second
	// packageFirewallCheckTimeout matches pkgpolicy's checkTimeout to accommodate Lambda cold starts.
	packageFirewallCheckTimeout = 20 * time.Second
	// maxClientConfigBytes bounds the MCP client config files that Doctor reads.
	maxClientConfigBytes = 1 << 20
)

// DoctorCheck is the result of one check of Doctor. Detail says what was found and, for a failed check, what to do.
type DoctorCheck struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// DoctorDeps are the dependencies of Doctor. A nil function makes its check fail with "not checked".
type DoctorDeps struct {
	// BaseURL is the API origin, for example https://api.acme.nullify.ai.
	BaseURL string
	// Token returns the access token of the session.
	Token func(ctx context.Context) (string, error)
	// Capabilities opens the general chat and returns what the server supports.
	Capabilities func(ctx context.Context) (chat.General, error)
	// Client returns the API client of the organisation of the session.
	Client func(ctx context.Context) (*api.Client, error)
	// Repo returns the owner/name of the repository of the working directory, or "".
	Repo func() string
	// Hooks returns an error when the hooks of the settings files do not parse.
	Hooks func(ctx context.Context) error
	// PackageFirewall returns an error when the package firewall cannot be reached.
	PackageFirewall func(ctx context.Context) error
	// LookPath finds a program on PATH, as exec.LookPath does.
	LookPath func(file string) (string, error)
	// Home is the home folder, where MCP clients keep their config. Empty means it is not known.
	Home string
}

// mcpClientConfigs are the config files, under the home folder, of MCP clients that can start nullify mcp serve.
var mcpClientConfigs = []struct{ client, path string }{
	{"Claude Code", ".claude.json"},
	{"Claude Desktop", "Library/Application Support/Claude/claude_desktop_config.json"},
	{"Claude Desktop", ".config/Claude/claude_desktop_config.json"},
	{"Cursor", ".cursor/mcp.json"},
	{"Windsurf", ".codeium/windsurf/mcp_config.json"},
	{"VS Code", "Library/Application Support/Code/User/mcp.json"},
	{"VS Code", ".config/Code/User/mcp.json"},
}

// Doctor runs the checks of the CLI setup in parallel and returns them in a fixed order: sign-in, API host, server
// features, MCP, hooks, package firewall and repository.
func Doctor(ctx context.Context, d DoctorDeps) []DoctorCheck {
	checks := []struct {
		fn      func(context.Context, DoctorDeps) DoctorCheck
		timeout time.Duration
	}{
		{checkSignIn, doctorCheckTimeout},
		{checkHost, doctorCheckTimeout},
		{checkCapabilities, doctorCheckTimeout},
		{checkMCP, doctorCheckTimeout},
		{checkHooks, doctorCheckTimeout},
		{checkPackageFirewall, packageFirewallCheckTimeout},
		{checkRepository, doctorCheckTimeout},
	}
	out := make([]DoctorCheck, len(checks))

	var wg sync.WaitGroup
	for i, check := range checks {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(ctx, check.timeout)
			defer cancel()
			out[i] = check.fn(ctx, d)
		})
	}
	wg.Wait()
	return out
}

func notChecked(name string) DoctorCheck {
	return DoctorCheck{Name: name, Detail: "Not checked: this build of the CLI cannot run this check."}
}

func checkSignIn(ctx context.Context, d DoctorDeps) DoctorCheck {
	const name = "Sign-in"
	if d.Token == nil {
		return notChecked(name)
	}
	token, err := d.Token(ctx)
	if err != nil {
		return DoctorCheck{Name: name, Detail: fmt.Sprintf("No usable token: %s. Run nullify auth login.", chat.SafeLine(err.Error()))}
	}

	expiry, ok := tokenExpiry(token)
	switch {
	case !ok:
		return DoctorCheck{Name: name, OK: true, Detail: "Signed in. The CLI cannot read when this token expires."}
	case time.Until(expiry) <= 0:
		return DoctorCheck{Name: name, Detail: fmt.Sprintf("The token expired at %s. Run nullify auth login.", expiry.Local().Format(time.DateTime))}
	}
	return DoctorCheck{Name: name, OK: true, Detail: fmt.Sprintf("Signed in. The token expires at %s (in %s).", expiry.Local().Format(time.DateTime), time.Until(expiry).Round(time.Minute))}
}

// tokenExpiry reads the exp claim of a JWT without checking its signature. It is for display only.
func tokenExpiry(token string) (time.Time, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return time.Time{}, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}, false
	}
	var claims struct {
		Exp int64 `json:"exp"`
	}
	if json.Unmarshal(payload, &claims) != nil || claims.Exp == 0 {
		return time.Time{}, false
	}
	return time.Unix(claims.Exp, 0), true
}

func checkHost(ctx context.Context, d DoctorDeps) DoctorCheck {
	const name = "API host"
	if d.BaseURL == "" {
		return notChecked(name)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.BaseURL, nil)
	if err != nil {
		return DoctorCheck{Name: name, Detail: fmt.Sprintf("%s is not a valid address: %s. Check --host.", output.Cell(d.BaseURL, 0), chat.SafeLine(err.Error()))}
	}

	start := time.Now()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return DoctorCheck{Name: name, Detail: fmt.Sprintf("Cannot reach %s: %s. Check your network, proxy and --host.", output.Cell(d.BaseURL, 0), chat.SafeLine(err.Error()))}
	}
	latency := time.Since(start)
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	resp.Body.Close()
	return DoctorCheck{Name: name, OK: true, Detail: fmt.Sprintf("%s answered in %s.", output.Cell(d.BaseURL, 0), latency.Round(time.Millisecond))}
}

func checkCapabilities(ctx context.Context, d DoctorDeps) DoctorCheck {
	const name = "Server features"
	if d.Capabilities == nil {
		return notChecked(name)
	}
	g, err := d.Capabilities(ctx)
	if err != nil {
		return DoctorCheck{Name: name, Detail: fmt.Sprintf("Cannot open your Nullify chat: %s.", chat.SafeLine(err.Error()))}
	}
	onOff := func(b bool) string {
		if b {
			return "on"
		}
		return "off"
	}
	detail := fmt.Sprintf("Local tools %s, review mode %s, new chats %s.", onOff(g.LocalTools), onOff(g.ReviewMode), onOff(g.NewChats))
	if !g.LocalTools {
		detail += " Without local tools the chat cannot read the files on this computer."
	}
	return DoctorCheck{Name: name, OK: true, Detail: detail}
}

func checkMCP(_ context.Context, d DoctorDeps) DoctorCheck {
	const name = "MCP"
	if d.LookPath == nil {
		return notChecked(name)
	}
	path, err := d.LookPath("nullify")
	if err != nil {
		return DoctorCheck{Name: name, Detail: "nullify is not on your PATH, so MCP clients cannot start nullify mcp serve. Add the folder of the nullify program to PATH."}
	}

	detail := fmt.Sprintf("nullify mcp serve can start from %s.", output.Cell(path, 0))
	if d.Home == "" {
		return DoctorCheck{Name: name, OK: true, Detail: detail + " The home folder is not known, so the MCP client configs were not read."}
	}

	var clients []string
	var unread []string
	for _, cfg := range mcpClientConfigs {
		uses, err := configStartsNullify(filepath.Join(d.Home, cfg.path))
		switch {
		case errors.Is(err, os.ErrNotExist):
		case err != nil:
			unread = append(unread, cfg.client)
		case uses:
			clients = append(clients, cfg.client)
		}
	}

	if len(clients) == 0 {
		detail += " No MCP client config here uses it. Run nullify init to add it to one."
	} else {
		detail += " Used by: " + strings.Join(dedupe(clients), ", ") + "."
	}
	if len(unread) > 0 {
		detail += " Could not read the config of: " + strings.Join(dedupe(unread), ", ") + "."
	}
	return DoctorCheck{Name: name, OK: true, Detail: detail}
}

// configStartsNullify reports whether an MCP client config file names nullify and mcp serve. It reads at most
// maxClientConfigBytes.
func configStartsNullify(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxClientConfigBytes))
	if err != nil {
		return false, err
	}
	text := string(data)
	return strings.Contains(text, "nullify") && strings.Contains(text, `"mcp"`) && strings.Contains(text, `"serve"`), nil
}

func dedupe(items []string) []string {
	var out []string
	for _, item := range items {
		if len(out) == 0 || out[len(out)-1] != item {
			out = append(out, item)
		}
	}
	return out
}

func checkHooks(ctx context.Context, d DoctorDeps) DoctorCheck {
	const name = "Hooks"
	if d.Hooks == nil {
		return notChecked(name)
	}
	if err := d.Hooks(ctx); err != nil {
		return DoctorCheck{Name: name, Detail: fmt.Sprintf("%s. Fix the hooks in your settings file.", chat.SafeLine(err.Error()))}
	}
	return DoctorCheck{Name: name, OK: true, Detail: "The hooks in your settings files parse."}
}

func checkPackageFirewall(ctx context.Context, d DoctorDeps) DoctorCheck {
	const name = "Developer firewall (packages)"
	if d.PackageFirewall == nil {
		return notChecked(name)
	}
	switch err := d.PackageFirewall(ctx); {
	case errors.Is(err, pkgpolicy.ErrNoFirewall):
		return DoctorCheck{Name: name, Detail: "This Nullify server does not offer Developer firewall package checks, so packages are not checked."}
	case errors.Is(err, pkgpolicy.ErrNoPolicy):
		return DoctorCheck{Name: name, OK: true, Detail: "Your organisation has no package policy, so packages are not checked."}
	case errors.Is(err, pkgpolicy.ErrAccessRefused):
		return DoctorCheck{Name: name, Detail: fmt.Sprintf("Nullify refused access to the package policy: %s. Run nullify auth login and choose the right organisation.", chat.SafeLine(err.Error()))}
	case err != nil:
		return DoctorCheck{Name: name, Detail: fmt.Sprintf("Cannot reach the Developer firewall package service: %s. Check your network and proxy.", chat.SafeLine(err.Error()))}
	}
	return DoctorCheck{Name: name, OK: true, Detail: "The Developer firewall package service responded."}
}

func checkRepository(ctx context.Context, d DoctorDeps) DoctorCheck {
	const name = "Repository"
	if d.Repo == nil || d.Client == nil {
		return notChecked(name)
	}
	repo := d.Repo()
	if repo == "" {
		return DoctorCheck{Name: name, OK: true, Detail: "No git remote here, so security commands cover the whole organisation."}
	}
	c, err := d.Client(ctx)
	if err != nil {
		return DoctorCheck{Name: name, Detail: fmt.Sprintf("Cannot check %s: %s.", output.Cell(repo, 0), chat.SafeLine(err.Error()))}
	}
	_, monitored, err := monitoredRepository(ctx, c, repo)
	if err != nil {
		return DoctorCheck{Name: name, Detail: fmt.Sprintf("Cannot check %s: %s.", output.Cell(repo, 0), chat.SafeLine(err.Error()))}
	}
	if !monitored {
		return DoctorCheck{Name: name, Detail: fmt.Sprintf("%s (from the git remote) is not monitored by this organisation. Ask an organisation admin to add it, or pass --org for another organisation.", output.Cell(repo, 0))}
	}
	return DoctorCheck{Name: name, OK: true, Detail: fmt.Sprintf("%s is monitored.", output.Cell(repo, 0))}
}

// DoctorText returns the checks for a person to read, one line each.
func DoctorText(checks []DoctorCheck) string {
	var b strings.Builder
	for _, c := range checks {
		mark := "ok  "
		if !c.OK {
			mark = "FAIL"
		}
		fmt.Fprintf(&b, "%s  %-16s %s\n", mark, c.Name, c.Detail)
	}
	return strings.TrimRight(b.String(), "\n")
}
