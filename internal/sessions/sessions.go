// Package sessions manages native coding agent terminals on a selected host
// using either the resumable Nullify daemon transport or tmux.
package sessions

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/nullify-platform/cli/internal/childenv"
	"github.com/nullify-platform/cli/internal/daemon"
	"github.com/nullify-platform/cli/internal/providerhome"
	"github.com/nullify-platform/cli/internal/remotehosts"
	"github.com/nullify-platform/cli/internal/termsafe"
)

const (
	// TransportDaemon uses the nullify-daemon/1 resumable NDJSON protocol.
	TransportDaemon = remotehosts.TransportDaemon

	// TransportTmux uses tmux locally or over OpenSSH.
	TransportTmux = remotehosts.TransportTmux

	defaultHealthyConnection = 15 * time.Second
)

var (
	namePattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	serverPattern = regexp.MustCompile(`^([a-zA-Z0-9][a-zA-Z0-9._-]*@)?[a-zA-Z0-9][a-zA-Z0-9._-]*$`)
	pathPattern   = regexp.MustCompile(`^[a-zA-Z0-9_./~][-a-zA-Z0-9_./+~ ]*$`)
	envKeyPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

// SessionSummary describes one running or recorded session for structured CLI output.
type SessionSummary struct {
	Name      string `json:"name"`
	Agent     string `json:"agent,omitempty"`
	Status    string `json:"status,omitempty"`
	LastSeq   uint64 `json:"lastSeq,omitempty"`
	WorkDir   string `json:"workDir,omitempty"`
	Transport string `json:"transport"`
	Server    string `json:"server"`
}

// ValidServer accepts local or a single OpenSSH destination.
func ValidServer(server string) bool { return len(server) <= 255 && serverPattern.MatchString(server) }

// ValidAgent reports whether agent is supported by sessions.
func ValidAgent(agent string) bool {
	return remotehosts.ValidAgent(agent)
}

// ValidTransport reports whether transport is empty, daemon, or tmux.
func ValidTransport(transport string) bool {
	return transport == "" || transport == TransportDaemon || transport == TransportTmux
}

// Request identifies one operation. Directory is a path on the execution host.
type Request struct {
	Action     string
	Name       string
	Agent      string
	Directory  string
	Transport  string
	ViaGateway bool
	// Approvals makes an agent ask before it acts.
	Approvals bool
}

// Client connects the terminal to a local process, local/remote daemon, or OpenSSH tmux.
type Client struct {
	Server        string
	Transport     string
	RemoteBin     string
	DaemonBaseDir string
	Env           map[string]string
	Hosts         *remotehosts.Store
	DaemonClient  *daemon.Client
	In            io.Reader
	Out, Err      io.Writer

	run             func(context.Context, string, ...string) error
	now             func() time.Time
	sleep           func(context.Context, time.Duration) error
	healthyDuration time.Duration
}

func (c Client) currentTime() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

func (c Client) wait(ctx context.Context, d time.Duration) error {
	if c.sleep != nil {
		return c.sleep(ctx, d)
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (c Client) command(ctx context.Context, program string, args ...string) error {
	if c.run != nil {
		return c.run(ctx, program, args...)
	}
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = c.In, c.Out, c.Err
	if program == "tmux" {
		cmd.Env = childenv.New(runtime.GOOS, "COLORTERM", "XDG_RUNTIME_DIR", "TMUX_TMPDIR").Filter(os.Environ())
	}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("run %s: %w", program, err)
	}
	return nil
}

// ResolveHostConfig resolves server against the host registry and returns the
// effective SSH destination, transport, remote binary, and optional defaults.
func (c Client) resolveTarget(r Request) (server, transport, remoteBin, defaultDir, defaultAgent string, env map[string]string, err error) {
	server = c.Server
	transport = strings.ToLower(strings.TrimSpace(r.Transport))
	if transport == "" {
		transport = strings.ToLower(strings.TrimSpace(c.Transport))
	}
	remoteBin = strings.TrimSpace(c.RemoteBin)
	env = c.Env

	if !ValidTransport(transport) {
		return "", "", "", "", "", nil, fmt.Errorf("invalid transport %q: choose daemon or tmux", transport)
	}

	if server != "local" {
		store := c.Hosts
		if store == nil && c.run == nil {
			if s, sErr := remotehosts.DefaultStore(); sErr == nil {
				store = s
			}
		}
		if store != nil {
			if hc, ok, lErr := store.LookupByNameOrSSH(server); lErr == nil && ok {
				server = hc.SSH
				if transport == "" {
					transport = hc.Transport
				}
				if remoteBin == "" {
					remoteBin = hc.RemoteBin
				}
				defaultDir = hc.DefaultDir
				defaultAgent = hc.DefaultAgent
				if len(env) == 0 && len(hc.Env) > 0 {
					env = hc.Env
				}
			}
		}
	}

	if transport == "" {
		transport = TransportTmux
	}
	return server, transport, remoteBin, defaultDir, defaultAgent, env, nil
}

// Do executes a single operation. Only attachment can be retried after a disconnect.
func (c Client) Do(ctx context.Context, r Request) error {
	server, transport, remoteBin, defaultDir, defaultAgent, env, err := c.resolveTarget(r)
	if err != nil {
		return err
	}
	c.Server = server
	c.Transport = transport
	c.RemoteBin = remoteBin
	c.Env = env

	if r.Action == "new" {
		if r.Agent == "" && defaultAgent != "" {
			r.Agent = defaultAgent
		}
		if (r.Directory == "" || r.Directory == ".") && defaultDir != "" {
			r.Directory = defaultDir
		}
	}

	if !ValidServer(c.Server) {
		return errors.New("use local or an SSH destination such as user@build-server")
	}
	if r.Action != "list" && !namePattern.MatchString(r.Name) {
		return errors.New("use a session name of 1 to 64 letters, digits, underscores or hyphens starting with a letter or digit")
	}
	switch r.Action {
	case "new":
		if !ValidAgent(r.Agent) {
			return errors.New("choose --agent claude-code, codex, cursor-agent, antigravity, or gateway")
		}
		if !pathPattern.MatchString(r.Directory) {
			return errors.New("use a directory path with letters, digits, spaces, dots, slashes, underscores, hyphens or plus signs")
		}
	case "list", "attach", "stop":
	default:
		return errors.New("unknown session action")
	}

	if transport == TransportDaemon {
		return c.doDaemon(ctx, r)
	}
	if c.Server == "local" {
		return c.local(ctx, r)
	}
	return c.remote(ctx, r)
}

func (c Client) daemonClient() (*daemon.Client, error) {
	if c.DaemonClient != nil {
		return c.DaemonClient, nil
	}
	baseDir := c.DaemonBaseDir
	if baseDir == "" {
		var err error
		baseDir, err = daemon.DefaultBaseDir()
		if err != nil {
			return nil, err
		}
	}
	if c.Server == "local" {
		return daemon.NewLocalClient(daemon.SocketPath(baseDir), baseDir), nil
	}
	return daemon.NewSSHClient(c.Server, c.RemoteBin, baseDir), nil
}

// ListStructured lists sessions as structured records suitable for JSON/YAML/table output.
func (c Client) ListStructured(ctx context.Context) ([]SessionSummary, error) {
	server, transport, remoteBin, _, _, env, err := c.resolveTarget(Request{Action: "list"})
	if err != nil {
		return nil, err
	}
	c.Server = server
	c.Transport = transport
	c.RemoteBin = remoteBin
	c.Env = env

	if !ValidServer(c.Server) {
		return nil, errors.New("use local or an SSH destination such as user@build-server")
	}

	if transport == TransportDaemon {
		dc, err := c.daemonClient()
		if err != nil {
			return nil, err
		}
		list, err := dc.ListSessions(ctx)
		if err != nil {
			return nil, err
		}
		out := make([]SessionSummary, 0, len(list))
		for _, s := range list {
			out = append(out, SessionSummary{
				Name:      s.ID,
				Agent:     s.Agent,
				Status:    s.Status,
				LastSeq:   s.LastSeq,
				WorkDir:   s.WorkDir,
				Transport: TransportDaemon,
				Server:    c.Server,
			})
		}
		return out, nil
	}

	var buf bytes.Buffer
	c.Out = &buf
	if err := c.Do(ctx, Request{Action: "list", Transport: transport}); err != nil {
		return nil, err
	}
	var out []SessionSummary
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line == "No running sessions." {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		summary := SessionSummary{
			Name:      fields[0],
			Transport: transport,
			Server:    c.Server,
			Status:    "running",
		}
		if len(fields) > 1 {
			summary.Agent = fields[1]
		}
		out = append(out, summary)
	}
	return out, nil
}

func (c Client) doDaemon(ctx context.Context, r Request) error {
	dc, err := c.daemonClient()
	if err != nil {
		return err
	}

	switch r.Action {
	case "new":
		info, err := dc.CreateSession(ctx, daemon.CreateSessionRequest{
			ID:         r.Name,
			Name:       r.Name,
			Agent:      r.Agent,
			WorkDir:    r.Directory,
			Env:        c.Env,
			ViaGateway: r.ViaGateway,

			SkipPermissions: !r.Approvals && daemon.MaySkipApprovals(r.Agent, ""),
		})
		if err != nil {
			return err
		}
		if c.Out != nil {
			fmt.Fprintf(c.Out, "Created daemon session %s (%s, status=%s)\n", info.ID, info.Agent, info.Status)
		}
		return nil

	case "list":
		sessions, err := dc.ListSessions(ctx)
		if err != nil {
			return err
		}
		if len(sessions) == 0 {
			if c.Out != nil {
				fmt.Fprintln(c.Out, "No running sessions.")
			}
			return nil
		}
		if c.Out != nil {
			for _, s := range sessions {
				fmt.Fprintf(c.Out, "%s  %s  status=%s  seq=%d  dir=%s\n", s.ID, s.Agent, s.Status, s.LastSeq, s.WorkDir)
			}
		}
		return nil

	case "stop":
		return dc.StopSession(ctx, r.Name, false)

	case "attach":
		out := c.Out
		if out == nil {
			out = io.Discard
		}
		errOut := c.Err
		if errOut == nil {
			errOut = io.Discard
		}
		safeOut := termsafe.NewWriter(out)
		defer func() { _ = safeOut.Flush() }()
		safeErr := termsafe.NewWriter(errOut)
		defer func() { _ = safeErr.Flush() }()

		attachCtx, cancel := context.WithCancel(ctx)
		defer cancel()

		stream := dc.NewAttachSession(r.Name, daemon.AttachCallbacks{
			StopOnExit: true,
			OnRollback: func(resumeAfter uint64) {
				_ = safeOut.Flush()
				fmt.Fprintf(safeErr, "[daemon] journal rolled back; replaying after seq %d\n", resumeAfter)
			},
			OnCommandError: func(method string, cmdErr error) {
				_ = safeOut.Flush()
				fmt.Fprintf(safeErr, "[daemon] %s error: %s\n", termsafe.Plain(method), termsafe.Plain(cmdErr.Error()))
			},
			OnEvent: func(ev daemon.JournalEvent) {
				switch ev.Kind {
				case daemon.EventKindStdout, daemon.EventKindDelta:
					_, _ = io.WriteString(safeOut, ev.Data)
				case daemon.EventKindStderr:
					_, _ = io.WriteString(safeErr, ev.Data)
				case daemon.EventKindApprovalRequest:
					_ = safeOut.Flush()
					appID := termsafe.Plain(ev.ApprovalID)
					summary := termsafe.Sanitize(ev.Data)
					if summary == "" {
						summary = "action requires approval"
					}
					fmt.Fprintf(safeErr, "\n[approval required: %s] %s\nType /approve %s or /deny %s\n", appID, summary, appID, appID)
					_ = safeErr.Flush()
				case daemon.EventKindStatus, daemon.EventKindExit:
					_ = safeOut.Flush()
					fmt.Fprintf(safeErr, "[%s] %s\n", termsafe.Plain(ev.Status), termsafe.Sanitize(ev.Data))
					_ = safeErr.Flush()
				}
			},
			OnDisconnect: func(_ error, retryIn time.Duration) {
				_ = safeOut.Flush()
				fmt.Fprintf(safeErr, "Daemon connection dropped. Reconnecting to %s on %s in %s. Press Ctrl+C to stop.\n", r.Name, c.Server, retryIn)
				_ = safeErr.Flush()
			},
		})

		var stdinDone chan struct{}
		var unblocked atomic.Bool
		if c.In != nil {
			stdinDone = make(chan struct{})
			go func() {
				defer close(stdinDone)
				scanner := bufio.NewScanner(c.In)
				for scanner.Scan() {
					if attachCtx.Err() != nil {
						return
					}
					line := scanner.Text()
					switch {
					case strings.HasPrefix(line, "/steer "):
						_ = stream.QueueSteer(strings.TrimSpace(strings.TrimPrefix(line, "/steer ")))
					case strings.HasPrefix(line, "/approve "):
						_ = stream.QueueApprove(daemon.ApproveRequest{
							ApprovalID: strings.TrimSpace(strings.TrimPrefix(line, "/approve ")),
							Decision:   "approved",
						})
					case strings.HasPrefix(line, "/deny "):
						_ = stream.QueueApprove(daemon.ApproveRequest{
							ApprovalID: strings.TrimSpace(strings.TrimPrefix(line, "/deny ")),
							Decision:   "denied",
						})
					case line == "/quit" || line == "/detach":
						cancel()
						return
					default:
						_ = stream.QueueSend(line)
					}
				}
			}()
		}

		runErr := stream.Run(attachCtx)
		cancel()
		if stdinDone != nil {
			restoreDeadline := unblockInputReader(c.In, &unblocked)
			if unblocked.Load() {
				<-stdinDone
			}
			if restoreDeadline != nil {
				restoreDeadline()
			}
		}
		return runErr
	}

	return errors.New("unknown session action")
}

func unblockInputReader(r io.Reader, unblocked *atomic.Bool) func() {
	if r == nil {
		return nil
	}
	if d, ok := r.(interface{ SetReadDeadline(time.Time) error }); ok {
		if err := d.SetReadDeadline(time.Now()); err == nil {
			unblocked.Store(true)
			return func() { _ = d.SetReadDeadline(time.Time{}) }
		}
	}
	if closer, ok := r.(io.Closer); ok && r != os.Stdin {
		_ = closer.Close()
		unblocked.Store(true)
	}
	return nil
}

func gatewayProviderForAgent(agent string) string {
	switch agent {
	case "claude-code":
		return "anthropic"
	case "codex":
		return "openai"
	default:
		return "all"
	}
}

func resolveLocalAgentBin(agent string) (string, []string, error) {
	switch agent {
	case "claude-code":
		return "claude", nil, nil
	case "codex":
		return "codex", nil, nil
	case "cursor-agent":
		return "cursor-agent", nil, nil
	case "antigravity":
		if _, err := exec.LookPath("agy"); err == nil {
			return "agy", nil, nil
		}
		return "antigravity", nil, nil
	case "gateway":
		return "nullify", []string{"chat", "--backend", "gateway"}, nil
	default:
		return "", nil, errors.New("choose --agent claude-code, codex, cursor-agent, antigravity, or gateway")
	}
}

func (c Client) local(ctx context.Context, r Request) error {
	args := []string{"-L", "nullify-cli", "-f", "/dev/null"}
	target := "=" + r.Name
	switch r.Action {
	case "new":
		bin, extraArgs, err := resolveLocalAgentBin(r.Agent)
		if err != nil {
			return err
		}
		if _, err := exec.LookPath(bin); err != nil {
			return fmt.Errorf("install and sign in to %s on this machine: %w", bin, err)
		}
		info, err := os.Stat(r.Directory)
		if err != nil || !info.IsDir() {
			return fmt.Errorf("cannot open directory %q on this machine", r.Directory)
		}
		args = append(args, "new-session", "-d", "-s", r.Name, "-c", r.Directory, "-n", r.Agent)
		profile, err := providerhome.Resolve(r.Agent)
		if err != nil {
			return err
		}
		if profile.Dir != "" {
			args = append(args, "-e", profile.Key+"="+profile.Dir)
		}
		for _, kv := range sortedSafeEnv(c.Env) {
			args = append(args, "-e", kv.k+"="+kv.v)
		}
		for _, key := range []string{"PATH", "HOME"} {
			if value, ok := os.LookupEnv(key); ok {
				args = append(args, "-e", key+"="+value)
			}
		}
		if r.ViaGateway && r.Agent != "gateway" {
			nullifyBin := "nullify"
			if _, err := exec.LookPath(nullifyBin); err != nil {
				if exe, eErr := os.Executable(); eErr == nil && exe != "" {
					nullifyBin = exe
				}
			}
			args = append(args, "env", nullifyBin, "gateway", "exec", "--provider", gatewayProviderForAgent(r.Agent), "--", bin)
			args = append(args, extraArgs...)
		} else {
			args = append(args, "env", bin)
			args = append(args, extraArgs...)
		}
	case "list":
		args = append(args, "list-sessions", "-F", "#{session_name}  #{pane_current_command}  clients=#{session_attached}")
		var diagnostic bytes.Buffer
		stderr := c.Err
		c.Err = &diagnostic
		err := c.command(ctx, "tmux", args...)
		msg := strings.TrimSpace(diagnostic.String())
		if err != nil && (strings.HasPrefix(msg, "no server running on ") ||
			strings.HasPrefix(msg, "error connecting to ") && strings.HasSuffix(msg, "(No such file or directory)")) {
			if c.Out != nil {
				fmt.Fprintln(c.Out, "No running sessions.")
			}
			return nil
		}
		if stderr != nil {
			fmt.Fprint(stderr, diagnostic.String())
		}
		return err
	case "attach":
		args = append(args, "attach-session", "-t", target)
	case "stop":
		args = append(args, "kill-session", "-t", target)
	}
	return c.command(ctx, "tmux", args...)
}

func (c Client) remote(ctx context.Context, r Request) error {
	remoteBin := strings.TrimSpace(c.RemoteBin)
	if remoteBin == "" {
		remoteBin = "nullify"
	}
	line := []string{"exec"}
	if r.Action == "new" {
		if envPairs := sortedSafeEnv(c.Env); len(envPairs) > 0 {
			line = append(line, "env")
			for _, kv := range envPairs {
				line = append(line, kv.k+"="+shellQuote(kv.v))
			}
		}
	}
	line = append(line, shellQuote(remoteBin), "session", r.Action)
	if r.Action != "list" {
		line = append(line, r.Name)
	}
	switch r.Action {
	case "list":
		line = append(line, "--output", "table")
	case "new":
		dir := quoteRemoteDir(r.Directory)
		line = append(line, "--agent", r.Agent, "--dir", dir, "--detach")
		if r.ViaGateway {
			line = append(line, "--via-gateway")
		}
	case "stop":
		line = append(line, "--yes")
	}
	args := []string{"-T"}
	if r.Action == "attach" {
		args = []string{"-t", "-o", "ControlMaster=no", "-o", "ControlPath=none"}
	}
	args = append(args, "-o", "BatchMode=yes", "-o", "ForwardAgent=no",
		"-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=3", "-o", "ConnectTimeout=10",
		"--", c.Server, strings.Join(line, " "))

	healthyThreshold := c.healthyDuration
	if healthyThreshold <= 0 {
		healthyThreshold = defaultHealthyConnection
	}

	for delay := time.Second; ; {
		started := c.currentTime()
		err := c.command(ctx, "ssh", args...)
		var exit *exec.ExitError
		if r.Action != "attach" || !errors.As(err, &exit) || exit.ExitCode() != 255 {
			return err
		}
		if c.currentTime().Sub(started) >= healthyThreshold {
			delay = time.Second
		}
		if c.Err != nil {
			fmt.Fprintf(c.Err, "SSH disconnected. Retrying attachment to %s on %s in %s. Press Ctrl+C to stop.\n", r.Name, c.Server, delay)
		}
		if err := c.wait(ctx, delay); err != nil {
			return err
		}
		delay = min(delay*2, 20*time.Second)
	}
}

func isSafeUnquotedToken(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z',
			r >= 'A' && r <= 'Z',
			r >= '0' && r <= '9',
			r == '/', r == '.', r == '_', r == '-':
			continue
		default:
			return false
		}
	}
	return true
}

func shellQuote(s string) string {
	if isSafeUnquotedToken(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func quoteRemoteDir(dir string) string {
	if dir == "~" {
		return "~"
	}
	if strings.HasPrefix(dir, "~/") {
		rest := dir[2:]
		if rest == "" {
			return "~"
		}
		return "~/" + shellQuote(rest)
	}
	if strings.Contains(dir, " ") {
		return shellQuote(dir)
	}
	return dir
}

type envPair struct {
	k string
	v string
}

func sortedSafeEnv(env map[string]string) []envPair {
	if len(env) == 0 {
		return nil
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		if !envKeyPattern.MatchString(k) {
			continue
		}
		if strings.HasPrefix(strings.ToUpper(k), "NULLIFY_") {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]envPair, 0, len(keys))
	for _, k := range keys {
		out = append(out, envPair{k: k, v: env[k]})
	}
	return out
}
