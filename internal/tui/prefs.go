package tui

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/logger"
	"github.com/nullify-platform/cli/internal/statefile"
	"github.com/nullify-platform/cli/internal/tui/transcript"
)

const (
	// preferencesFile is the file of the TUI preferences in StateDir.
	preferencesFile     = "tui.json"
	maxPreferencesBytes = 1 << 20
	// statusCommandTimeout is the longest time that a custom status line command runs.
	statusCommandTimeout = 2 * time.Second
	// postureTimeout is the longest time that the chat waits for the security posture of the repository.
	postureTimeout = 20 * time.Second
)

// The themes of /theme.
var themes = []string{"dark", "light", "none"}

// preferences are the TUI settings that the user changes with /theme and /statusline.
type preferences struct {
	Theme string `json:"theme,omitempty"`
	// StatusLine is the custom status line command. Empty shows the default status line.
	StatusLine string `json:"statusLine,omitempty"`

	path    string
	loadErr error
	// notices are problems found at start, printed after the welcome header.
	notices []string
	// historyWarned is set after the user was told that the prompt history could not be saved.
	historyWarned bool
}

// loadPreferences reads the preferences in path. A file that does not exist gives the defaults.
func loadPreferences(path string) (preferences, error) {
	prefs := preferences{path: path}
	data, err := statefile.Read(path, maxPreferencesBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return prefs, nil
	}
	if err != nil {
		prefs.loadErr = fmt.Errorf("read the chat preferences: %w", err)
		return prefs, prefs.loadErr
	}
	if err := json.Unmarshal(data, &prefs); err != nil {
		loadErr := fmt.Errorf("read the chat preferences %s: %w", path, err)
		return preferences{path: path, loadErr: loadErr}, loadErr
	}
	return prefs, nil
}

// save writes the preferences with mode 0600, in one step.
func (p preferences) save() error {
	if p.loadErr != nil {
		return p.loadErr
	}
	if p.path == "" {
		return errors.New("the chat has no settings folder")
	}
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return fmt.Errorf("encode the chat preferences: %w", err)
	}
	data = append(data, '\n')
	if err := statefile.CheckWrite(p.path, data, maxPreferencesBytes); err != nil {
		return err
	}
	return writeFileAtomic(p.path, data, 0o600)
}

// writeFileAtomic replaces path with data in one step. The folder is created with mode 0700 when it does not exist.
func writeFileAtomic(path string, data []byte, mode fs.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("save %s: %w", path, err)
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("save %s: %w", path, err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("save %s: %w", path, err)
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("save %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("save %s: %w", path, err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("save %s: %w", path, err)
	}
	return nil
}

// applyTheme sets the colours of the chat. Without colour, every theme is "none".
func (m model) applyTheme(name string) model {
	theme := transcript.NewTheme(m.opts.Color && name != "none")
	if m.opts.Color && name == "light" {
		theme = transcript.NewLightTheme()
	}
	verbose := m.render != nil && m.render.Verbose
	m.theme = theme
	m.render = &transcript.Renderer{Theme: theme, Verbose: verbose}

	styles := m.input.Styles()
	styles.Focused.Placeholder = theme.Muted
	m.input.SetStyles(styles)
	return m
}

type prefsSavedMsg struct {
	context string
	err     error
}

func (m model) savePrefsAsync(contextLabel string) tea.Cmd {
	prefs := m.prefs
	return m.rt.track(func() tea.Msg {
		return prefsSavedMsg{context: contextLabel, err: prefs.save()}
	})
}

func runTheme(m model, args string) (model, tea.Cmd) {
	current := m.prefs.Theme
	if current == "" {
		current = themes[0]
	}
	if args == "" {
		return m, m.println("Theme: " + current + ". Type /theme " + strings.Join(themes, ", /theme ") + " to change it.")
	}
	if !contains(themes, args) {
		m.setHint("Type /theme dark, /theme light or /theme none.")
		return m, nil
	}

	m.prefs.Theme = args
	m = m.applyTheme(args)
	m.scrollback.resizeViewport(m.render, m.mainWidth(), m.height)
	if !m.opts.Color && args != "none" {
		m.setHint("Colours are off in this terminal, so the theme applies when they are on.")
	} else {
		m.setHint("Theme: " + args + ".")
	}
	return m, m.savePrefsAsync("The theme applies to this session only")
}

// statusLine is what the status line under the input shows.
type statusLine struct {
	generation int
	// posture is the security posture of the repository, or the reason it is unavailable.
	posture     string
	postureDone bool
	// custom is the first line of the custom status line command, or the reason it failed.
	custom       string
	customFailed bool
	// budget holds the refreshed personal AI budget status.
	budget     BudgetStatus
	budgetDone bool
}

type (
	postureMsg struct {
		generation int
		text       string
		err        error
	}
	customStatusMsg struct {
		command string
		text    string
		err     error
	}
	budgetMsg struct {
		status BudgetStatus
		err    error
	}
)

// statusInput is the session information that a custom status line command reads as JSON on standard input.
type statusInput struct {
	ChatID  string `json:"chatId"`
	Cwd     string `json:"cwd"`
	Folder  string `json:"folder"`
	Org     string `json:"org"`
	Repo    string `json:"repo"`
	Branch  string `json:"branch"`
	Mode    string `json:"mode"`
	Version string `json:"version"`
}

// refreshStatus returns the commands that update the status line. They run in the background, so they never block
// the chat.
func (m model) refreshStatus() tea.Cmd {
	var cmds []tea.Cmd
	if cmd := m.refreshBudget(); cmd != nil {
		cmds = append(cmds, cmd)
	}
	if command := m.prefs.StatusLine; command != "" {
		if !m.localOn {
			return tea.Batch(cmds...)
		}
		input := statusInput{ChatID: m.chatID, Cwd: m.opts.Cwd, Folder: m.opts.Folder, Org: m.opts.Org,
			Repo: m.opts.Repo.Remote, Branch: m.opts.Repo.Branch, Mode: string(m.mode()), Version: m.opts.Version}
		cwd, parent := m.opts.Cwd, m.baseCtx()
		cmds = append(cmds, m.rt.track(func() tea.Msg {
			text, err := runStatusCommand(parent, command, cwd, input)
			return customStatusMsg{command: command, text: text, err: err}
		}))
		return tea.Batch(cmds...)
	}
	posture := m.opts.StatusLine
	if posture == nil {
		return tea.Batch(cmds...)
	}
	parent := m.baseCtx()
	cmds = append(cmds, m.rt.track(func() tea.Msg {
		ctx, cancel := context.WithTimeout(parent, postureTimeout)
		defer cancel()
		text, err := posture(ctx)
		return postureMsg{text: text, err: err, generation: m.status.generation}
	}))
	return tea.Batch(cmds...)
}

func (m model) refreshBudget() tea.Cmd {
	fetch := m.opts.Budget
	if fetch == nil {
		return nil
	}
	parent := m.baseCtx()
	return m.rt.track(func() tea.Msg {
		ctx, cancel := context.WithTimeout(parent, actionTimeout)
		defer cancel()
		status, err := fetch(ctx)
		return budgetMsg{status: status, err: err}
	})
}

func (m model) budgetLoaded(msg budgetMsg) (tea.Model, tea.Cmd) {
	if msg.err != nil {
		return m, nil
	}
	m.status.budget = msg.status
	m.status.budgetDone = true
	return m, nil
}

func (m model) budgetShortText() string {
	if m.status.budgetDone {
		if s := m.status.budget.FormatShort(); s != "" {
			return chat.SafeLine(s)
		}
	}
	return chat.SafeLine(m.opts.BudgetSummary)
}

func (m model) budgetMeterText() string {
	if m.status.budgetDone {
		if s := m.status.budget.FormatMeter(); s != "" {
			return chat.SafeLine(s)
		}
	}
	return chat.SafeLine(m.opts.BudgetSummary)
}

// runStatusCommand runs command with the shell, with input as JSON on standard input, and returns the first line of
// its output.
func runStatusCommand(parent context.Context, command, dir string, input statusInput) (string, error) {
	ctx, cancel := context.WithTimeout(parent, statusCommandTimeout)
	defer cancel()

	data, err := json.Marshal(input)
	if err != nil {
		return "", fmt.Errorf("encode the status line input: %w", err)
	}
	cmd := exec.CommandContext(ctx, "sh", "-c", command)
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(ctx, "cmd", "/C", command)
	}
	cmd.Dir = dir
	cmd.Stdin = bytes.NewReader(data)
	var out bytes.Buffer
	cmd.Stdout = &limitedWriter{w: &out, left: 4096}
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("the command took longer than %s", statusCommandTimeout)
		}
		return "", err
	}
	line, _ := bufio.NewReader(&out).ReadString('\n')
	return chat.SafeLine(line), nil
}

// limitedWriter keeps the first bytes written to it and drops the rest.
type limitedWriter struct {
	w    *bytes.Buffer
	left int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.left > 0 {
		n := min(len(p), l.left)
		l.w.Write(p[:n])
		l.left -= n
	}
	return len(p), nil
}

func (m model) postureLoaded(msg postureMsg) (tea.Model, tea.Cmd) {
	if msg.generation != m.status.generation {
		return m, nil
	}
	m.status.postureDone = true
	m.status.posture = chat.SafeLine(msg.text)
	if msg.err != nil {
		m.log.Warn("security posture not read", logger.Err(msg.err))
		m.status.posture = "posture unavailable · /posture to retry"
		if errors.Is(msg.err, context.DeadlineExceeded) {
			m.status.posture = "posture timed out · /posture to retry"
		}
	}
	return m, nil
}

func (m model) customStatusLoaded(msg customStatusMsg) (tea.Model, tea.Cmd) {
	if msg.command != m.prefs.StatusLine {
		return m, nil
	}
	m.status.custom, m.status.customFailed = msg.text, false
	if msg.err != nil {
		m.status.custom, m.status.customFailed = "status line command failed: "+chat.SafeLine(msg.err.Error()), true
	}
	return m, nil
}

// statusView keeps the active persona badge and external provider visible before the status line.
func (m model) statusView() string {
	width := m.mainWidth()
	backend := chat.SafeLine(m.opts.Backend)
	badgeText := m.personaMode.ShortLabel()
	badge := ""
	remaining := width - 2
	if badgeText != "" {
		badge = m.theme.Accent.Render("[" + badgeText + "]")
		remaining -= transcript.Cells("["+badgeText+"]") + 3
	}
	if backend != "" {
		remaining -= transcript.Cells(backend) + 3
	}

	var line string
	switch {
	case m.prefs.StatusLine != "" && !m.localOn:
		line = m.theme.Muted.Render("status line command off: " + m.offText())
	case m.prefs.StatusLine != "" && m.status.customFailed:
		line = m.theme.Error.Render(m.status.custom)
	case m.prefs.StatusLine != "":
		line = m.status.custom
	default:
		line = m.defaultStatus(remaining)
	}
	if backend != "" {
		line = joinNonEmpty(m.theme.Muted.Render(" · "), backend, line)
	}
	if badge != "" {
		line = joinNonEmpty(m.theme.Muted.Render(" · "), badge, line)
	}
	return ansi.Truncate("  "+line, width, "…")
}

func (m model) defaultStatus(remaining int) string {
	take := func(text string) string {
		width := transcript.Cells(text)
		if width == 0 || width > remaining {
			return ""
		}
		remaining -= width + 3
		return text
	}
	var mode, selection, modelName, posture, repo, branch, budget, fleetPart string
	const retry = " · /posture to retry"

	takeBudget := func() {
		if b := m.budgetShortText(); b != "" {
			if taken := take(b); taken != "" {
				switch {
				case m.status.budgetDone && m.status.budget.HardBlocked:
					budget = m.theme.Error.Render(taken)
				case m.status.budgetDone && m.status.budget.SoftWarning:
					budget = m.theme.Accent.Render(taken)
				default:
					budget = taken
				}
			}
		}
	}
	takePosture := func() {
		if m.opts.StatusLine != nil {
			p := m.status.posture
			if !m.status.postureDone {
				p = "checking posture…"
			}
			posture = take(strings.TrimSuffix(p, retry))
		}
	}
	takeRepoBranch := func() {
		repo = take(chat.SafeLine(repoName(m.opts.Repo.Remote)))
		if m.opts.Repo.Branch != "" {
			branch = take("⎇ " + chat.SafeLine(m.opts.Repo.Branch))
		}
	}
	takeFleet := func() {
		approvals, running, total := m.fleetCounts()
		if total == 0 {
			return
		}
		raw := fmt.Sprintf("fleet %d/%d", running, total)
		if approvals > 0 {
			raw = fmt.Sprintf("fleet !%d · %d run", approvals, running)
		}
		if taken := take(raw); taken != "" {
			if approvals > 0 {
				fleetPart = m.theme.Error.Render(taken)
			} else {
				fleetPart = m.theme.Accent.Render(taken)
			}
		}
	}

	if m.localOn {
		name := modeName(m.mode())
		if transcript.Cells(name) > remaining {
			return name
		}
		mode = take(name)
	}
	org := take(chat.SafeLine(m.opts.Org))
	if m.opts.IDE != nil {
		selection = take(chat.SafeLine(m.opts.IDE.Selection()))
	}

	var ordered []string
	switch m.personaMode {
	case auth.ModeDev:
		takeRepoBranch()
		if len(m.opts.Models) > 0 {
			modelName = take(m.modelLabel())
		}
		takeBudget()
		takeFleet()
		takePosture()
		if posture != "" && m.status.posture == posture+retry && transcript.Cells(retry) <= remaining+3 {
			posture += retry
		}
		ordered = []string{org, repo, branch, modelName, mode, selection, budget, fleetPart, posture}
	case auth.ModeSec:
		takePosture()
		takeFleet()
		takeBudget()
		if len(m.opts.Models) > 0 {
			modelName = take(m.modelLabel())
		}
		takeRepoBranch()
		if posture != "" && m.status.posture == posture+retry && transcript.Cells(retry) <= remaining+3 {
			posture += retry
		}
		ordered = []string{org, posture, fleetPart, budget, modelName, mode, repo, branch, selection}
	case auth.ModeWorkforce:
		if len(m.opts.Models) > 0 {
			modelName = take(m.modelLabel())
		}
		takeBudget()
		ordered = []string{org, modelName, mode, budget}
	default:
		if len(m.opts.Models) > 0 {
			modelName = take(m.modelLabel())
		}
		takeBudget()
		takePosture()
		takeRepoBranch()
		if posture != "" && m.status.posture == posture+retry && transcript.Cells(retry) <= remaining+3 {
			posture += retry
		}
		ordered = []string{org, modelName, repo, branch, mode, selection, budget, posture}
	}

	var parts []string
	for _, part := range ordered {
		if part != "" {
			parts = append(parts, part)
		}
	}
	if len(parts) == 0 && !m.isExternalCLI() {
		return chat.SafeLine(m.opts.Org)
	}
	return strings.Join(parts, m.theme.Muted.Render(" · "))
}

// repoName returns owner/name of a host/owner/name remote.
func repoName(remote string) string {
	parts := strings.Split(remote, "/")
	if len(parts) < 3 {
		return remote
	}
	return strings.Join(parts[len(parts)-2:], "/")
}

// runStatusLine shows the status line command, or sets it. "off" and "default" go back to the default status line.
func runStatusLine(m model, args string) (model, tea.Cmd) {
	switch args {
	case "":
		if m.prefs.StatusLine == "" {
			return m, m.println("The status line shows the organisation, repository, branch, mode and security posture.\n" +
				"Type /statusline <command> to show the first line of your own command instead. The command gets the session as JSON on standard input.")
		}
		return m, m.println("Status line command: " + chat.SafeLine(m.prefs.StatusLine) + "\nType /statusline default to go back to the default status line.")
	case "off", "default":
		m.prefs.StatusLine = ""
		m.status = statusLine{}
		m.setHint("The status line shows the default again.")
	default:
		m.prefs.StatusLine = args
		m.status = statusLine{}
		m.setHint("The status line now shows your command.")
	}
	refresh := m.refreshStatus()
	return m, tea.Batch(refresh, m.savePrefsAsync("The status line applies to this session only"))
}
