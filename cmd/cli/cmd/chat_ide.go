package cmd

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nullify-platform/cli/internal/ide"
	"github.com/nullify-platform/cli/internal/permissions"
	"github.com/nullify-platform/cli/internal/scanfile"
	"github.com/nullify-platform/cli/internal/tui"
)

// maxDiffBytes is the largest file content that the editor shows in a diff (docs/ide-protocol.md §3.5).
const maxDiffBytes = 2 << 20

// initialContextTimeout bounds the read of the editor context right after the editor connects.
const initialContextTimeout = 10 * time.Second

// heldStaleAfter is the age after which the editor context that the CLI holds may no longer match the editor. The
// editor reports the selection only when it changes, so an older one is sent with a note.
const heldStaleAfter = 30 * time.Second

var (
	errNoEditor       = errors.New("no editor with the Nullify extension is open")
	errNoEditorHere   = errors.New("no open editor can connect from this folder")
	errManyEditors    = errors.New("more than one editor can connect from this folder")
	errEditorNotFound = errors.New("no editor uses that port")
)

// ideBridge is the tui.IDEBridge over the editor extension connection in internal/ide.
type ideBridge struct {
	cwd  string
	home string
	// engine decides whether the text of a selection may go to Nullify, as for a read of its file. It is nil when
	// local tools are off, and then no selection text goes to Nullify.
	engine *permissions.Engine

	mu      sync.Mutex
	conn    *ide.Conn
	label   string
	changed chan struct{} // closed and replaced at each change of the selection or the connection
	// held is the latest editor context of conn, from the read at connect or from a selection change, and heldAt is
	// when it came. heldAt is zero when none came yet.
	held   ide.Context
	heldAt time.Time
}

func newIDEBridge(cwd, home string, engine *permissions.Engine) *ideBridge {
	return &ideBridge{cwd: cwd, home: home, engine: engine, changed: make(chan struct{})}
}

// Connect connects to the one editor that can connect from the working folder, or to the editor on port target.
func (b *ideBridge) Connect(ctx context.Context, target string) (string, error) {
	lock, err := b.pick(target)
	if err != nil {
		return "", err
	}
	conn, err := ide.Connect(ctx, lock)
	if err != nil {
		return "", fmt.Errorf("connect to %s on port %d: %w", lock.IDEName, lock.Port, err)
	}

	b.mu.Lock()
	old := b.conn
	b.conn, b.label, b.held, b.heldAt = conn, "", ide.Context{}, time.Time{}
	b.signal()
	b.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	go b.watch(conn)
	go b.readInitial(conn)

	info := conn.Info()
	return fmt.Sprintf("Connected to %s %s (Nullify extension %s) on port %d.", info.IDEName, info.IDEVersion, info.ExtensionVersion, lock.Port), nil
}

// pick returns the lock file to connect to, or an error that says why there is none.
func (b *ideBridge) pick(target string) (ide.Lock, error) {
	candidates, err := ide.Inspect(b.cwd)
	if err != nil {
		return ide.Lock{}, err
	}
	if len(candidates) == 0 {
		return ide.Lock{}, fmt.Errorf("%w; open this folder in VS Code or Cursor with the Nullify extension", errNoEditor)
	}

	var usable []ide.Lock
	var skipped []string
	for _, c := range candidates {
		port := lockFilePort(c)
		if target != "" && port != target {
			continue
		}
		if c.Err != nil {
			skipped = append(skipped, fmt.Sprintf("port %s: %v", port, c.Err))
			continue
		}
		usable = append(usable, c.Lock)
	}

	switch {
	case len(usable) == 1:
		return usable[0], nil
	case len(usable) > 1:
		return ide.Lock{}, fmt.Errorf("%w; run /ide list, then /ide <port>", errManyEditors)
	case target != "" && len(skipped) == 0:
		return ide.Lock{}, fmt.Errorf("%w (%s); run /ide list", errEditorNotFound, target)
	}
	return ide.Lock{}, fmt.Errorf("%w (%s)", errNoEditorHere, strings.Join(skipped, "; "))
}

// lockFilePort returns the port in the name of the lock file of c.
func lockFilePort(c ide.Candidate) string {
	if c.Err == nil {
		return strconv.Itoa(c.Lock.Port)
	}
	return strings.TrimSuffix(filepath.Base(c.Path), ".lock")
}

// List returns one line for each editor lock file: the port, the editor and whether it can connect from here.
func (b *ideBridge) List() (string, error) {
	candidates, err := ide.Inspect(b.cwd)
	if err != nil {
		return "", err
	}
	if len(candidates) == 0 {
		return "No editor with the Nullify extension is open.", nil
	}
	lines := []string{"Editors:"}
	for _, c := range candidates {
		if c.Err != nil {
			lines = append(lines, fmt.Sprintf("  port %s: cannot connect: %v", lockFilePort(c), c.Err))
			continue
		}
		lines = append(lines, fmt.Sprintf("  port %d: %s %s, workspace %s", c.Lock.Port, c.Lock.IDEName, c.Lock.IDEVersion,
			strings.Join(c.Lock.WorkspaceFolders, ", ")))
	}
	return strings.Join(lines, "\n"), nil
}

// readInitial reads the editor context once after the editor connects, so the status line shows the selection
// before it changes. The editor sends selection changes only.
func (b *ideBridge) readInitial(conn *ide.Conn) {
	if !conn.Info().Capabilities.Context {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), initialContextTimeout)
	defer cancel()
	if c, err := conn.Context(ctx); err == nil {
		b.hold(conn, c, time.Now(), true)
	}
}

// hold keeps c, the editor context of conn at at, and shows its selection on the status line. initial is set for the
// read at connect, which a selection change that came first makes out of date.
func (b *ideBridge) hold(conn *ide.Conn, c ide.Context, at time.Time, initial bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn != conn || initial && !b.heldAt.IsZero() {
		return
	}
	b.held, b.heldAt, b.label = c, at, selectionLabel(c)
	b.signal()
}

// heldContext returns the editor context that the bridge holds for conn when a read of the context failed with err
// because the editor did not answer in time, and a note when it is older than heldStaleAfter at now. ok is false when
// err is another failure or the bridge holds nothing.
func (b *ideBridge) heldContext(conn *ide.Conn, err error, now time.Time) (c ide.Context, note string, ok bool) {
	if !errors.Is(err, context.DeadlineExceeded) {
		return ide.Context{}, "", false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn != conn || b.heldAt.IsZero() {
		return ide.Context{}, "", false
	}
	if age := now.Sub(b.heldAt); age > heldStaleAfter {
		note = fmt.Sprintf("The editor did not answer in time, so the editor context it reported %s ago was sent; it may be out of date.",
			age.Round(time.Second))
	}
	return b.held, note, true
}

// watch keeps the selection label of conn up to date until the connection ends.
func (b *ideBridge) watch(conn *ide.Conn) {
	for c := range conn.Selections() {
		b.hold(conn, c, time.Now(), false)
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn == conn {
		b.conn, b.label = nil, ""
		b.signal()
	}
}

// signal wakes WaitChange. The caller holds b.mu.
func (b *ideBridge) signal() {
	close(b.changed)
	b.changed = make(chan struct{})
}

// selectionLabel returns the status line label of a selection, such as "db.js:6-10 selected".
func selectionLabel(c ide.Context) string {
	if c.Selection == nil {
		return ""
	}
	start, end := c.Selection.Range.Start.Line+1, c.Selection.Range.End.Line+1
	name := filepath.Base(c.Selection.Path)
	if start == end {
		return fmt.Sprintf("%s:%d selected", name, start)
	}
	return fmt.Sprintf("%s:%d-%d selected", name, start, end)
}

// Close closes the connection to the editor.
func (b *ideBridge) Close() error {
	b.mu.Lock()
	conn := b.conn
	b.conn, b.label, b.held, b.heldAt = nil, "", ide.Context{}, time.Time{}
	b.signal()
	b.mu.Unlock()
	if conn == nil {
		return nil
	}
	return conn.Close()
}

// Connected reports whether an editor is connected.
func (b *ideBridge) Connected() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.conn != nil
}

func (b *ideBridge) current() (*ide.Conn, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn == nil {
		return nil, ide.ErrClosed
	}
	return b.conn, nil
}

// Context returns the active file and the selection of the editor. It withholds the selection text unless local
// tools are on in a trusted folder and the permission rules allow a read of the file without asking, and when the
// file is a sensitive file or the local secrets scan finds a secret in the text.
func (b *ideBridge) Context(ctx context.Context) (tui.IDEContext, error) {
	conn, err := b.current()
	if err != nil {
		return tui.IDEContext{}, err
	}
	c, err := conn.Context(ctx)
	if err == nil {
		return b.editorContext(ctx, c), nil
	}
	held, note, ok := b.heldContext(conn, err, time.Now())
	if !ok {
		return tui.IDEContext{}, err
	}
	out := b.editorContext(context.WithoutCancel(ctx), held)
	out.Note = note
	return out, nil
}

// editorContext returns the editor context to send with a prompt.
func (b *ideBridge) editorContext(ctx context.Context, c ide.Context) tui.IDEContext {
	var out tui.IDEContext
	if c.ActiveFile != nil {
		out.ActiveFile = c.ActiveFile.Path
	}
	if c.Selection == nil {
		return out
	}
	sel := c.Selection
	out.SelectionPath, out.Truncated = sel.Path, sel.Truncated
	out.StartLine, out.EndLine = sel.Range.Start.Line+1, sel.Range.End.Line+1
	switch withheld, matches := b.readWithheld(ctx, sel.Path), scanfile.Find(sel.Text); {
	case permissions.IsSensitive(sel.Path, ""):
		out.Withheld = "the file may hold secrets"
	case withheld != "":
		out.Withheld = withheld
	case len(matches) > 0:
		out.Withheld = "it may hold a secret (" + matches[0].RuleID + ")"
	default:
		out.Selection = sel.Text
	}
	return out
}

// readWithheld returns why the text of a selection in path must not go to Nullify, or "" when the folder is
// trusted, local tools are on and the permission rules allow a read of path without asking.
func (b *ideBridge) readWithheld(ctx context.Context, path string) string {
	if b.engine == nil {
		return "local tools are off"
	}
	switch st, err := permissions.CheckTrust(b.home, b.cwd); {
	case err != nil:
		return "the trust of this folder could not be read"
	case !st.Trusted:
		return "this folder is not trusted"
	}
	resolved, err := permissions.ResolvePath(path)
	if err != nil {
		return "its path could not be resolved"
	}
	d, _ := b.engine.Decide(ctx, "editor-selection", permissions.Request{Tool: permissions.ToolRead,
		Paths: []permissions.Access{{Requested: path, Resolved: resolved}}})
	switch d.Behavior {
	case permissions.Allow:
		return ""
	case permissions.Deny:
		return "your permission rules do not allow Nullify to read the file"
	}
	return "Nullify must ask you before it reads the file"
}

// Diagnostics returns the problems that the editor shows for paths.
func (b *ideBridge) Diagnostics(ctx context.Context, paths []string) ([]tui.IDEDiagnostic, error) {
	conn, err := b.current()
	if err != nil {
		return nil, err
	}
	report, err := conn.Diagnostics(ctx, paths)
	if err != nil {
		return nil, err
	}
	var out []tui.IDEDiagnostic
	for _, f := range report.Files {
		for _, d := range f.Diagnostics {
			out = append(out, tui.IDEDiagnostic{Path: f.Path, Line: d.Range.Start.Line + 1, Severity: string(d.Severity),
				Message: d.Message, Source: d.Source})
		}
	}
	return out, nil
}

// CanOpenDiff reports whether the editor can show a diff of a file of size bytes.
func (b *ideBridge) CanOpenDiff(size int) bool {
	conn, err := b.current()
	return err == nil && conn.Info().Capabilities.OpenDiff && size <= maxDiffBytes
}

// OpenDiff shows the proposed change in the editor and waits for the choice of the user. A diff that the user closes
// without a choice counts as a rejection.
func (b *ideBridge) OpenDiff(ctx context.Context, path string, original *string, proposed, title string) (bool, string, error) {
	conn, err := b.current()
	if err != nil {
		return false, "", err
	}
	res, err := conn.OpenDiff(ctx, ide.DiffRequest{Path: path, OriginalContent: original, ProposedContent: proposed, Title: title})
	switch {
	case errors.Is(err, ide.ErrDiffClosed):
		return false, "", nil
	case err != nil:
		return false, "", err
	}
	return res.Outcome == ide.DiffAccepted, res.Content, nil
}

// Selection returns the status line label of the editor selection.
func (b *ideBridge) Selection() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.label
}

// WaitChange waits until the selection or the connection changes. It returns ide.ErrClosed at once when no editor
// is connected.
func (b *ideBridge) WaitChange(ctx context.Context) error {
	b.mu.Lock()
	changed, connected := b.changed, b.conn != nil
	b.mu.Unlock()
	if !connected {
		return ide.ErrClosed
	}
	select {
	case <-changed:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
