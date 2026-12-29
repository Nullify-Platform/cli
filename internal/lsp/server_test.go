//go:build !windows

package lsp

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
	"sync"
	"testing"
	"time"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

const (
	trustedClient = `"initializationOptions":{"trusted":true},"capabilities":{"textDocument":{"hover":{"contentFormat":["markdown"]},"codeAction":{"codeActionLiteralSupport":{}}},"workspace":{"applyEdit":true,"workspaceEdit":{"documentChanges":true,"resourceOperations":["create"]}}}`
	dialogClient  = `"initializationOptions":{"trusted":true},"capabilities":{"workspace":{"workspaceEdit":{"documentChanges":true}},"experimental":{"nullify":{"dialogs":true}}}`

	appSource = "import db\n\ndef login(name):\n    db.run(\"select \" + name)\n    return True\n"
	appRows   = `{"findings":[
{"id":"01SQL","type":"Code","aiTitle":"SQL injection","severity":"HIGH","effectivePriority":"URGENT","filePath":"src/app.py","startLine":4,"endLine":4,"cwe":"CWE-89","triageEnd":"2026-01-02T00:00:00Z"},
{"id":"01OLD","type":"Code","aiTitle":"Elsewhere","severity":"LOW","filePath":"src/other.py","startLine":1}],"total":2,"hasMoreData":false}`
)

// fakeAPI answers requests by "METHOD path" and records them.
type fakeAPI struct {
	answers map[string]string
	// hold keeps the answers back until it is closed. nil: answer at once.
	hold chan struct{}

	mu    sync.Mutex
	calls []string
}

func (f *fakeAPI) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
	}
	call := r.Method + " " + r.URL.Path
	f.mu.Lock()
	f.calls = append(f.calls, strings.TrimSpace(call+" "+string(body)))
	f.mu.Unlock()
	if f.hold != nil {
		select {
		case <-f.hold:
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	}

	status, answer := http.StatusOK, f.answers[call]
	if answer == "" {
		status, answer = http.StatusNotFound, `{"message":"not found"}`
	}
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(answer)), Request: r}, nil
}

// writes returns the recorded requests that change something.
func (f *fakeAPI) writes() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []string{}
	for _, call := range f.calls {
		if strings.HasPrefix(call, "POST") && !strings.HasPrefix(call, "POST /admin/findings") {
			out = append(out, call)
		}
	}
	return out
}

func (f *fakeAPI) connect(context.Context, string) (Session, error) {
	return Session{
		Client:    api.NewClient("acme.nullify.ai", "synthetic", nil, api.WithHTTPClient(&http.Client{Transport: f})),
		Dashboard: "https://app.nullify.ai",
	}, nil
}

func signedOut(context.Context, string) (Session, error) { return Session{}, ErrNotSignedIn }

// editor is the client side of a server that runs in the test.
type editor struct {
	t        *testing.T
	in       *io.PipeWriter
	messages chan map[string]any
	ended    chan error
	seen     []map[string]any
}

func openEditor(t *testing.T, cfg Config) *editor {
	t.Helper()
	inReader, inWriter := io.Pipe()
	outReader, outWriter := io.Pipe()
	e := &editor{t: t, in: inWriter, messages: make(chan map[string]any, 1000), ended: make(chan error, 1)}
	cfg.In, cfg.Out = inReader, outWriter
	go func() {
		e.ended <- Run(t.Context(), cfg)
		_ = outWriter.Close()
	}()
	go func() {
		defer close(e.messages)
		reader := newFrameReader(outReader, maxFrameBytes)
		for {
			body, err := reader.next()
			if err != nil {
				return
			}
			var m map[string]any
			if json.Unmarshal(body, &m) == nil {
				e.messages <- m
			}
		}
	}()
	t.Cleanup(func() {
		_ = inWriter.Close()
		for range e.messages {
		}
		goleak.VerifyNone(t)
	})
	return e
}

func (e *editor) send(format string, args ...any) {
	e.t.Helper()
	body := `{"jsonrpc":"2.0",` + fmt.Sprintf(format, args...) + `}`
	_, err := fmt.Fprintf(e.in, "Content-Length: %d\r\n\r\n%s", len(body), body)
	require.NoError(e.t, err)
}

func (e *editor) initialize(folder, client string) {
	e.t.Helper()
	e.send(`"id":"init","method":"initialize","params":{"workspaceFolders":[{"uri":%q,"name":"x"}],%s}`, uriOfPath(folder), client)
	e.reply("init")
	e.send(`"method":"initialized","params":{}`)
}

func (e *editor) open(uri string, version int, text string) {
	e.t.Helper()
	e.send(`"method":"textDocument/didOpen","params":{"textDocument":{"uri":%q,"languageId":"x","version":%d,"text":%s}}`, uri, version, quote(text))
}

func (e *editor) change(uri string, version int, text string) {
	e.t.Helper()
	e.send(`"method":"textDocument/didChange","params":{"textDocument":{"uri":%q,"version":%d},"contentChanges":[{"text":%s}]}`, uri, version, quote(text))
}

func quote(s string) string {
	out, _ := json.Marshal(s)
	return string(out)
}

// next waits for the first message that match accepts, and keeps the others in seen.
func (e *editor) next(what string, match func(map[string]any) bool) map[string]any {
	e.t.Helper()
	timeout := time.After(20 * time.Second)
	for {
		select {
		case m, ok := <-e.messages:
			require.True(e.t, ok, "the server ended before "+what)
			e.seen = append(e.seen, m)
			if match(m) {
				return m
			}
		case <-timeout:
			require.FailNow(e.t, "no "+what, "%v", e.seen)
		}
	}
}

func (e *editor) reply(id any) map[string]any {
	e.t.Helper()
	return e.next(fmt.Sprintf("reply to %v", id), func(m map[string]any) bool { return m["id"] == id && m["method"] == nil })
}

func (e *editor) call(method string) map[string]any {
	e.t.Helper()
	return e.next(method, func(m map[string]any) bool { return m["method"] == method })
}

// published waits for the diagnostics of a version and returns them as "severity line:from-line:to message".
func (e *editor) published(version, count int) []string {
	e.t.Helper()
	m := e.next(fmt.Sprintf("%d diagnostics for version %d", count, version), func(m map[string]any) bool {
		params, _ := m["params"].(map[string]any)
		diagnostics, _ := params["diagnostics"].([]any)
		return m["method"] == "textDocument/publishDiagnostics" && params["version"] == float64(version) && len(diagnostics) == count
	})
	return describe(e.t, m)
}

func describe(t *testing.T, m map[string]any) []string {
	t.Helper()
	raw, err := json.Marshal(m["params"])
	require.NoError(t, err)
	var p struct{ Diagnostics []Diagnostic }
	require.NoError(t, json.Unmarshal(raw, &p))
	out := []string{}
	for _, d := range p.Diagnostics {
		out = append(out, fmt.Sprintf("%d %d:%d-%d:%d %s", d.Severity, d.Range.Start.Line, d.Range.Start.Character, d.Range.End.Line, d.Range.End.Character, d.Message))
	}
	return out
}

func (e *editor) messagesShown() []string {
	out := []string{}
	for _, m := range e.seen {
		if m["method"] == "window/showMessage" {
			out = append(out, m["params"].(map[string]any)["message"].(string))
		}
	}
	return out
}

// repository makes a git repository with a remote and one commit, and returns its folder and the git program.
func repository(t *testing.T, files map[string]string) (dir, git string) {
	t.Helper()
	git, err := exec.LookPath("git")
	require.NoError(t, err)
	dir, err = filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	for name, text := range files {
		require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600))
	}
	for _, args := range [][]string{
		{"init", "-q"}, {"remote", "add", "origin", "https://github.com/acme/web.git"}, {"add", "."},
		{"-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "commit", "-qm", "first"},
	} {
		out, err := exec.CommandContext(t.Context(), git, append([]string{"-C", dir}, args...)...).CombinedOutput()
		require.NoError(t, err, string(out))
	}
	return dir, git
}

func framed(bodies ...string) string {
	var b strings.Builder
	for _, body := range bodies {
		fmt.Fprintf(&b, "Content-Length: %d\r\n\r\n%s", len(body), body)
	}
	return b.String()
}

func TestLifecycle(t *testing.T) {
	const (
		initialize = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"processId":null,"capabilities":{},"initializationOptions":{"trusted":false}}}`
		shutdown   = `{"jsonrpc":"2.0","id":2,"method":"shutdown"}`
		exit       = `{"jsonrpc":"2.0","method":"exit"}`
	)
	tests := []struct {
		name  string
		input string
		// want has "id code" for each answer, with code 0 for a result.
		want    []string
		wantErr error
	}{
		{"complete session", framed(initialize, `{"jsonrpc":"2.0","method":"initialized","params":{}}`, shutdown, exit), []string{"1 0", "2 0"}, nil},
		{"exit without shutdown", framed(initialize, exit), []string{"1 0"}, ErrExitBeforeShutdown},
		{"input closed", framed(initialize), []string{"1 0"}, nil},
		{"request before initialize", framed(`{"jsonrpc":"2.0","id":"a","method":"textDocument/hover"}`), []string{"a -32002"}, nil},
		{"initialize two times", framed(initialize, strings.Replace(initialize, `"id":1`, `"id":7`, 1)), []string{"1 0", "7 -32600"}, nil},
		{"unknown request", framed(initialize, `{"jsonrpc":"2.0","id":3,"method":"workspace/symbol","params":{}}`), []string{"1 0", "3 -32601"}, nil},
		{"unknown notifications", framed(initialize, `{"jsonrpc":"2.0","method":"$/setTrace","params":{}}`, `{"jsonrpc":"2.0","method":"textDocument/didOpen","params":[]}`, shutdown), []string{"1 0", "2 0"}, nil},
		{"request after shutdown", framed(initialize, shutdown, `{"jsonrpc":"2.0","id":3,"method":"nullify/findings"}`, exit), []string{"1 0", "2 0", "3 -32600"}, nil},
		{"not JSON", framed(`{"id":`, initialize), []string{"<nil> -32700", "1 0"}, nil},
		{"batch", framed(`[`+initialize+`]`, initialize), []string{"<nil> -32600", "1 0"}, nil},
		{"id is an object", framed(`{"jsonrpc":"2.0","id":{},"method":"initialize"}`, initialize), []string{"<nil> -32600", "1 0"}, nil},
		{"no header", "hello\r\n\r\n" + framed(initialize), []string{"<nil> -32700", "1 0"}, nil},
		{"answer nobody asked for", framed(`{"jsonrpc":"2.0","id":9,"result":null}`, initialize), []string{"1 0"}, nil},
		{"initialize without parameters", framed(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`), []string{"1 -32602"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			err := Run(t.Context(), Config{In: strings.NewReader(tt.input), Out: &out, Connect: signedOut})
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, answers(t, &out))
		})
	}
}

func answers(t *testing.T, out io.Reader) []string {
	t.Helper()
	got := []string{}
	reader := newFrameReader(out, maxFrameBytes)
	for {
		body, err := reader.next()
		if err != nil {
			require.ErrorIs(t, err, io.EOF)
			return got
		}
		var m struct {
			ID    any
			Error struct{ Code int }
		}
		require.NoError(t, json.Unmarshal(body, &m))
		got = append(got, fmt.Sprintf("%v %d", m.ID, m.Error.Code))
	}
}

func TestUntrustedFolderIsNotTouched(t *testing.T) {
	dir, _ := repository(t, map[string]string{"package.json": `{}`})
	marker := filepath.Join(t.TempDir(), "touched")
	git := filepath.Join(t.TempDir(), "git")
	require.NoError(t, os.WriteFile(git, []byte("#!/bin/sh\ntouch "+marker+"\n"), 0o700))
	connects := make(chan string, 10)
	e := openEditor(t, Config{Git: git, Connect: func(_ context.Context, owner string) (Session, error) {
		connects <- owner
		return Session{}, ErrNotSignedIn
	}})

	e.initialize(dir, `"initializationOptions":{"trusted":false},"capabilities":{}`)
	e.open(uriOfPath(dir)+"/package.json", 1, "{\"dependencies\": {\"left-pad\": \"1.3.0\"},\n \"é😀\": \""+"ghp_"+"Z9yX8wV7uT6sR5qP4oN3mL2kJ1iH0gFeDcBa\"}")
	got := e.published(1, 1)
	require.Contains(t, got[0], "1 1:9-1:49 Hardcoded secret detected")

	e.send(`"id":1,"method":"nullify/findings"`)
	require.Equal(t, map[string]any{"repository": "", "findings": []any{}, "status": "untrusted", "message": "Trust this folder in your editor to see the findings of Nullify.", "total": 0.0, "truncated": false}, e.reply(1.0)["result"])
	e.send(`"id":2,"method":"workspace/executeCommand","params":{"command":"nullify.createTicket","arguments":[{"type":"sast","id":"01SQL"}]}`)
	require.Equal(t, "untrusted", e.reply(2.0)["result"].(map[string]any)["status"])
	require.Empty(t, connects)
	require.NoFileExists(t, marker)
}

func TestSignedOutKeepsSecrets(t *testing.T) {
	dir, git := repository(t, map[string]string{"src/app.py": appSource})
	e := openEditor(t, Config{Git: git, Connect: signedOut})
	e.initialize(dir, trustedClient)
	uri := uriOfPath(dir) + "/src/app.py"
	e.open(uri, 1, "key = \""+"ghp_"+"Z9yX8wV7uT6sR5qP4oN3mL2kJ1iH0gFeDcBa\"\r\n")
	require.Len(t, e.published(1, 1), 1)
	e.send(`"id":1,"method":"nullify/findings","params":{"uri":%q}`, uri)
	result := e.reply(1.0)["result"].(map[string]any)
	require.Equal(t, "signedOut", result["status"])
	require.Equal(t, "acme/web", result["repository"])
	e.change(uri, 2, "clean\n")
	e.published(2, 0)
	require.Equal(t, []string{signInText}, e.messagesShown())
}

func TestFindingsFollowTheText(t *testing.T) {
	const message = "1 %d:4-%d:%d Urgent, high severity: SQL injection (CWE-89)"
	at := func(line, end int) []string { return []string{fmt.Sprintf(message, line, line, end)} }
	dir, git := repository(t, map[string]string{"src/app.py": appSource})
	backend := &fakeAPI{answers: map[string]string{"POST /admin/findings": appRows}}
	e := openEditor(t, Config{Git: git, Connect: backend.connect})
	e.initialize(dir, trustedClient)
	uri := uriOfPath(dir) + "/src/app.py"

	tests := []struct {
		name string
		text string
		want []string
	}{
		{"as committed", appSource, at(3, 28)},
		{"lines added above", "# one\n# two\n" + appSource, at(5, 28)},
		{"line changed", strings.Replace(appSource, "\"select \" + name", "\"select ?\", name", 1), []string{}},
		{"changed back", appSource, at(3, 28)},
		{"windows line ends", strings.ReplaceAll(appSource, "\n", "\r\n"), at(3, 28)},
	}
	e.open(uri, 1, "")
	for i, tt := range tests {
		version := i + 2
		e.change(uri, version, tt.text)
		require.Equal(t, tt.want, e.published(version, len(tt.want)), tt.name)
	}

	e.send(`"id":1,"method":"textDocument/hover","params":{"textDocument":{"uri":%q},"position":{"line":3,"character":6}}`, uri)
	hover := e.reply(1.0)["result"].(map[string]any)["contents"].(map[string]any)
	require.Equal(t, "markdown", hover["kind"])
	require.Contains(t, hover["value"], "**Nullify: SQL injection**")
	require.Contains(t, hover["value"], "[Open in Nullify](https://app.nullify.ai/findings?id=01SQL)")
	e.send(`"id":2,"method":"textDocument/hover","params":{"textDocument":{"uri":%q},"position":{"line":0,"character":0}}`, uri)
	require.Nil(t, e.reply(2.0)["result"])

	e.send(`"id":3,"method":"textDocument/codeAction","params":{"textDocument":{"uri":%q},"range":{"start":{"line":3,"character":0},"end":{"line":3,"character":0}},"context":{"diagnostics":[]}}`, uri)
	titles := []string{}
	for _, action := range e.reply(3.0)["result"].([]any) {
		titles = append(titles, action.(map[string]any)["title"].(string))
	}
	require.Equal(t, []string{`Nullify: Explain "SQL injection"`, `Nullify: Fix "SQL injection"`, "Nullify: Mark false positive", "Nullify: Create ticket", "Nullify: Open in Nullify"}, titles)

	e.send(`"id":4,"method":"nullify/findings"`)
	result := e.reply(4.0)["result"].(map[string]any)
	require.Equal(t, "ok", result["status"])
	require.Equal(t, map[string]any{
		"type": "sast", "id": "01SQL", "title": "SQL injection", "priority": "URGENT", "severity": "high", "path": "src/app.py",
		"startLine": 4.0, "endLine": 4.0, "url": "https://app.nullify.ai/findings?id=01SQL",
	}, result["findings"].([]any)[0])

	e.send(`"method":"textDocument/didClose","params":{"textDocument":{"uri":%q}}`, uri)
	require.Empty(t, describe(t, e.call("textDocument/publishDiagnostics")))
}

func TestSlowNetworkNeverBlocks(t *testing.T) {
	dir, git := repository(t, map[string]string{"src/app.py": appSource})
	backend := &fakeAPI{answers: map[string]string{"POST /admin/findings": appRows}, hold: make(chan struct{})}
	e := openEditor(t, Config{Git: git, Connect: backend.connect})
	e.initialize(dir, trustedClient)
	uri := uriOfPath(dir) + "/src/app.py"
	secret := "ghp_" + "Z9yX8wV7uT6sR5qP4oN3mL2kJ1iH0gFeDcBa"

	e.open(uri, 1, appSource+secret)
	e.published(1, 1)
	e.change(uri, 2, "\n"+appSource+secret)
	e.published(2, 1)
	e.send(`"id":1,"method":"nullify/findings"`)
	e.send(`"method":"$/cancelRequest","params":{"id":1}`)
	require.Equal(t, float64(codeRequestCancelled), e.reply(1.0)["error"].(map[string]any)["code"])

	e.change(uri, 3, "\n\n"+appSource+secret)
	close(backend.hold)
	require.Len(t, e.published(3, 2), 2)
	last := 0.0
	for _, m := range e.seen {
		params, _ := m["params"].(map[string]any)
		version, ok := params["version"].(float64)
		require.False(t, ok && version < last, "version %v came after %v", version, last)
		last = max(last, version)
	}
}

func TestShutdownDoesNotWaitForTheNetwork(t *testing.T) {
	dir, git := repository(t, map[string]string{"src/app.py": appSource})
	backend := &fakeAPI{hold: make(chan struct{})}
	e := openEditor(t, Config{Git: git, Connect: backend.connect})
	e.initialize(dir, trustedClient)
	e.send(`"id":1,"method":"nullify/findings"`)
	started := time.Now()
	e.send(`"id":2,"method":"shutdown"`)
	e.reply(2.0)
	e.send(`"method":"exit"`)
	require.NoError(t, <-e.ended)
	require.Less(t, time.Since(started), 3*time.Second)
}

func TestTypingIsDebounced(t *testing.T) {
	e := openEditor(t, Config{Connect: signedOut})
	e.initialize(t.TempDir(), `"initializationOptions":{"trusted":false},"capabilities":{}`)
	e.open("untitled:one", 1, "x")
	e.published(1, 0)
	secret := "ghp_" + "Z9yX8wV7uT6sR5qP4oN3mL2kJ1iH0gFeDcBa"
	for version := 2; version <= 40; version++ {
		e.change("untitled:one", version, secret)
	}
	e.published(40, 1)
	count := 0
	for _, m := range e.seen {
		if m["method"] == "textDocument/publishDiagnostics" {
			count++
		}
	}
	require.Equal(t, 2, count)
}
