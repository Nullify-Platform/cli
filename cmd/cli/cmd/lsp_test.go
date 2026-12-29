//go:build !windows

package cmd

import (
	"bufio"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const (
	lspSource = "import db\n\ndef login(name):\n    db.run(\"select \" + name)\n    return True\n"
	lspDiff   = `{"pullRequestTitle":"Use a parameter","explanation":"","diffs":[{"origName":"app.py","newName":"app.py","mode":1,"hunks":[{"header":"","wholeRange":{"lines":[
{"mode":1,"number":4,"content":"    db.run(\"select \" + name)"},{"mode":0,"number":4,"content":"    db.run(\"select ?\", name)"}]}}]}]}`
	lspTarget = `{"type":"sast","id":"01SQL"}`
)

// lspBackend is a Nullify API that has a fix only after one was started.
type lspBackend struct {
	mu     sync.Mutex
	writes []string
	fixed  bool
}

func (b *lspBackend) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	defer b.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	answers := map[string]string{
		"POST /admin/findings":                           `{"findings":[{"id":"01SQL","type":"Code","aiTitle":"SQL injection","severity":"HIGH","effectivePriority":"URGENT","filePath":"app.py","startLine":4,"endLine":4,"cwe":"CWE-89"}],"total":1,"hasMoreData":false}`,
		"POST /scpm/dependencies/query/batch":            `{"results":[{"ecosystem":"npm","name":"left-pad","version":"1.3.0","found":true,"isMalicious":true}]}`,
		"GET /pkgfirewall/exception-requests/explain":    `{"ecosystem":"npm","name":"left-pad","packageVersion":"1.3.0","action":"allow","rule":""}`,
		"POST /sast/findings/01SQL/autofix/fix":          `{"autoFixState":"in_progress_requested","runId":"run-1"}`,
		"GET /sast/findings/01SQL/autofix/status":        `{"status":{"state":"cached","terminal":true}}`,
		"POST /sast/findings/01SQL/allowlist":            `{}`,
		"POST /sast/findings/01SQL/ticket":               `{"ticket":{}}`,
		"GET /sast/findings/01SQL/triage":                `{"finding":{"triage":{"title":"Login","description":"It is real."}}}`,
		"GET /sast/findings/01SQL/autofix/cache/diff ok": lspDiff,
	}
	route := r.Method + " " + r.URL.Path
	if strings.HasPrefix(route, "POST /sast/") {
		b.writes = append(b.writes, route+" "+string(body))
		b.fixed = b.fixed || strings.HasSuffix(route, "/autofix/fix")
	}
	if strings.HasSuffix(route, "/cache/diff") && b.fixed {
		route += " ok"
	}
	answer, ok := answers[route]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, answer)
}

// lspProcess is the nullify binary, started as an editor starts it.
type lspProcess struct {
	t      *testing.T
	cmd    *exec.Cmd
	in     io.WriteCloser
	out    *bufio.Reader
	stderr string
	seen   []string
}

func buildNullify(t *testing.T) string {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "nullify")
	out, err := exec.CommandContext(t.Context(), "go", "build", "-o", binary, "github.com/nullify-platform/cli/cmd/cli").CombinedOutput()
	require.NoError(t, err, string(out))
	return binary
}

func startLSP(t *testing.T, binary string, env ...string) *lspProcess {
	t.Helper()
	p := &lspProcess{t: t, cmd: exec.CommandContext(t.Context(), binary, "lsp", "--stdio"), stderr: filepath.Join(t.TempDir(), "stderr")}
	p.cmd.Dir = t.TempDir()
	p.cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir()}, env...)
	stderr, err := os.Create(p.stderr)
	require.NoError(t, err)
	defer func() { _ = stderr.Close() }()
	p.cmd.Stderr = stderr
	in, err := p.cmd.StdinPipe()
	require.NoError(t, err)
	out, err := p.cmd.StdoutPipe()
	require.NoError(t, err)
	p.in, p.out = in, bufio.NewReader(out)
	require.NoError(t, p.cmd.Start())
	// A message that never comes ends the test with what did come.
	watchdog := time.AfterFunc(time.Minute, func() { _ = p.cmd.Process.Kill() })
	t.Cleanup(func() { watchdog.Stop() })
	return p
}

func (p *lspProcess) log() string {
	out, err := os.ReadFile(p.stderr)
	require.NoError(p.t, err)
	return string(out)
}

func (p *lspProcess) send(body string) {
	p.t.Helper()
	_, err := fmt.Fprintf(p.in, "Content-Length: %d\r\n\r\n%s", len(body), body)
	require.NoError(p.t, err)
}

// read returns the next message. It fails when stdout has anything that is not a frame.
func (p *lspProcess) read() map[string]any {
	p.t.Helper()
	header, err := p.out.ReadString('\n')
	require.NoError(p.t, err, "%s\n%s", strings.Join(p.seen, "\n"), p.log())
	require.Regexp(p.t, "^Content-Length: [0-9]+\r\n$", header)
	length, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(header, "Content-Length: ")))
	require.NoError(p.t, err)
	blank, err := p.out.ReadString('\n')
	require.NoError(p.t, err)
	require.Equal(p.t, "\r\n", blank)
	body := make([]byte, length)
	_, err = io.ReadFull(p.out, body)
	require.NoError(p.t, err)
	var m map[string]any
	require.NoError(p.t, json.Unmarshal(body, &m))
	return m
}

// until reads messages until one has all of the texts in its JSON.
func (p *lspProcess) until(texts ...string) string {
	p.t.Helper()
	for {
		raw, err := json.Marshal(p.read())
		require.NoError(p.t, err)
		p.seen = append(p.seen, string(raw))
		missing := false
		for _, text := range texts {
			missing = missing || !strings.Contains(string(raw), text)
		}
		if !missing {
			return string(raw)
		}
	}
}

func TestLSPFullSession(t *testing.T) {
	backend := &lspBackend{}
	srv := httptest.NewTLSServer(backend)
	defer srv.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600))

	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "app.py"), []byte(lspSource), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "package.json"), []byte("{}"), 0o600))
	for _, args := range [][]string{
		{"init", "-q"}, {"remote", "add", "origin", "git@github.com:acme/web.git"}, {"add", "."},
		{"-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "commit", "-qm", "first"},
	} {
		out, err := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...).CombinedOutput()
		require.NoError(t, err, string(out))
	}

	p := startLSP(t, buildNullify(t), "NULLIFY_TOKEN=fixture-token", "NULLIFY_GITHUB_OWNER_ID=123", "NULLIFY_CA_BUNDLE="+ca, "NULLIFY_HOST="+srv.URL)
	secret := "ghp_" + "Z9yX8wV7uT6sR5qP4oN3mL2kJ1iH0gFeDcBa"
	folder := "file://" + dir
	text, err := json.Marshal("# 😀\r\n" + strings.ReplaceAll(lspSource, "\n", "\r\n") + "é = \"" + secret + "\"\r\n")
	require.NoError(t, err)

	p.send(fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"processId":%d,"rootUri":%q,"initializationOptions":{"findings":true,"secrets":true,"packages":true,"findingsLimit":500,"trusted":true},
"capabilities":{"textDocument":{"hover":{"contentFormat":["markdown"]},"codeAction":{"codeActionLiteralSupport":{}}},"workspace":{"workspaceEdit":{"documentChanges":true}},"experimental":{"nullify":{"dialogs":true}}}}}`, os.Getpid(), folder))
	p.until(`"id":1`, `"positionEncoding":"utf-16"`, `"nullify.openInNullify"`)
	p.send(`{"jsonrpc":"2.0","method":"initialized","params":{}}`)
	p.send(fmt.Sprintf(`{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":%q,"languageId":"python","version":1,"text":%s}}}`, folder+"/app.py", text))
	published := p.until("publishDiagnostics", "SQL injection", "Hardcoded secret")
	require.Contains(t, published, `"range":{"end":{"character":28,"line":4},"start":{"character":4,"line":4}}`)
	require.Contains(t, published, `"start":{"character":5,"line":6}`)
	require.NotContains(t, published, secret)

	p.send(fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":"textDocument/hover","params":{"textDocument":{"uri":%q},"position":{"line":4,"character":8}}}`, folder+"/app.py"))
	p.until(`"id":2`, "**Nullify: SQL injection**")
	p.send(fmt.Sprintf(`{"jsonrpc":"2.0","id":3,"method":"textDocument/codeAction","params":{"textDocument":{"uri":%q},"range":{"start":{"line":4,"character":4},"end":{"line":4,"character":4}},"context":{"diagnostics":[]}}}`, folder+"/app.py"))
	p.until(`"id":3`, `"nullify.fixFinding"`, `"nullify.allowlistFinding"`)
	p.send(`{"jsonrpc":"2.0","id":4,"method":"nullify/findings"}`)
	p.until(`"id":4`, `"repository":"acme/web"`, `"startLine":4`, `"url":"`+srv.URL+`/findings?id=01SQL"`)

	p.send(fmt.Sprintf(`{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":%q,"languageId":"json","version":1,"text":"{\"dependencies\":{\n\"left-pad\":\"1.3.0\"}}"}}}`, folder+"/package.json"))
	p.until("publishDiagnostics", "Nullify flags left-pad 1.3.0 as malicious", `"start":{"character":0,"line":1}`)

	run := func(id int, command, arguments string, texts ...string) {
		t.Helper()
		p.send(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"workspace/executeCommand","params":{"command":%q,"arguments":[%s]}}`, id, command, arguments))
		p.until(append(texts, fmt.Sprintf(`"id":%d,`, id))...)
	}
	run(5, "nullify.explainFinding", lspTarget, `"status":"ok"`, "It is real")
	run(6, "nullify.fixFinding", lspTarget, `"status":"needsStart"`)
	run(7, "nullify.fixFinding", `{"type":"sast","id":"01SQL","start":true}`, `"status":"ready"`, `"runId":"run-1"`, `select ?`, `"start":{"character":0,"line":4}`)
	run(8, "nullify.createTicket", lspTarget, `"status":"ok"`)
	run(9, "nullify.allowlistFinding", `{"type":"sast","id":"01SQL","kind":"UserFalsePositive","reason":"test data"}`, `"status":"ok"`)
	p.send(`{"jsonrpc":"2.0","id":10,"method":"nullify/findings"}`)
	p.until(`"id":10`, `"findings":[]`)

	p.send(`{"jsonrpc":"2.0","id":11,"method":"shutdown"}`)
	p.until(`"id":11`, `"result":null`)
	p.send(`{"jsonrpc":"2.0","method":"exit"}`)
	rest, err := io.ReadAll(p.out)
	require.NoError(t, err)
	require.Empty(t, string(rest))
	require.NoError(t, p.cmd.Wait(), p.log())
	require.NotContains(t, p.log(), secret)
	require.NotContains(t, p.log(), "fixture-token")
	require.Equal(t, []string{
		"POST /sast/findings/01SQL/autofix/fix {}", "POST /sast/findings/01SQL/ticket {}",
		`POST /sast/findings/01SQL/allowlist {"allowlistReason":"test data","allowlistType":"UserFalsePositive"}`,
	}, backend.writes)
}

func TestLSPEndsWithItsEditor(t *testing.T) {
	editor := exec.CommandContext(t.Context(), "sleep", "300")
	require.NoError(t, editor.Start())
	p := startLSP(t, buildNullify(t))
	p.send(fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"processId":%d,"capabilities":{}}}`, editor.Process.Pid))
	p.until(`"id":1`)

	require.NoError(t, editor.Process.Kill())
	require.Error(t, editor.Wait())
	ended := make(chan error, 1)
	go func() {
		_, _ = io.Copy(io.Discard, p.out)
		ended <- p.cmd.Wait()
	}()
	select {
	case err := <-ended:
		require.NoError(t, err, p.log())
	case <-time.After(15 * time.Second):
		require.FailNow(t, "the server still runs after its editor ended")
	}
}
