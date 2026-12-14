package seccmd

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/api"
)

// route answers the requests whose method and path match and whose body contains contains.
type route struct {
	method, path, contains string
	status                 int
	body                   string
}

// fakeAPI answers requests from its routes in order, and 404 for any other request. It records each request as
// "METHOD path".
type fakeAPI struct {
	routes []route
	mu     sync.Mutex
	calls  []string
	bodies []string
}

func (f *fakeAPI) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(req.Body)
	}
	f.mu.Lock()
	f.calls = append(f.calls, req.Method+" "+req.URL.Path)
	f.bodies = append(f.bodies, string(body))
	f.mu.Unlock()

	status, out := http.StatusNotFound, `{"error":"not found"}`
	for _, r := range f.routes {
		if r.method == req.Method && r.path == req.URL.Path && strings.Contains(string(body), r.contains) {
			status, out = r.status, r.body
			break
		}
	}
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(out)),
		Request:    req,
	}, nil
}

func (f *fakeAPI) client() *api.Client {
	return api.NewClient("acme.nullify.ai", "tok", map[string]string{"githubOwnerId": "100000001"}, api.WithHTTPClient(&http.Client{Transport: f}))
}

func (f *fakeAPI) service(repo, dir string) *Service {
	return New(Deps{
		Client: func(context.Context) (*api.Client, error) { return f.client(), nil },
		Repo:   func() string { return repo },
		Dir:    dir,
	})
}

func fixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	require.NoError(t, err)
	return string(data)
}

func ok(method, path, body string) route {
	return route{method: method, path: path, status: http.StatusOK, body: body}
}

const (
	sessionKeyID  = "01M8WXGS82B2EJ1585M6DY9Y76"
	searchFixID   = "01M341DAD3ZE3EBJD71THMK8E5"
	cryptoPinID   = "01M8DTXVR8XJFBG3EFP2QCJ92Q"
	noFindings    = `{"findings":[],"total":0,"hasMoreData":false}`
	sessionKeyRow = `{"findings":[{"id":"01M8WXGS82B2EJ1585M6DY9Y76","type":"Code","repository":"go-webapp-sample","filePath":"session/session.go","startLine":43,"priorityLabel":"IMPORTANT","severity":"HIGH","aiTitle":"Hardcoded session key lets anyone forge an admin cookie and take over the API"}],"total":1}`
	searchFixRow  = `{"findings":[{"id":"01M341DAD3ZE3EBJD71THMK8E5","type":"Code","repository":"ticket-api-create","filePath":"python/search.py","startLine":12,"priorityLabel":"URGENT","severity":"HIGH","aiTitle":"SQL injection in product search","autoFixState":"pending_review"}],"total":1}`
	cryptoPinRow  = `{"findings":[{"id":"01M8DTXVR8XJFBG3EFP2QCJ92Q","type":"Dependencies","repository":"go-webapp-sample","packageFilePath":"go.mod","priorityLabel":"IMPORTANT","severity":"HIGH","aiTitle":"Web app's crypto dependency pins vulnerable SSH code it never imports","autoFixState":"cached"}],"total":1}`
)

func TestFindings(t *testing.T) {
	subdir := filepath.Join(gitRepo(t, "module x\n", "module x\n"), "session")
	require.NoError(t, os.Mkdir(subdir, 0o700))
	tests := []struct {
		name      string
		repo      string
		dir       string
		args      string
		routes    []route
		want      string
		wantCalls []string
		wantErr   error
	}{
		{
			name:   "findings of the repository of the git remote",
			repo:   "acme/go-webapp-sample",
			routes: []route{ok("POST", "/admin/findings", fixture(t, "findings.json"))},
			want: "3 open findings for acme/go-webapp-sample (1 to 3):\n" +
				"01M8WXGS82B2EJ1585M6DY9Y76  IMPORTANT     HIGH      Hardcoded session key lets anyone forge an admin cookie and take over the API  session/session.go:43\n" +
				"01M8WXGS82B2EJ1585MDVEEHME  NEGLIGIBLE    LOW       Role-based access control is a no-op, giving every signed-in user full admin AP…  middleware/middleware.go:143\n" +
				"01M8DTXVR8XJFBG3EFP2QCJ92Q  IMPORTANT     HIGH      Web app's crypto dependency pins vulnerable SSH code it never imports  go.mod\n" +
				"Run /triage <id> for the report of a finding.",
			wantCalls: []string{"POST /admin/findings"},
		},
		{
			name:   "findings of one file",
			repo:   "acme/go-webapp-sample",
			dir:    t.TempDir(),
			args:   "./session/session.go",
			routes: []route{ok("POST", "/admin/findings", fixture(t, "findings.json"))},
			want: "1 open findings for acme/go-webapp-sample in session/session.go (1 to 1):\n" +
				"01M8WXGS82B2EJ1585M6DY9Y76  IMPORTANT     HIGH      Hardcoded session key lets anyone forge an admin cookie and take over the API  session/session.go:43\n" +
				"Run /triage <id> for the report of a finding.",
			wantCalls: []string{"POST /admin/findings"},
		},
		{
			name:   "file named from a folder of the repository",
			repo:   "acme/go-webapp-sample",
			dir:    subdir,
			args:   "session.go",
			routes: []route{ok("POST", "/admin/findings", fixture(t, "findings.json"))},
			want: "1 open findings for acme/go-webapp-sample in session/session.go (1 to 1):\n" +
				"01M8WXGS82B2EJ1585M6DY9Y76  IMPORTANT     HIGH      Hardcoded session key lets anyone forge an admin cookie and take over the API  session/session.go:43\n" +
				"Run /triage <id> for the report of a finding.",
			wantCalls: []string{"POST /admin/findings"},
		},
		{
			name: "repository that is not monitored",
			repo: "acme/orders-api",
			routes: []route{
				ok("POST", "/admin/findings", noFindings),
				ok("GET", "/admin/repositories", fixture(t, "repositories.json")),
			},
			want:      "acme/orders-api (from the git remote) is not a monitored repository in this organisation, so Nullify has no findings for it. Run /findings --all to list the findings of the whole organisation.",
			wantCalls: []string{"POST /admin/findings", "GET /admin/repositories"},
		},
		{
			name:      "monitored repository with no open findings",
			repo:      "acme/go-webapp-sample",
			args:      "--severity critical",
			routes:    []route{ok("POST", "/admin/findings", noFindings), ok("GET", "/admin/repositories", fixture(t, "repositories.json"))},
			want:      "No open findings for acme/go-webapp-sample.",
			wantCalls: []string{"POST /admin/findings", "GET /admin/repositories"},
		},
		{
			name:      "no git remote lists the organisation",
			routes:    []route{ok("POST", "/admin/findings", noFindings)},
			want:      "No git remote here, so this lists the whole organisation.\nNo open findings for this organisation.",
			wantCalls: []string{"POST /admin/findings"},
		},
		{
			name:    "unknown option",
			args:    "--bogus",
			wantErr: ErrUsage,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeAPI{routes: tt.routes}

			got, err := f.service(tt.repo, tt.dir).Findings(context.Background(), tt.args)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got.Text)
			require.Equal(t, tt.wantCalls, f.calls)
		})
	}
}

func TestTriage(t *testing.T) {
	tests := []struct {
		name    string
		args    string
		routes  []route
		want    string
		wantErr error
	}{
		{
			name: "report of a finding found by its ID",
			args: sessionKeyID,
			routes: []route{
				ok("POST", "/admin/findings", sessionKeyRow),
				ok("GET", "/sast/findings/"+sessionKeyID+"/triage", fixture(t, "triage_sast.json")),
			},
			want: "Hardcoded session key lets anyone forge an admin cookie and take over the API\n" +
				"01M8WXGS82B2EJ1585M6DY9Y76  Code  session/session.go:43\n" +
				"Verdict: real issue. Priority: IMPORTANT.\n" +
				"Severity: HIGH (low confidence). Exploitability: NEUTRAL (medium confidence). Impact: HIGH (medium confidence).\n" +
				"Investigation confidence: low.\n" +
				"Triage status: completed.\n\n" +
				"Summary\n" +
				"- What's wrong: The session cookie is signed with a hard-coded key, so anyone who can reach the app can forge a valid admin session cookie and get full API access without logging in.\n" +
				"- Where: session/session.go:43\n" +
				"- Fix: Load the signing key from a deployment secret and generate a fresh random value per environment.\n\n" +
				"What was checked\n" +
				"- Read the flagged session code\n" +
				"- Traced the authorization path\n" +
				"- Traced the session content\n" +
				"- Verified the library's key handling\n" +
				"- Checked entrypoint, exposure and organisational context\n" +
				"- Memory evidence provenance\n\n" +
				"What was not checked\n" +
				"- Internet exposure of the :8080 listener is unobserved: no infrastructure graph was supplied and cloud inputs 000000000456, 00000000-0000-4000-8000-000000000001 and nullify-gcp-connector were not read…\n" +
				"- The forgery was not executed at runtime (no shell in this run); the exploit chain is static code and library-source evidence only.",
		},
		{
			name:    "ID that no finding type has",
			args:    "01ZZZZZZZZZZZZZZZZZZZZZZZZ",
			routes:  []route{ok("POST", "/admin/findings", noFindings)},
			wantErr: ErrFindingNotFound,
		},
		{
			name:    "no ID",
			wantErr: ErrUsage,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeAPI{routes: tt.routes}

			got, err := f.service("", "").Triage(context.Background(), tt.args)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got.Text)
		})
	}
}

const searchFixPatch = `diff --git a/python/search.py b/python/search.py
--- a/python/search.py
+++ b/python/search.py
@@ -8,8 +8,15 @@
-    query = request.args.get('q')
+    query = request.args.get('q', '')
-    conn = sqlite3.connect('prod.db')
+    escaped = (
-    cursor = conn.cursor()
+        query.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')
-
+    )
-    cursor.execute(f"SELECT * FROM products WHERE name LIKE '%{query}%'")
+    pattern = '%' + escaped + '%'
` + " \n" + `-    results = cursor.fetchall()
+    conn = sqlite3.connect('prod.db')
-    conn.close()
+    try:
+        rows = conn.execute(
+            "SELECT * FROM products WHERE name LIKE ? ESCAPE '\\'",
+            (pattern,),
+        )
+        results = rows.fetchall()
+    finally:
+        conn.close()
`

func TestFixProposal(t *testing.T) {
	tests := []struct {
		name      string
		repo      string
		id        string
		routes    []route
		want      Result
		wantCalls []string
		wantErr   error
	}{
		{
			name: "ready fix becomes a patch to approve",
			repo: "acme/ticket-api-create",
			id:   searchFixID,
			routes: []route{
				ok("POST", "/admin/findings", searchFixRow),
				ok("GET", "/sast/findings/"+searchFixID+"/autofix/cache/diff", fixture(t, "diff_sast.json")),
			},
			want: Result{Proposal: &Proposal{
				Title: "Apply the fix for SQL injection in product search",
				Summary: `This applies the fix for "SQL injection in product search" (01M341DAD3ZE3EBJD71THMK8E5) to python/search.py in your working tree. Nothing is committed.` + "\n" +
					"Replaced the f-string SQL in `python/search.py` with a bound `?` parameter, escaping LIKE wildcards with an ESCAPE clause. Also defaulted `q` to an empty string and closed the connection in a `try/finally`. The post-fix rescan did not check the fix, and no tests were added.\n" +
					"The fix has not been validated by a build or test run.",
				Diff: searchFixPatch,
			}},
			wantCalls: []string{"POST /admin/findings", "GET /sast/findings/" + searchFixID + "/autofix/cache/diff"},
		},
		{
			name: "no fix yet becomes a request to approve, and nothing starts",
			repo: "acme/go-webapp-sample",
			id:   sessionKeyID,
			routes: []route{
				ok("POST", "/admin/findings", sessionKeyRow),
				ok("GET", "/sast/findings/"+sessionKeyID+"/autofix/cache/diff", `{"diffs":[],"pullRequestTitle":"","pullRequestBody":"","explanation":"","commit":"","validated":false}`),
			},
			want: Result{
				Text: `"Hardcoded session key lets anyone forge an admin cookie and take over the API" (01M8WXGS82B2EJ1585M6DY9Y76) has no fix yet.`,
				Proposal: &Proposal{
					Title: "Request an autofix for Hardcoded session key lets anyone forge an admin cookie and take over the API",
					Summary: `This starts an autofix run for "Hardcoded session key lets anyone forge an admin cookie and take over the API" (01M8WXGS82B2EJ1585M6DY9Y76) on the Nullify servers. ` +
						"It is paid work: it uses your organisation's AI budget. The run takes some minutes and continues on the server. Run /fix 01M8WXGS82B2EJ1585M6DY9Y76 again to see the change when it is ready.",
				},
			},
			wantCalls: []string{"POST /admin/findings", "GET /sast/findings/" + sessionKeyID + "/autofix/cache/diff"},
		},
		{
			name: "fix for another repository",
			repo: "acme/ticket-api-create",
			id:   cryptoPinID,
			routes: []route{
				ok("POST", "/admin/findings", cryptoPinRow),
				ok("GET", "/sca/dependencies/findings/"+cryptoPinID+"/autofix/cache/diff", fixture(t, "diff_sca.json")),
			},
			wantCalls: []string{"POST /admin/findings", "GET /sca/dependencies/findings/" + cryptoPinID + "/autofix/cache/diff"},
			wantErr:   ErrOtherRepository,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeAPI{routes: tt.routes}

			got, err := f.service(tt.repo, "").Fix(context.Background(), tt.id)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want.Text, got.Text)
			require.Equal(t, tt.want.Proposal == nil, got.Proposal == nil)
			require.Equal(t, tt.wantCalls, f.calls)
			require.Equal(t, proposalText(tt.want.Proposal), proposalText(got.Proposal))
		})
	}
}

// proposalText returns the parts of a proposal that the user reads.
func proposalText(p *Proposal) string {
	if p == nil {
		return ""
	}
	return p.Title + "\n" + p.Summary + "\n" + p.Diff
}

func TestFindingsFetchesOnlyRequestedPage(t *testing.T) {
	f := &fakeAPI{routes: []route{ok("POST", "/admin/findings", strings.Replace(searchFixRow, `"total":1`, `"total":2001`, 1))}}
	v, err := f.service("", "").Findings(t.Context(), "--all --page 101")
	require.NoError(t, err)
	require.Contains(t, v.Text, "2001 to 2001")
	require.Len(t, f.bodies, 1)
	require.Contains(t, f.bodies[0], `"page":101`)
	require.Contains(t, f.bodies[0], `"pageSize":20`)
	_, err = f.service("", "").Findings(t.Context(), "--all --page 999999999")
	require.ErrorIs(t, err, ErrUsage)
	require.Len(t, f.bodies, 1)
}
