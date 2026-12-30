package guestcli

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

const catalogJSON = `{"tenantId":"t","sessionId":"s","approvals":true,"tools":[
{"name":"find_things","description":"Find things.","category":"tickets","integration":"ticketing","readOnly":true,"approvalPolicy":"auto","inputSchema":{"type":"object","properties":{"query":{"type":"string","description":"Search text."},"limit":{"type":["integer","null"]},"tags":{"type":"array","items":{"type":"string"}},"openOnly":{"type":"boolean"},"state":{"type":"string","enum":["open","done"]},"cursor":{"type":"string"}},"required":["query"]}},
{"name":"write_thing","description":"Write a thing.","category":"tickets","integration":"ticketing","readOnly":false,"approvalPolicy":"required","inputSchema":{"type":"object","properties":{"title":{"type":"string"}},"required":["title"]}},
{"name":"post_note","description":"Post a note.","category":"messaging","integration":"messaging","readOnly":false,"approvalPolicy":"auto","inputSchema":{"type":"object","properties":{}}}],
"integrations":[{"kind":"ticketing","connected":true,"providers":["linear"]},{"kind":"git","connected":true,"providers":["github"]},{"kind":"telemetry","connected":false,"reason":"Connect telemetry in Settings."}],
"unavailable":[{"name":"find_logs","category":"telemetry","code":"integration_disconnected","reason":"Connect telemetry in Settings."},{"name":"delete_thing","category":"tickets","code":"permission_missing","reason":"Your role cannot delete."}]}`

type reply struct {
	status int
	header map[string]string
	body   string
}

// gateway answers each request with the next reply for its method and
// address. A request with no reply left breaks the connection.
type gateway struct {
	mu       sync.Mutex
	replies  map[string][]reply
	requests []string
}

func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	key := r.Method + " " + r.URL.RequestURI()
	g.requests = append(g.requests, strings.TrimSpace(key+" "+r.Header.Get(approvalHeader)+string(body)))
	next := g.replies[key][0]
	g.replies[key] = g.replies[key][1:]
	for name, value := range next.header {
		w.Header().Set(name, value)
	}
	w.WriteHeader(next.status)
	_, _ = io.WriteString(w, next.body)
}

func runGuest(t *testing.T, url, stdin string, args ...string) (string, string, error) {
	t.Helper()
	t.Setenv(EnvGatewayMode, ModeRelay)
	t.Setenv(EnvGatewayURL, url)

	root := &cobra.Command{Use: "nullify", SilenceErrors: true, SilenceUsage: true}
	root.PersistentFlags().StringP("output", "o", "", "")
	root.PersistentFlags().BoolP("quiet", "q", false, "")
	root.AddCommand(&cobra.Command{Use: "tools", Run: func(*cobra.Command, []string) {}}, &cobra.Command{Use: "api"})
	root.AddCommand(Commands()...)
	Apply(root)

	var stdout, stderr bytes.Buffer
	root.SetIn(strings.NewReader(stdin))
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs(args)
	err := root.ExecuteContext(t.Context())
	return stdout.String(), stderr.String(), err
}

func ok(body string) reply { return reply{status: http.StatusOK, body: body} }

func TestGuestCommands(t *testing.T) {
	catalog := []reply{ok(catalogJSON)}
	const find, write = "POST /tools/find_things", "POST /tools/write_thing"
	const pulls = "/provider/github/repos/o/r/pulls"
	const azure = "_apis/git/repositories/7/"
	waiting := ok(`{"toolName":"write_thing","status":"approval_required","approvalRequired":true,"approvalId":"ap1","message":"Ada must approve."}`)
	const next = `nullify tools call 'write_thing' --args '{"title":"it'\''s"}' --approval-id 'ap1' --wait`

	tests := []struct {
		name     string
		args     []string
		stdin    string
		replies  map[string][]reply
		requests []string
		stdout   string
		stderr   string
		want     error
	}{
		{name: "call takes the types from the schema", args: []string{"tools", "call", "find_things", "--arg", "query=1", "--arg", "limit=2", "--arg", "tags=a", "--arg", "tags=b"},
			replies:  map[string][]reply{"GET /tools": catalog, find: {ok(`{"status":"ok","output":"{\"n\":1}"}`)}},
			requests: []string{"GET /tools", find + ` {"arguments":{"limit":2,"query":"1","tags":["a","b"]}}`},
			stdout:   `{"tool":"find_things","status":"ok","output":{"n":1}}` + "\n"},
		{name: "call reads the inputs from stdin", args: []string{"tools", "call", "find_things", "--args-file", "-", "--raw"}, stdin: `{"query":"<a>","big":12345678901234567890}`,
			replies:  map[string][]reply{"GET /tools": catalog, find: {ok(`{"status":"ok","output":"plain"}`)}},
			requests: []string{"GET /tools", find + ` {"arguments":{"big":12345678901234567890,"query":"<a>"}}`},
			stdout:   "plain\n"},
		{name: "a group turns the schema into flags", args: []string{"tickets", "find-things", "--query", "x", "--openOnly", "--limit", "3", "--arg-cursor", "c0"},
			replies:  map[string][]reply{"GET /tools": catalog, find: {ok(`{"status":"ok","output":"text"}`)}},
			requests: []string{"GET /tools", find + ` {"arguments":{"cursor":"c0","limit":3,"openOnly":true,"query":"x"}}`},
			stdout:   `{"tool":"find_things","status":"ok","output":"text"}` + "\n"},
		{name: "a read joins its pages", args: []string{"linear", "find_things", "--query", "x"},
			replies: map[string][]reply{"GET /tools": catalog, find: {ok(`{"status":"ok","output":"[1,","truncated":true,"nextCursor":"c1"}`), ok(`{"status":"ok","output":"2]"}`)}},
			requests: []string{"GET /tools", find + ` {"arguments":{"query":"x"}}`,
				find + ` {"arguments":{"query":"x"},"cursor":"c1"}`},
			stdout: `{"tool":"find_things","status":"ok","output":[1,2]}` + "\n"},
		{name: "max-bytes stops the pages", args: []string{"tickets", "find_things", "--query", "x", "--max-bytes", "1"},
			replies:  map[string][]reply{"GET /tools": catalog, find: {ok(`{"status":"ok","output":"part","truncated":true,"nextCursor":"c1"}`)}},
			requests: []string{"GET /tools", find + ` {"arguments":{"query":"x"}}`},
			stdout:   `{"tool":"find_things","status":"ok","output":"part","truncated":true,"nextCursor":"c1"}` + "\n",
			stderr:   "There is more output. Run the same command with --cursor 'c1'\n"},
		{name: "a failed page keeps the pages before it", args: []string{"tickets", "find_things", "--query", "x"},
			replies: map[string][]reply{"GET /tools": catalog, find: {ok(`{"status":"ok","output":"part","truncated":true,"nextCursor":"c1"}`), {status: 400, body: `{"error":"The cursor is old."}`}}},
			requests: []string{"GET /tools", find + ` {"arguments":{"query":"x"}}`,
				find + ` {"arguments":{"query":"x"},"cursor":"c1"}`},
			stdout: `{"tool":"find_things","status":"ok","output":"part","truncated":true,"nextCursor":"c1"}` + "\n",
			stderr: "There is more output. Run the same command with --cursor 'c1'\n", want: ErrInput},
		{name: "a cut change is not sent again", args: []string{"tickets", "write_thing", "--title", "a"},
			replies:  map[string][]reply{"GET /tools": catalog, write: {ok(`{"status":"ok","output":"part","truncated":true,"nextCursor":"c1"}`)}},
			requests: []string{"GET /tools", write + ` {"arguments":{"title":"a"}}`},
			stdout:   `{"tool":"write_thing","status":"ok","output":"part","truncated":true}` + "\n",
			stderr:   "The output was cut. Do not run a change again to see more of it.\n"},
		{name: "a change does not read on", args: []string{"tickets", "write_thing", "--title", "a", "--cursor", "c1"},
			replies: map[string][]reply{"GET /tools": catalog}, requests: []string{"GET /tools"}, want: ErrInput},
		{name: "a read is tried again", args: []string{"tickets", "find_things", "--query", "x"},
			replies:  map[string][]reply{"GET /tools": catalog, find: {{status: 503}, ok(`{"status":"ok","output":"1"}`)}},
			requests: []string{"GET /tools", find + ` {"arguments":{"query":"x"}}`, find + ` {"arguments":{"query":"x"}}`},
			stdout:   `{"tool":"find_things","status":"ok","output":1}` + "\n"},
		{name: "a read is tried again at most 3 times", args: []string{"tools", "list"},
			replies:  map[string][]reply{"GET /tools": {{status: 502}, {status: 502}, {status: 503}, {status: 503}, ok(catalogJSON)}},
			requests: []string{"GET /tools", "GET /tools", "GET /tools", "GET /tools"}, want: ErrTemporary},
		{name: "a change is never tried again", args: []string{"tickets", "write_thing", "--title", "a"},
			replies:  map[string][]reply{"GET /tools": catalog, write: {{status: 503}, ok(`{"status":"ok"}`)}},
			requests: []string{"GET /tools", write + ` {"arguments":{"title":"a"}}`}, want: ErrUnknownResult},
		{name: "a change with a broken connection is never tried again", args: []string{"tickets", "write_thing", "--title", "a"},
			replies:  map[string][]reply{"GET /tools": catalog},
			requests: []string{"GET /tools", write + ` {"arguments":{"title":"a"}}`}, want: ErrUnknownResult},
		{name: "an approval prints how to go on", args: []string{"tickets", "write_thing", "--title", "it's"},
			replies:  map[string][]reply{"GET /tools": catalog, write: {waiting}},
			requests: []string{"GET /tools", write + ` {"arguments":{"title":"it's"}}`},
			stdout:   `{"tool":"write_thing","status":"approval_required","approvalId":"ap1","message":"Ada must approve.","continue":"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(next) + `"}` + "\n",
			want:     ErrApprovalRequired},
		{name: "wait sends the same call with the approval", args: []string{"tickets", "write_thing", "--title", "it's", "--wait=5s"},
			replies: map[string][]reply{"GET /tools": catalog, write: {waiting, ok(`{"status":"ok","output":"done"}`)}},
			requests: []string{"GET /tools", write + ` {"arguments":{"title":"it's"}}`,
				write + ` {"arguments":{"title":"it's"},"approvalId":"ap1"}`},
			stdout: `{"tool":"write_thing","status":"ok","output":"done"}` + "\n"},
		{name: "an approval that is not given yet", args: []string{"tools", "call", "write_thing", "--args", `{"title":"it's"}`, "--approval-id", "ap1"},
			replies:  map[string][]reply{"GET /tools": catalog, write: {ok(`{"toolName":"write_thing","status":"approval_required","approvalRequired":true,"approvalId":"ap1","message":"Not approved."}`)}},
			requests: []string{"GET /tools", write + ` {"arguments":{"title":"it's"},"approvalId":"ap1"}`},
			stdout:   `{"tool":"write_thing","status":"approval_required","approvalId":"ap1","message":"Not approved.","continue":"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(next) + `"}` + "\n",
			want:     ErrApprovalRequired},
		{name: "a denied approval ends the wait", args: []string{"tickets", "write_thing", "--title", "it's", "--wait=30s"},
			replies: map[string][]reply{"GET /tools": catalog, write: {waiting, {status: 403, body: `{"status":"PERMISSION_DENIED","error":"Ada said no.","context":{"code":"approval_denied"}}`}, ok(`{"status":"ok"}`)}},
			requests: []string{"GET /tools", write + ` {"arguments":{"title":"it's"}}`,
				write + ` {"arguments":{"title":"it's"},"approvalId":"ap1"}`}, want: ErrNotAllowed},
		{name: "a used approval", args: []string{"tools", "call", "write_thing", "--args", `{"title":"a"}`, "--approval-id", "ap1", "--wait=30s"},
			replies:  map[string][]reply{"GET /tools": catalog, write: {{status: 403, body: `{"status":"PERMISSION_DENIED","error":"Already used.","context":{"code":"approval_unusable"}}`}}},
			requests: []string{"GET /tools", write + ` {"arguments":{"title":"a"},"approvalId":"ap1"}`}, want: ErrUnknownResult},
		{name: "a product that was disconnected", args: []string{"tickets", "write_thing", "--title", "a"},
			replies:  map[string][]reply{"GET /tools": catalog, write: {{status: 403, body: `{"status":"PERMISSION_DENIED","error":"Connect it.","context":{"code":"integration_disconnected"}}`}}},
			requests: []string{"GET /tools", write + ` {"arguments":{"title":"a"}}`}, want: ErrNotConnected},
		{name: "a session that ended during a call", args: []string{"tickets", "write_thing", "--title", "a"},
			replies:  map[string][]reply{"GET /tools": catalog, write: {{status: 403, body: `{"status":"PERMISSION_DENIED","error":"It ended.","context":{"code":"session_inactive"}}`}}},
			requests: []string{"GET /tools", write + ` {"arguments":{"title":"a"}}`}, want: ErrNoSession},
		{name: "a refused call", args: []string{"tickets", "write_thing", "--title", "a"},
			replies:  map[string][]reply{"GET /tools": catalog, write: {{status: 403, body: `{"status":"PERMISSION_DENIED","error":"Ask an admin."}`}}},
			requests: []string{"GET /tools", write + ` {"arguments":{"title":"a"}}`}, want: ErrNotAllowed},
		{name: "a session that ended", args: []string{"tools", "list"},
			replies: map[string][]reply{"GET /tools": {{status: 401, body: `{"error":"The session ended."}`}}}, requests: []string{"GET /tools"}, want: ErrNoSession},
		{name: "a tool of a product that is not connected", args: []string{"tools", "call", "find_logs"},
			replies: map[string][]reply{"GET /tools": catalog}, requests: []string{"GET /tools"}, want: ErrNotConnected},
		{name: "a group that is not connected", args: []string{"telemetry", "anything"},
			replies: map[string][]reply{"GET /tools": catalog}, requests: []string{"GET /tools"}, want: ErrNotConnected},
		{name: "a tool without permission", args: []string{"tickets", "delete_thing"},
			replies: map[string][]reply{"GET /tools": catalog}, requests: []string{"GET /tools"}, want: ErrNotAllowed},
		{name: "a tool that does not exist", args: []string{"tools", "call", "nope"},
			replies: map[string][]reply{"GET /tools": catalog}, requests: []string{"GET /tools"}, want: ErrInput},
		{name: "a missing input", args: []string{"tickets", "find_things"},
			replies: map[string][]reply{"GET /tools": catalog}, requests: []string{"GET /tools"}, want: ErrInput},
		{name: "a value of the wrong type", args: []string{"tickets", "find_things", "--query", "x", "--limit", "1.5"},
			replies: map[string][]reply{"GET /tools": catalog}, requests: []string{"GET /tools"}, want: ErrInput},
		{name: "an input that the tool does not have", args: []string{"tools", "call", "find_things", "--arg", "quary=x"},
			replies: map[string][]reply{"GET /tools": catalog}, requests: []string{"GET /tools"}, want: ErrInput},
		{name: "a flag that does not exist", args: []string{"tools", "list", "--nope"}, want: ErrInput},
		{name: "a group lists only its tools, with no schema", args: []string{"slack"},
			replies: map[string][]reply{"GET /tools": catalog}, requests: []string{"GET /tools"},
			stdout: `{"approvals":true,"tools":[{"name":"post_note","description":"Post a note.","category":"messaging","integration":"messaging","readOnly":false,"approvalPolicy":"auto"}],"integrations":[],"unavailable":[]}` + "\n"},
		{name: "api sends a read", args: []string{"api", "get", "/admin/findings?a=1", "--query", "b=2", "--query", "b=3", "--raw"},
			replies:  map[string][]reply{"POST /tools/nullify_api": {{status: 502}, ok(`{"status":"ok","output":"{}"}`)}},
			requests: []string{`POST /tools/nullify_api {"arguments":{"method":"GET","path":"/admin/findings","query":{"a":"1","b":["2","3"]}}}`, `POST /tools/nullify_api {"arguments":{"method":"GET","path":"/admin/findings","query":{"a":"1","b":["2","3"]}}}`},
			stdout:   "{}\n"},
		{name: "api sends a change once", args: []string{"api", "POST", "admin/x", "--body-file", "-"}, stdin: `{"a":1}`,
			replies:  map[string][]reply{"POST /tools/nullify_api": {{status: 502}}},
			requests: []string{`POST /tools/nullify_api {"arguments":{"body":{"a":1},"method":"POST","path":"/admin/x"}}`}, want: ErrUnknownResult},
		{name: "api refuses another host", args: []string{"api", "GET", "https://example.com/admin"}, want: ErrInput},
		{name: "api search", args: []string{"api", "search", "open", "findings", "--method", "get"},
			replies:  map[string][]reply{"POST /tools/nullify_api_search": {ok(`{"status":"ok","output":"[]"}`)}},
			requests: []string{`POST /tools/nullify_api_search {"arguments":{"method":"GET","query":"open findings"}}`},
			stdout:   `{"tool":"nullify_api_search","status":"ok","output":[]}` + "\n"},
		{name: "gh joins the pages of the same path", args: []string{"gh", "api", "repos/o/r/pulls", "-X", "GET", "-f", "state=open", "--paginate"},
			replies: map[string][]reply{
				"GET " + pulls + "?state=open":        {{status: 200, header: map[string]string{"Link": `<https://api.example.com/repositories/9/pulls?state=open&page=2>; rel="next", <https://api.example.com/x?page=9>; rel="last"`}, body: `[{"n":1}]`}},
				"GET " + pulls + "?state=open&page=2": {{status: 200, header: map[string]string{"Link": `<https://api.example.com/x?page=1>; rel="prev"`}, body: `[{"n":2}]`}}},
			requests: []string{"GET " + pulls + "?state=open", "GET " + pulls + "?state=open&page=2"},
			stdout:   `[{"n":1},{"n":2}]` + "\n"},
		{name: "gh says that there are more pages", args: []string{"gh", "api", "repos/o/r/pulls"},
			replies:  map[string][]reply{"GET " + pulls: {{status: 200, header: map[string]string{"Link": `<https://api.example.com/x?page=2>; rel="next"`}, body: `[]`}}},
			requests: []string{"GET " + pulls}, stdout: "[]\n", stderr: "There are more results. Run: nullify gh api 'repos/o/r/pulls?page=2' -X GET\n"},
		{name: "gh reads the next pages of Bitbucket", args: []string{"gh", "api", "repositories/w/r/refs", "--provider", "bitbucket", "--paginate"},
			replies: map[string][]reply{
				"GET /provider/bitbucket/repositories/w/r/refs":        {ok(`{"values":[1],"next":"https://api.example.com/2.0/repositories/w/r/refs?page=2"}`)},
				"GET /provider/bitbucket/repositories/w/r/refs?page=2": {ok(`{"values":[2]}`)}},
			requests: []string{"GET /provider/bitbucket/repositories/w/r/refs", "GET /provider/bitbucket/repositories/w/r/refs?page=2"},
			stdout:   `[{"values":[1],"next":"https://api.example.com/2.0/repositories/w/r/refs?page=2"},{"values":[2]}]` + "\n"},
		{name: "gh reads the next pages of Azure with the token", args: []string{"gh", "api", azure + "refs?api-version=7.1", "--provider", "azure", "--paginate"},
			replies: map[string][]reply{
				"GET /provider/azure/" + azure + "refs?api-version=7.1":                       {{status: 200, header: map[string]string{"X-MS-ContinuationToken": "a b"}, body: `{"value":[1]}`}},
				"GET /provider/azure/" + azure + "refs?api-version=7.1&continuationToken=a+b": {ok(`{"value":[2]}`)}},
			requests: []string{"GET /provider/azure/" + azure + "refs?api-version=7.1", "GET /provider/azure/" + azure + "refs?api-version=7.1&continuationToken=a+b"},
			stdout:   `[{"value":[1]},{"value":[2]}]` + "\n"},
		{name: "gh skips the items of Azure that it has", args: []string{"gh", "api", azure + "pullrequests?$top=2", "--provider", "azure", "--paginate"},
			replies: map[string][]reply{
				"GET /provider/azure/" + azure + "pullrequests?%24top=2":           {ok(`{"value":[1,2]}`)},
				"GET /provider/azure/" + azure + "pullrequests?%24skip=2&%24top=2": {ok(`{"value":[3]}`)}},
			requests: []string{"GET /provider/azure/" + azure + "pullrequests?%24top=2", "GET /provider/azure/" + azure + "pullrequests?%24skip=2&%24top=2"},
			stdout:   `[{"value":[1,2]},{"value":[3]}]` + "\n"},
		{name: "gh names the skip of Azure commits", args: []string{"gh", "api", azure + "commits?searchCriteria.$top=1", "--provider", "azure", "--paginate"},
			replies: map[string][]reply{
				"GET /provider/azure/" + azure + "commits?searchCriteria.%24top=1":                          {ok(`{"value":[1]}`)},
				"GET /provider/azure/" + azure + "commits?searchCriteria.%24skip=1&searchCriteria.%24top=1": {ok(`{"value":[]}`)}},
			requests: []string{"GET /provider/azure/" + azure + "commits?searchCriteria.%24top=1", "GET /provider/azure/" + azure + "commits?searchCriteria.%24skip=1&searchCriteria.%24top=1"},
			stdout:   `[{"value":[1]},{"value":[]}]` + "\n"},
		{name: "gh stops at a denied approval", args: []string{"gh", "api", "repos/o/r/pulls", "--body", `{"a":1}`, "--wait=30s"},
			replies: map[string][]reply{"POST " + pulls: {{status: 403, header: map[string]string{approvalHeader: "ap2"}, body: `{"error":"approval_required","message":"Ada must approve."}`},
				{status: 403, header: map[string]string{approvalHeader: "ap2"}, body: `{"error":"approval_denied","message":"Ada said no."}`}, ok(`{}`)}},
			requests: []string{"POST " + pulls + ` {"a":1}`, "POST " + pulls + ` ap2{"a":1}`},
			stdout:   `{"error":"approval_denied","message":"Ada said no."}` + "\n", want: ErrNotAllowed},
		{name: "gh posts fields with their type", args: []string{"gh", "api", "repos/o/r/pulls", "-f", "title=1", "-F", "draft=true", "-F", "body=@-"}, stdin: "text",
			replies:  map[string][]reply{"POST " + pulls: {{status: 201, body: `{"id":1}`}}},
			requests: []string{"POST " + pulls + ` {"body":"text","draft":true,"title":"1"}`}, stdout: `{"id":1}` + "\n"},
		{name: "gh graphql puts fields into variables", args: []string{"gh", "api", "graphql", "-f", "query=query{a}", "-F", "n=1"},
			replies:  map[string][]reply{"POST /provider/github/graphql": {{status: 502}, ok(`{"data":1}`)}},
			requests: []string{`POST /provider/github/graphql {"query":"query{a}","variables":{"n":1}}`, `POST /provider/github/graphql {"query":"query{a}","variables":{"n":1}}`}, stdout: `{"data":1}` + "\n"},
		{name: "gh waits for an approval", args: []string{"gh", "api", "repos/o/r/pulls", "--body", `{"a":1}`, "--wait=5s"},
			replies: map[string][]reply{"POST " + pulls: {{status: 403, header: map[string]string{approvalHeader: "ap2"}, body: `{"error":"approval_required","message":"Ada must approve."}`},
				{status: 201, body: `{}`}}},
			requests: []string{"POST " + pulls + ` {"a":1}`, "POST " + pulls + ` ap2{"a":1}`}, stdout: "{}\n"},
		{name: "gh prints how to go on after an approval", args: []string{"gh", "api", "projects/1/notes", "--provider", "gitlab", "--body", `{"a":1}`},
			replies:  map[string][]reply{"POST /provider/gitlab/projects/1/notes": {{status: 403, header: map[string]string{approvalHeader: "ap2"}, body: `{"error":"approval_required","message":"Ada must approve."}`}}},
			requests: []string{`POST /provider/gitlab/projects/1/notes {"a":1}`},
			stdout:   `{"status":"approval_required","approvalId":"ap2","message":"Ada must approve.","continue":"nullify gh api 'projects/1/notes' -X POST --provider 'gitlab' --body '{\"a\":1}' --approval-id 'ap2' --wait"}` + "\n", want: ErrApprovalRequired},
		{name: "gh prints the refusal of the provider", args: []string{"gh", "api", "repos/o/r/pulls", "-X", "POST"},
			replies:  map[string][]reply{"POST " + pulls: {{status: 422, body: `{"message":"No head."}`}}},
			requests: []string{"POST " + pulls}, stdout: `{"message":"No head."}` + "\n", want: ErrInput},
		{name: "gh tells a rate limit from a refusal", args: []string{"gh", "api", "repos/o/r/pulls"},
			replies:  map[string][]reply{"GET " + pulls: {{status: 403, header: map[string]string{"X-RateLimit-Remaining": "0"}, body: `slow down`}}},
			requests: []string{"GET " + pulls}, stdout: "slow down\n", want: ErrTemporary},
		{name: "gh path that the gateway refuses", args: []string{"gh", "api", "repos/o/r/pulls"},
			replies:  map[string][]reply{"GET " + pulls: {{status: 403, body: `{"error":"repo_not_allowed","message":"Not in this session."}`}}},
			requests: []string{"GET " + pulls}, stdout: `{"error":"repo_not_allowed","message":"Not in this session."}` + "\n", want: ErrNotAllowed},
		{name: "gh sends no credential", args: []string{"gh", "api", "user", "-H", "Authorization: Bearer x"}, want: ErrInput},
		{name: "push", args: []string{"repo", "push", "--force"}, want: ErrNotAllowed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := &gateway{replies: map[string][]reply{}}
			for key, replies := range tt.replies {
				g.replies[key] = append([]reply(nil), replies...)
			}
			server := httptest.NewUnstartedServer(g)
			server.Config.ErrorLog = log.New(io.Discard, "", 0)
			server.Start()
			defer server.Close()

			stdout, stderr, err := runGuest(t, server.URL, tt.stdin, tt.args...)

			g.mu.Lock()
			defer g.mu.Unlock()
			require.ErrorIs(t, err, tt.want)
			require.Equal(t, tt.requests, g.requests)
			require.Equal(t, tt.stdout, stdout)
			require.Equal(t, tt.stderr, stderr)
		})
	}
}

func TestToolHelpComesFromTheSchema(t *testing.T) {
	g := &gateway{replies: map[string][]reply{"GET /tools": {ok(catalogJSON)}}}
	server := httptest.NewServer(g)
	defer server.Close()

	stdout, _, err := runGuest(t, server.URL, "", "tickets", "find_things", "--help")

	require.ErrorIs(t, err, nil)
	for _, want := range []string{"Find things.", "Access: read.", "--query string", "Search text. [string; required]", "--open-only", "--limit integer", "one of open | done"} {
		require.Contains(t, stdout, want)
	}
}

func TestApplyShowsOnlyGuestCommands(t *testing.T) {
	root := &cobra.Command{Use: "nullify"}
	run := func(*cobra.Command, []string) {}
	root.AddCommand(&cobra.Command{Use: "tools", Short: "old", Run: run}, &cobra.Command{Use: "findings", Run: run}, &cobra.Command{Use: "version", Run: run})
	root.AddCommand(Commands()...)

	Apply(root)

	var shown []string
	for _, cmd := range root.Commands() {
		shown = append(shown, fmt.Sprintf("%s hidden=%t", cmd.Name(), cmd.Hidden))
	}
	require.Equal(t, []string{"api hidden=false", "cloud hidden=false", "findings hidden=true", "gh hidden=false", "github hidden=false", "guide hidden=false",
		"repo hidden=false", "slack hidden=false", "telemetry hidden=false", "tickets hidden=false", "tools hidden=false", "version hidden=false"}, shown)
}

func TestExitCodes(t *testing.T) {
	tests := []struct {
		err  error
		want int
	}{
		{ErrFailed, 1}, {ErrNoSession, 2}, {ErrTemporary, 3}, {ErrInput, 4}, {ErrNotAllowed, 5}, {ErrApprovalRequired, 6}, {ErrNotConnected, 7}, {ErrUnknownResult, 8},
	}
	for _, tt := range tests {
		t.Run(tt.err.Error(), func(t *testing.T) {
			var coded interface{ ExitCode() int }
			require.ErrorAs(t, fmt.Errorf("outer: %w", tt.err), &coded)
			require.Equal(t, tt.want, coded.ExitCode())
			require.Contains(t, AgentInstructions(), fmt.Sprintf("\n- %d ", tt.want))
		})
	}
}

func TestRepositoryAddress(t *testing.T) {
	mux := http.NewServeMux()
	serve := func(pattern, body string) {
		mux.HandleFunc("GET "+pattern, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) })
	}
	serve("/tools", catalogJSON)
	serve("/provider/azure/p/_apis/git/repositories/r", `{"webUrl":"https://dev.azure.com/Acme/p/_git/r"}`)
	serve("/provider/azure/r/_apis/git/repositories/r", `{"webUrl":"https://acme.visualstudio.com/_git/r"}`)
	serve("/provider/azure/My%20Project/_apis/git/repositories/a%20repo", `{"webUrl":"https://dev.azure.com/acme/My%20Project/_git/a%20repo"}`)
	serve("/provider/azure/p/_apis/git/repositories/own", `{"webUrl":"https://tfs.example.com/tfs/Main/p/_git/own"}`)
	serve("/provider/azure/p/_apis/git/repositories/silent", `{}`)
	server := httptest.NewServer(mux)
	defer server.Close()
	tests := []struct {
		address  string
		provider string
		path     string
		want     error
	}{
		{address: "o/r", path: "/git/github/o/r.git"},
		{address: "o/r", provider: "gitlab", path: "/git/gitlab/o/r.git"},
		{address: "https://gitlab.example.com/o/r.git", path: "/git/gitlab/o/r.git"},
		{address: "https://user@bitbucket.org/o/r", path: "/git/bitbucket/o/r.git"},
		{address: "github.com/o/r", path: "/git/github/o/r.git"},
		{address: "git@github.com:o/r.git", path: "/git/github/o/r.git"},
		{address: "ssh://git@github.com/o/r.git", path: "/git/github/o/r.git"},
		{address: "http://127.0.0.1:1/git/gitlab/o/r.git", path: "/git/gitlab/o/r.git"},
		{address: "https://dev.azure.com/acme/p/_git/r", path: "/git/azure/p/r.git"},
		{address: "https://acme@dev.azure.com/acme/p/_git/r?path=/a", path: "/git/azure/p/r.git"},
		{address: "https://dev.azure.com/acme/_git/r", path: "/git/azure/r/r.git"},
		{address: "https://dev.azure.com/acme/My%20Project/_git/a%20repo", path: "/git/azure/My%20Project/a%20repo.git"},
		{address: "https://acme.visualstudio.com/p/_git/r", path: "/git/azure/p/r.git"},
		{address: "https://acme.visualstudio.com/DefaultCollection/p/_git/r", path: "/git/azure/p/r.git"},
		{address: "https://acme.visualstudio.com/_git/r", path: "/git/azure/r/r.git"},
		{address: "git@ssh.dev.azure.com:v3/acme/p/r", path: "/git/azure/p/r.git"},
		{address: "git@ssh.dev.azure.com:v3/acme/My%20Project/a%20repo", path: "/git/azure/My%20Project/a%20repo.git"},
		{address: "https://tfs.example.com/tfs/Main/p/_git/own", path: "/git/azure/p/own.git"},
		{address: "http://127.0.0.1:1/git/azure/My%20Project/a%20repo.git", path: "/git/azure/My%20Project/a%20repo.git"},
		{address: "https://dev.azure.com/other/p/_git/r", want: ErrNotAllowed},
		{address: "git@ssh.dev.azure.com:v3/other/p/r", want: ErrNotAllowed},
		{address: "https://tfs.example.com/tfs/Other/p/_git/own", want: ErrNotAllowed},
		{address: "https://dev.azure.com/acme/p/_git/silent", want: ErrFailed},
		{address: "https://dev.azure.com/acme/p/_git/missing", want: ErrInput},
		{address: "https://dev.azure.com/acme/p/_git/r", provider: "github", want: ErrInput},
		{address: "https://dev.azure.com/acme/p/r", want: ErrInput},
		{address: "r", want: ErrInput},
		{address: "../o/r", want: ErrInput},
	}
	for _, tt := range tests {
		t.Run(tt.address+tt.provider, func(t *testing.T) {
			c := &client{base: server.URL, http: server.Client()}

			got, err := c.repository(t.Context(), tt.address, tt.provider)

			require.ErrorIs(t, err, tt.want)
			require.Contains(t, got.path(), tt.path)
		})
	}
}

func TestCloneAndFetch(t *testing.T) {
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("http_proxy", "http://127.0.0.1:1")
	t.Setenv("no_proxy", "")
	git := func(args ...string) string {
		out, err := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...).CombinedOutput()
		require.ErrorIs(t, err, nil, string(out))
		return strings.TrimSpace(string(out))
	}
	dir := t.TempDir()
	source := filepath.Join(dir, "srv", "git", "github", "o", "r.git")
	git("init", "-q", "-b", "main", source)
	git("-C", source, "commit", "-q", "--allow-empty", "-m", "first")

	backend := &cgi.Handler{Path: git("--exec-path") + "/git-http-backend", Env: []string{"GIT_PROJECT_ROOT=" + filepath.Join(dir, "srv"), "GIT_HTTP_EXPORT_ALL=1"}}
	mux := http.NewServeMux()
	mux.Handle("/git/github/", backend)
	mux.HandleFunc("/git/github/o/private.git/", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error":"repo_not_allowed","message":"Not in this session."}`)
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	clone := filepath.Join(dir, "clone")

	_, stderr, err := runGuest(t, server.URL, "", "repo", "clone", "github.com/o/r", clone, "--depth", "1")
	require.ErrorIs(t, err, nil, stderr)
	git("-C", source, "commit", "-q", "--allow-empty", "-m", "second")

	remotes := []struct{ name, url string }{
		{"the address of the provider", "https://github.com/o/r.git"},
		{"an earlier gateway", "http://127.0.0.1:1/git/github/o/r.git"},
	}
	for _, tt := range remotes {
		t.Run(tt.name, func(t *testing.T) {
			git("-C", clone, "remote", "set-url", "origin", tt.url)
			git("-C", clone, "update-ref", "-d", "refs/remotes/origin/main")

			_, stderr, err := runGuest(t, server.URL, "", "repo", "fetch", "--dir", clone)

			require.ErrorIs(t, err, nil, stderr)
			require.Equal(t, git("-C", source, "rev-parse", "main"), git("-C", clone, "rev-parse", "origin/main"))
			require.Equal(t, tt.url, git("-C", clone, "config", "remote.origin.url"))
		})
	}

	_, _, err = runGuest(t, server.URL, "", "repo", "clone", "github.com/o/private", filepath.Join(dir, "private"))
	require.ErrorIs(t, err, ErrNotAllowed)
	require.ErrorContains(t, err, "Not in this session.")
}
