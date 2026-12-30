package cmd

import (
	"bytes"
	"context"
	"io"
	"maps"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentsession"
	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/tui"
)

const (
	cloudSession  = `{"id":"s1","tenantId":"t","status":"running","agentBackend":"claude-code","hostKind":"sandbox","hostLabel":"Nullify sandbox","repoName":"acme/api","mode":"coding","needsMe":true,"capabilities":["pty"],"viewerCan":["view","publish"],"owner":{"kind":"user","id":"u1","name":"Ada"},"display":{"title":"Fix login","status":"Waiting for you","reason":"a request is open"},"createdAt":"2026-12-24T08:00:00Z","updatedAt":"2026-12-24T08:05:00Z","budgetMicrocredits":5000000,"origin":{"kind":"cli"},"tokenSource":"nullify","ttlSeconds":3600`
	cloudRequest  = `{"id":"q1","title":"Run a command","detailedQuestion":"Allow it?","answerType":"single_choice","toolCall":"{\"tool_name\":\"Bash\",\"input\":{\"command\":\"make deploy\\u001b[2K\"}}","answerSpec":{"options":[{"id":"yes","label":"Allow once","kind":"allow_once"},{"id":"no","label":"Reject","kind":"reject_once"}]}}`
	cloudDetail   = cloudSession + `,"openRequests":[` + cloudRequest + `]}`
	cloudEnded    = `{"id":"s1","status":"completed","updatedAt":"2026-12-24T08:05:00Z","capabilities":[],"viewerCan":["view"],"owner":{},"display":{"title":"Fix login","status":"Completed"},"openRequests":[]}`
	cloudFailed   = `{"id":"s1","status":"failed","updatedAt":"2026-12-24T08:05:00Z","capabilities":[],"viewerCan":["view"],"owner":{},"display":{"title":"Fix login","status":"Failed"},"openRequests":[]}`
	cloudRepos    = `{"repositories":[{"id":"r1","owner":"acme","repository":"api"}]}`
	cloudEvents   = `{"events":[{"id":"e1","type":"session.update","createdAt":"2026-12-24T08:01:00Z","source":{"epoch":"1","seq":1},"data":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"hi\u001b]52;c;ZQ==\u0007"}}}]}`
	sessionsRoute = "/manager/agent-sessions"
	// checkRoute is the read of a session that does not exist.
	checkRoute     = "GET " + sessionsRoute + "/{new}"
	noSuchSession  = `404 {"code":"not_found","message":"The session does not exist."}`
	olderNoSession = `404 {"code":404,"status":"NotFound","error":"agent session not found"}`
)

var newSession = regexp.MustCompile(`/[0-9A-HJKMNP-TV-Z]{26}$`)

// cloudServer answers each route, written as method and path, with one body, and records the bodies it gets. It
// supports this CLI when no route says how it answers the check of the CLI.
type cloudServer struct {
	mu     sync.Mutex
	bodies map[string]string
}

func serveCloud(t *testing.T, routes map[string]string) *cloudServer {
	t.Helper()
	s := &cloudServer{bodies: map[string]string{}}
	answers := map[string]string{checkRoute: noSuchSession}
	maps.Copy(answers, routes)
	respond := func(r *http.Request) (int, string) {
		route := r.Method + " " + newSession.ReplaceAllString(r.URL.Path, "/{new}")
		var body []byte
		if r.Body != nil {
			body, _ = io.ReadAll(r.Body)
		}
		s.mu.Lock()
		s.bodies[route] = string(body)
		s.mu.Unlock()
		answer, ok := answers[route]
		if !ok {
			return http.StatusNotFound, "404 page not found\n"
		}
		code, rest, _ := strings.Cut(answer, " ")
		if status, err := strconv.Atoi(code); err == nil {
			return status, rest
		}
		return http.StatusOK, answer
	}
	serveAPI(t, respond, respond)
	return s
}

func TestAgentSessionCommands(t *testing.T) {
	const one = sessionsRoute + "/s1"
	answerRoute := "POST /manager/action-items/q1/answer"
	tests := []struct {
		name     string
		args     []string
		stdin    string
		routes   map[string]string
		wantExit int
		wantErr  string
		wantOut  []string
		wantNote []string
		wantBody map[string]string
	}{
		{name: "list", args: []string{"list", "--needs-me", "--mine", "--json"}, routes: map[string]string{"GET " + sessionsRoute: `{"sessions":[` + cloudSession + `}]}`}, wantOut: []string{`"sessions"`, `"id": "s1"`}},
		{name: "list with a wrong state", args: []string{"list", "--state", "x"}, wantExit: ExitUsageError, wantErr: "needs-me, running or finished"},
		{name: "templates", args: []string{"templates"}, wantOut: []string{"dep-upgrade", `"defaultBudgetMicrocredits": 4000000`}},
		{name: "list with two states", args: []string{"list", "--needs-me", "--state", "running"}, wantExit: ExitUsageError, wantErr: "not both"},
		{name: "show with no session", args: []string{"show"}, wantExit: ExitUsageError, wantErr: "accepts 1 arg"},
		{name: "an unknown flag", args: []string{"show", "s1", "--nope"}, wantExit: ExitUsageError, wantErr: "unknown flag"},
		{name: "show", args: []string{"show", "s1"}, routes: map[string]string{"GET " + one: cloudDetail}, wantOut: []string{`"openRequests"`, "make deploy"}},

		{name: "start with the prompt on standard input", args: []string{"start", "--repo", "acme/api", "--budget-credits", "1.5"}, stdin: "fix it\n", routes: map[string]string{"GET /admin/repositories": cloudRepos, "POST " + sessionsRoute: cloudSession + "}"},
			wantOut: []string{`"id": "s1"`}, wantBody: map[string]string{"POST " + sessionsRoute: `"budgetMicrocredits":1500000`}},
		{name: "start on a linked server host with cwd, token-source and chrome-profile", args: []string{"start", "--host-id", "host-srv-1", "--cwd", "/srv/work/api", "--agent", "claude-code", "--token-source", "customer", "--chrome-profile", "qa", "--prompt", "check tests", "-o", "table"}, routes: map[string]string{"POST " + sessionsRoute: cloudSession + "}"},
			wantOut: []string{"Started session s1 on host host-srv-1 (/srv/work/api)."}, wantBody: map[string]string{"POST " + sessionsRoute: `"chromeProfile":"qa"`}},
		{name: "start on a linked server host sends hostId, cwd and tokenSource", args: []string{"start", "--host-id", "host-srv-1", "--cwd", "/srv/work/api", "--token-source", "customer", "--prompt", "check tests"}, routes: map[string]string{"POST " + sessionsRoute: cloudSession + "}"},
			wantOut: []string{`"id": "s1"`}, wantBody: map[string]string{"POST " + sessionsRoute: `"cwd":"/srv/work/api","hostId":"host-srv-1","hostKind":"server"`}},
		{name: "start in a sandbox with size, token-source and chrome-profile", args: []string{"start", "--repo", "acme/api", "--size", "large", "--token-source", "nullify", "--chrome-profile", "work", "--prompt", "audit"}, routes: map[string]string{"GET /admin/repositories": cloudRepos, "POST " + sessionsRoute: cloudSession + "}"},
			wantOut: []string{`"id": "s1"`}, wantBody: map[string]string{"POST " + sessionsRoute: `"sizeTier":"large"`}},
		{name: "start with cwd without host-id", args: []string{"start", "--cwd", "/srv/work/api", "--prompt", "p"}, wantExit: ExitUsageError, wantErr: "--cwd requires --host-id"},
		{name: "start with a wrong token-source", args: []string{"start", "--token-source", "other", "--prompt", "p"}, wantExit: ExitUsageError, wantErr: "nullify or customer"},
		{name: "start with a wrong size", args: []string{"start", "--size", "giant", "--prompt", "p"}, wantExit: ExitUsageError, wantErr: "small, medium, large, xlarge"},
		{name: "a template with no task leaves standard input alone", args: []string{"start", "--repo", "acme/api", "--template", "dep-upgrade"}, stdin: "not for the agent", routes: map[string]string{"GET /admin/repositories": cloudRepos, "POST " + sessionsRoute: cloudSession + "}"},
			wantBody: map[string]string{"POST " + sessionsRoute: `verify that the build and test suite pass."`}},
		{name: "a nonnumeric budget", args: []string{"start", "--prompt", "p", "--budget-credits", "NaN"}, wantExit: ExitUsageError, wantErr: "invalid --budget-credits"},
		{name: "a budget of less than a hundredth of a credit", args: []string{"start", "--prompt", "p", "--budget-credits", "0.004"}, wantExit: ExitUsageError, wantErr: "at least 0.01"},
		{name: "a time of less than a second", args: []string{"start", "--prompt", "p", "--ttl", "500ms"}, wantExit: ExitUsageError, wantErr: "at least 1s"},
		{name: "start needs a prompt", args: []string{"start", "--repo", "acme/api"}, wantExit: ExitUsageError, wantErr: "say what the agent must do"},
		{name: "start in an unknown repository", args: []string{"start", "--repo", "acme/web", "--prompt", "p"}, routes: map[string]string{"GET /admin/repositories": cloudRepos}, wantExit: ExitUsageError, wantErr: `no repository "acme/web"`},
		{name: "start with a wrong mode", args: []string{"start", "--mode", "x"}, wantExit: ExitUsageError, wantErr: "coding or security"},
		{name: "start over a limit gives the reason of the server", args: []string{"start", "--repo", "acme/api", "--prompt", "p"}, routes: map[string]string{"GET /admin/repositories": cloudRepos, "POST " + sessionsRoute: `429 {"code":"user_limit","message":"Your limit is used.","retryAt":"2026-12-25T00:00:00Z"}`},
			wantExit: ExitFindings, wantErr: "Your limit is used. Try again after 2026-12-25T00:00:00Z."},
		{name: "start with a lost answer", args: []string{"start", "--repo", "acme/api", "--prompt", "p"}, routes: map[string]string{"GET /admin/repositories": cloudRepos, "POST " + sessionsRoute: `502 {}`}, wantExit: ExitNetworkError, wantErr: "the session may be running"},
		{name: "start with an answer that is cut", args: []string{"start", "--repo", "acme/api", "--prompt", "p"}, routes: map[string]string{"GET /admin/repositories": cloudRepos, "POST " + sessionsRoute: `{"id":"s1"`}, wantExit: ExitNetworkError, wantErr: "the session may be running"},
		{name: "start on a server from before this contract", args: []string{"start", "--repo", "acme/api", "--prompt", "p"}, routes: map[string]string{"GET /admin/repositories": cloudRepos, "POST " + sessionsRoute: `{"id":"s1","viewerCan":{"drive":true}}`}, wantExit: ExitNetworkError, wantErr: "the session started"},
		{name: "start and wait", args: []string{"start", "--repo", "acme/api", "--prompt", "p", "--wait"}, routes: map[string]string{"GET /admin/repositories": cloudRepos, "POST " + sessionsRoute: cloudSession + "}", "GET " + one: cloudEnded, "GET " + one + "/events": cloudEvents},
			wantOut: []string{`"status": "completed"`}},
		{name: "start and wait for a session that fails", args: []string{"start", "--repo", "acme/api", "--prompt", "p", "--wait"}, routes: map[string]string{"GET /admin/repositories": cloudRepos, "POST " + sessionsRoute: cloudSession + "}", "GET " + one: cloudFailed, "GET " + one + "/events": cloudEvents},
			wantExit: ExitFindings, wantErr: "ended without completing", wantOut: []string{`"status": "failed"`}},
		{name: "start and wait too long", args: []string{"start", "--repo", "acme/api", "--prompt", "p", "--wait", "--timeout", "200ms"}, routes: map[string]string{"GET /admin/repositories": cloudRepos, "POST " + sessionsRoute: cloudSession + "}", "GET " + one: cloudDetail, "GET " + one + "/events": cloudEvents},
			wantExit: ExitNetworkError, wantErr: "it goes on", wantNote: []string{"nullify agent answer s1 q1"}},

		{name: "follow", args: []string{"follow", "s1"}, routes: map[string]string{"GET " + one: cloudEnded, "GET " + one + "/events": cloudEvents}, wantOut: []string{"agent> hi\n", "status> Completed\n"}},
		{name: "follow in JSON", args: []string{"follow", "s1", "--once", "--json"}, routes: map[string]string{"GET " + one: cloudDetail, "GET " + one + "/events": cloudEvents}, wantOut: []string{`{"createdAt":"2026-12-24T08:01:00Z","data":{`, `\u001b]52`}},

		{name: "answer needs a request id in a script", args: []string{"answer", "s1", "--approve"}, wantExit: ExitUsageError, wantErr: "name the request id"},
		{name: "answer needs a decision in a script", args: []string{"answer", "s1", "q1"}, wantExit: ExitUsageError, wantErr: "pass --approve"},
		{name: "answer takes one decision", args: []string{"answer", "s1", "q1", "--approve", "--deny"}, wantExit: ExitUsageError, wantErr: "only one of --approve, --deny"},
		{name: "approve shows the whole request", args: []string{"answer", "s1", "q1", "--approve"}, routes: map[string]string{"GET " + one: cloudDetail, answerRoute: `{}`},
			wantOut: []string{`"answered": true`}, wantNote: []string{"Tool:     Bash\n", `make deploy\u001b[2K`, "Allow it?"}, wantBody: map[string]string{answerRoute: `"optionId":"yes"`}},
		{name: "deny with a reason", args: []string{"answer", "s1", "q1", "--deny", "--reason", "no"}, routes: map[string]string{"GET " + one: cloudDetail, answerRoute: `{}`}, wantBody: map[string]string{answerRoute: `"optionId":"no","reason":"no"`}},
		{name: "answer a request that is gone", args: []string{"answer", "s1", "q9", "--approve"}, routes: map[string]string{"GET " + one: cloudDetail}, wantExit: ExitFindings, wantErr: "no such open request"},

		{name: "stop needs yes in a script", args: []string{"stop", "s1"}, wantExit: ExitUsageError, wantErr: "--yes"},
		{name: "delete needs yes in a script", args: []string{"delete", "s1"}, wantExit: ExitUsageError, wantErr: "--yes"},
		{name: "delete", args: []string{"delete", "s1", "--yes"}, routes: map[string]string{"DELETE " + one: `{}`}, wantBody: map[string]string{"DELETE " + one: ""}},
		{name: "attach needs a terminal", args: []string{"attach", "s1"}, wantExit: ExitUsageError, wantErr: "needs a terminal"},
		{name: "diff", args: []string{"diff", "s1"}, routes: map[string]string{"GET " + one + "/diff": `{"patch":"+a\u001b[2K"}`}, wantOut: []string{"+a\x1b[2K\n"}},
		{name: "diff without a report", args: []string{"diff", "s1"}, routes: map[string]string{"GET " + one + "/diff": `{"patch":""}`}, wantNote: []string{"No diff was reported. For linked sessions, check the working folder on the linked machine.\n"}},
		{name: "diff with a summary", args: []string{"diff", "s1"}, routes: map[string]string{"GET " + one + "/diff": `{"patch":"","summary":"2 files changed"}`}, wantNote: []string{"2 files changed\n"}},
		{name: "diff as a table is the patch", args: []string{"diff", "s1", "-o", "table"}, routes: map[string]string{"GET " + one + "/diff": `{"patch":"+a"}`}, wantOut: []string{"+a\n"}},
		{name: "publish opens a draft with the title of the session", args: []string{"publish", "s1"}, routes: map[string]string{"GET " + one: cloudDetail, "POST " + one + "/publish-pr": `{"prNumber":7,"prUrl":"https://github.com/acme/api/pull/7"}`},
			wantOut: []string{`"prNumber": 7`}, wantBody: map[string]string{"POST " + one + "/publish-pr": `"draft":true,"title":"Fix login"`}},
		{name: "publish a session that cannot be", args: []string{"publish", "s1"}, routes: map[string]string{"GET " + one: cloudEnded}, wantExit: ExitFindings, wantErr: "cannot be published now"},
		{name: "open prints the link", args: []string{"open", "s1", "--url"}, wantOut: []string{"/operator/agents/s1\n"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			useCIEnv(t)
			srv := serveCloud(t, tt.routes)
			var out, note bytes.Buffer
			root := newAgentCmd()
			attachOutputFlag(root)
			root.SilenceUsage, root.SilenceErrors = true, true
			root.SetArgs(tt.args)
			root.SetIn(strings.NewReader(tt.stdin))
			root.SetOut(&out)
			root.SetErr(&note)

			err := root.ExecuteContext(t.Context())

			require.Equal(t, tt.wantExit, ExitCodeForError(err), "%v", err)
			require.Contains(t, errorText(err), tt.wantErr)
			require.NotContains(t, errorText(err), "404")
			require.NotContains(t, errorText(err)+note.String(), "synthetic")
			require.NotContains(t, note.String(), "\x1b")
			for _, text := range tt.wantOut {
				require.Contains(t, out.String(), text)
			}
			for _, text := range tt.wantNote {
				require.Contains(t, note.String(), text)
			}
			for route, text := range tt.wantBody {
				require.Contains(t, srv.bodies, route)
				require.Contains(t, srv.bodies[route], text)
			}
		})
	}
}

func TestAgentCommandsChangeNothingOnAnOlderServer(t *testing.T) {
	const one = sessionsRoute + "/s1"
	older := `{"id":"s1","sessions":[{"id":"s1","viewerCan":{"drive":true}}],"status":"running","viewerCan":{"drive":true}}`
	servers := map[string]map[string]string{
		"without agent sessions": {checkRoute: "404 404 page not found\n"},
		"with the first agent sessions": {
			checkRoute: olderNoSession, "GET /admin/repositories": cloudRepos, "GET " + sessionsRoute: older, "GET " + one: older, "GET " + one + "/diff": `{"patch":"+a"}`,
			"POST " + sessionsRoute: older, "POST " + one + "/commands": `{}`, "POST " + one + "/publish-pr": `{}`, "DELETE " + one: `{}`,
		},
	}
	commands := [][]string{
		{"list"}, {"list", "--json"}, {"start", "--repo", "acme/api", "--prompt", "p"}, {"start", "--repo", "acme/api", "--prompt", "p", "--wait"},
		{"show", "s1"}, {"follow", "s1"}, {"send", "s1", "go"}, {"answer", "s1", "q1", "--approve"}, {"pause", "s1"}, {"resume", "s1"},
		{"stop", "s1", "--yes"}, {"diff", "s1"}, {"publish", "s1"}, {"open", "s1", "--url"}, {"delete", "s1", "--yes"},
	}
	for name, routes := range servers {
		for _, args := range commands {
			t.Run(name+"/"+strings.Join(args, " "), func(t *testing.T) {
				useCIEnv(t)
				srv := serveCloud(t, routes)
				var out bytes.Buffer
				root := newAgentCmd()
				attachOutputFlag(root)
				root.SilenceUsage, root.SilenceErrors = true, true
				root.SetArgs(args)
				root.SetIn(strings.NewReader(""))
				root.SetOut(&out)
				root.SetErr(io.Discard)

				err := root.ExecuteContext(t.Context())

				require.EqualError(t, err, "this Nullify server does not support cloud agents yet; it needs an update")
				require.Equal(t, ExitFindings, ExitCodeForError(err))
				require.Empty(t, out.String())
				require.Contains(t, srv.bodies, checkRoute)
				require.NotContains(t, srv.bodies, "POST "+sessionsRoute)
				require.NotContains(t, srv.bodies, "POST "+one+"/commands")
				require.NotContains(t, srv.bodies, "POST "+one+"/publish-pr")
				require.NotContains(t, srv.bodies, "DELETE "+one)
			})
		}
	}
}

func TestSandboxNamesItsReplacement(t *testing.T) {
	for _, args := range [][]string{{}, {"list"}, {"create", "--repo", "acme/api", "--prompt", "p"}, {"--json"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			cmd := newSandboxCmd()
			cmd.SilenceUsage, cmd.SilenceErrors = true, true
			cmd.SetArgs(args)

			err := cmd.ExecuteContext(t.Context())

			require.ErrorContains(t, err, "'nullify sandbox' is now 'nullify agent'")
			require.Equal(t, ExitUsageError, ExitCodeForError(err))
		})
	}
}

func TestChatCloudAgents(t *testing.T) {
	const one = sessionsRoute + "/s1"
	routes := map[string]string{
		"GET " + sessionsRoute: `{"sessions":[` + cloudSession + `}]}`, "GET " + one: cloudDetail, "GET " + one + "/events": cloudEvents,
		"GET " + one + "/diff": `{"patch":"+a"}`, "POST " + one + "/commands": `{}`, "POST /manager/action-items/q1/answer": `{}`,
	}
	srv := serveCloud(t, routes)
	client := api.NewClient("acme.nullify.ai", "synthetic", map[string]string{})
	fleet := chatFleetProviderWithHosts(nil, nil, client)

	agents, err := fleet.List(t.Context())
	require.NoError(t, err)
	require.Len(t, agents, 1)
	require.Equal(t, "sandbox:s1", agents[0].ID)
	require.Equal(t, "Fix login", agents[0].Name)
	require.Equal(t, tui.FleetStatusNeedsApproval, agents[0].Status)
	require.Contains(t, agents[0].PendingApproval.Request, `make deploy\u001b[2K`)
	require.Equal(t, "nullify agent answer s1 q1", agents[0].PendingApproval.AnswerCommand)

	stale := *agents[0].PendingApproval
	stale.Digest = "of the request before"
	require.ErrorIs(t, fleet.Approve(t.Context(), "sandbox:s1", stale), agentsession.ErrRequestChanged)
	require.NotContains(t, srv.bodies, "POST /manager/action-items/q1/answer")

	attached, err := fleet.Attach(t.Context(), "sandbox:s1")
	require.NoError(t, err)
	require.Equal(t, "agent> hi\nstatus> Waiting for you: a request is open\n", attached.Output)
	diff, err := fleet.Diff(t.Context(), "sandbox:s1")
	require.NoError(t, err)
	require.Equal(t, "+a", diff)

	tests := []struct {
		name  string
		run   func() error
		route string
		want  string
	}{
		{name: "approve", run: func() error { return fleet.Approve(t.Context(), "sandbox:s1", *agents[0].PendingApproval) }, route: "POST /manager/action-items/q1/answer", want: `"optionId":"yes"`},
		{name: "deny", run: func() error { return fleet.Deny(t.Context(), "sandbox:s1", *agents[0].PendingApproval) }, route: "POST /manager/action-items/q1/answer", want: `"optionId":"no"`},
		{name: "steer", run: func() error { return fleet.Steer(t.Context(), "sandbox:s1", "go") }, route: "POST " + one + "/commands", want: `"kind":"message","text":"go"`},
		{name: "pause", run: func() error { return fleet.Pause(t.Context(), "sandbox:s1") }, route: "POST " + one + "/commands", want: `"kind":"pause"`},
		{name: "resume", run: func() error { return fleet.Resume(t.Context(), "sandbox:s1") }, route: "POST " + one + "/commands", want: `"kind":"resume"`},
		{name: "stop", run: func() error { return fleet.Stop(t.Context(), "sandbox:s1") }, route: "POST " + one + "/commands", want: `"kind":"cancel"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.NoError(t, tt.run())
			require.Contains(t, srv.bodies[tt.route], tt.want)
		})
	}
}

func TestChatSandboxCommand(t *testing.T) {
	const one = sessionsRoute + "/s1"
	routes := map[string]string{
		"GET /admin/repositories": cloudRepos, "GET " + sessionsRoute: `{"sessions":[` + cloudSession + `}]}`, "POST " + sessionsRoute: cloudSession + "}",
		"GET " + one + "/diff": `{"patch":"diff --git a/a.go b/a.go\n+good\n"}`, "POST " + one + "/publish-pr": `{"prNumber":7,"prUrl":"https://github.com/acme/api/pull/7"}`,
	}
	tests := []struct {
		name     string
		args     string
		persona  auth.PersonaMode
		routes   map[string]string
		want     string
		wantBody string
		wantErr  string
	}{
		{name: "list", routes: routes, want: "s1  Waiting for you  claude-code  acme/api"},
		{name: "list on an old server", args: "list", routes: map[string]string{checkRoute: olderNoSession}, wantErr: "does not support cloud agents yet"},
		{name: "new on an old server", args: "new --repo acme/api fix it", routes: map[string]string{checkRoute: olderNoSession}, wantErr: "does not support cloud agents yet"},
		{name: "new", args: "new --repo acme/api --agent codex fix it", persona: auth.ModeDev, routes: routes, want: "Started session s1 on acme/api", wantBody: `"mode":"coding"`},
		{name: "new for a security person", args: "new --repo=acme/api audit it", persona: auth.ModeSec, routes: routes, want: "Started session s1", wantBody: `"mode":"security"`},
		{name: "a template sets the mode", args: "new -r acme/api -t security-audit", persona: auth.ModeDev, routes: routes, want: "Started session s1", wantBody: `"mode":"security"`},
		{name: "new without a prompt", args: "new --repo acme/api", routes: routes, wantErr: "say what the agent must do"},
		{name: "an unknown flag", args: "new --bad x", routes: routes, wantErr: "unknown flag --bad"},
		{name: "a flag without a value", args: "new --repo", routes: routes, wantErr: "missing value for --repo"},
		{name: "diff", args: "diff s1", routes: routes, want: "+good"},
		{name: "pr", args: "pr s1 fix: it", routes: routes, want: "Opened draft pull request #7"},
		{name: "pr without a title", args: "pr s1", routes: routes, wantErr: "usage: /sandbox pr"},
		{name: "an unknown subcommand", args: "nope", routes: routes, wantErr: `unknown subcommand "nope"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := serveCloud(t, tt.routes)
			client := api.NewClient("acme.nullify.ai", "synthetic", map[string]string{})
			cmd := chatSandboxCommand(func(context.Context) (*api.Client, error) { return client, nil }, t.TempDir(), func() auth.PersonaMode { return tt.persona })

			got, err := cmd.Run(t.Context(), tt.args)

			require.Contains(t, errorText(err), tt.wantErr)
			require.Equal(t, tt.wantErr != "", err != nil)
			require.Contains(t, got.Text, tt.want)
			require.Contains(t, srv.bodies["POST "+sessionsRoute], tt.wantBody)
		})
	}
}
