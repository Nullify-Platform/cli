package agentsession

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/apierror"
)

const (
	getRoute      = "GET /manager/agent-sessions/{id}"
	eventsRoute   = "GET /manager/agent-sessions/{id}/events"
	commandsRoute = "POST /manager/agent-sessions/{id}/commands"
	streamsRoute  = "POST /manager/agent-sessions/{id}/streams"
	listRoute     = "GET /manager/agent-sessions"
)

func TestFollow(t *testing.T) {
	running, completed := ok(t, detail("running")), ok(t, detail("completed"))
	first, second := event("e1", "status", `{}`), event("e2", "status", `{}`)
	down := reply{status: http.StatusBadGateway, body: `{}`}
	tests := []struct {
		name     string
		get      []reply
		events   []reply
		after    string
		once     bool
		want     []string
		wantLast string
		wantErr  error
	}{
		{name: "every page, then the end", get: []reply{completed}, events: []reply{ok(t, events("n", first)), ok(t, events("", second))}, want: []string{"e1", "e2"}, wantLast: "after=e1"},
		{name: "events that come later", get: []reply{running, completed}, events: []reply{ok(t, events("", first)), ok(t, events("", second))}, want: []string{"e1", "e2"}, wantLast: "after=e1"},
		{name: "once stops while the session runs", get: []reply{running}, events: []reply{ok(t, events("", first))}, once: true, want: []string{"e1"}},
		{name: "starts after an event", get: []reply{completed}, events: []reply{ok(t, events("", second))}, after: "e1", want: []string{"e2"}, wantLast: "after=e1"},
		{name: "goes on after a server failure", get: []reply{down, completed}, events: []reply{ok(t, events("", first))}, want: []string{"e1"}},
		{name: "a server that repeats an empty page", get: []reply{running}, events: []reply{ok(t, events("n"))}, wantErr: ErrPaging},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := newServer(t, map[string][]reply{getRoute: tt.get, eventsRoute: tt.events}, nil)
			var got []string

			_, err := srv.session().Follow(t.Context(), tt.after, tt.once, func(step Step) error {
				for _, e := range step.Events {
					got = append(got, e.ID)
				}
				return nil
			})

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
			require.Contains(t, srv.requests[len(srv.requests)-1], tt.wantLast)
		})
	}
}

func TestFollowStopsAtAnErrorThatStays(t *testing.T) {
	full := &fs.PathError{Op: "write", Path: "out", Err: syscall.ENOSPC}
	tests := []struct {
		name      string
		get       []reply
		emit      error
		wantReads int
		wantErr   any
	}{
		{name: "a server that stays down", get: []reply{{status: http.StatusBadGateway, body: `{}`}}, wantReads: 3, wantErr: new(*apierror.APIError)},
		{name: "a session that is not there", get: []reply{{status: http.StatusNotFound, body: `{"code":"not_found","message":"none"}`}}, wantReads: 1, wantErr: new(*apierror.APIError)},
		{name: "an output that is full", get: []reply{ok(t, detail("running"))}, emit: full, wantReads: 1, wantErr: new(*fs.PathError)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := newServer(t, map[string][]reply{getRoute: tt.get, eventsRoute: {ok(t, events("", event("e1", "status", `{}`)))}}, nil)
			_, err := srv.session().Follow(t.Context(), "", false, func(Step) error { return tt.emit })
			require.ErrorAs(t, err, tt.wantErr)
			require.Len(t, srv.sent(getRoute), tt.wantReads)
		})
	}
}

func TestFollowReadsWhenTheLiveConnectionRings(t *testing.T) {
	subscribed := make(chan string, 1)
	srv := newServer(t, map[string][]reply{
		getRoute:    {ok(t, detail("running")), ok(t, detail("completed"))},
		eventsRoute: {ok(t, events(""))},
	}, func(ctx context.Context, conn *websocket.Conn) {
		_, raw, _ := conn.Read(ctx)
		subscribed <- string(raw)
		_ = conn.Write(ctx, websocket.MessageText, []byte(`{"action":"run.event"}`))
		_, _, _ = conn.Read(ctx)
	})
	session := srv.session()
	session.timing.poll = time.Hour

	ended, err := session.Follow(t.Context(), "e1", false, func(Step) error { return nil })

	require.NoError(t, err)
	require.EqualValues(t, "completed", ended.Status)
	require.JSONEq(t, `{"action":"subscribe","runKind":"agent_session","runId":"`+testSession+`","sinceId":"e1"}`, <-subscribed)
}

func TestFollowWaitsAfterAFailureWhileTheConnectionRings(t *testing.T) {
	down := reply{status: http.StatusBadGateway, body: `{}`}
	srv := newServer(t, map[string][]reply{getRoute: {down, down, ok(t, detail("completed"))}, eventsRoute: {ok(t, events(""))}}, func(ctx context.Context, conn *websocket.Conn) {
		for conn.Write(ctx, websocket.MessageText, []byte(`{"action":"run.event"}`)) == nil {
			time.Sleep(time.Millisecond)
		}
	})
	session := srv.session()
	session.timing.retry, session.timing.retryMax = 100*time.Millisecond, time.Second
	started := time.Now()

	_, err := session.Follow(t.Context(), "", false, func(Step) error { return nil })

	require.NoError(t, err)
	require.GreaterOrEqual(t, time.Since(started), 300*time.Millisecond)
}

func TestSendAndWait(t *testing.T) {
	tests := []struct {
		name    string
		kind    string
		status  string
		ack     string
		reads   []reply
		want    bool
		wantErr error
	}{
		{name: "the host acts", kind: agentwire.CommandPause, status: "running", ack: `{"controlId":"CONTROL-ID","status":"applied"}`, want: true},
		{name: "the host refuses", kind: agentwire.CommandPause, status: "running", ack: `{"controlId":"CONTROL-ID","status":"error","detail":"unsupported"}`, wantErr: ErrCommandRefused},
		{name: "the host drops it", kind: agentwire.CommandMessage, status: "running", ack: `{"controlId":"CONTROL-ID","status":"dropped","detail":"expired"}`, wantErr: ErrCommandRefused},
		{name: "an answer to another command", kind: agentwire.CommandPause, status: "running", ack: `{"controlId":"other","status":"applied"}`},
		{name: "a failed read is not a refusal", kind: agentwire.CommandPause, status: "running", ack: `{"controlId":"CONTROL-ID","status":"applied"}`, reads: []reply{{status: http.StatusBadGateway, body: `{}`}}, want: true},
		{name: "a stop of a session that ended", kind: agentwire.CommandCancel, status: "stopped", ack: `{}`, want: true},
		{name: "a stop that has not happened yet", kind: agentwire.CommandCancel, status: "running", ack: `{}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := newServer(t, map[string][]reply{getRoute: {ok(t, detail(tt.status))}, commandsRoute: {ok(t, map[string]any{})}, eventsRoute: append(tt.reads, ok(t, events("", event("e9", eventAck, tt.ack))))}, nil)
			command, err := srv.session().Send(t.Context(), tt.kind, "", "because")
			require.NoError(t, err)
			require.JSONEq(t, `{"controlId":"`+command.ID+`","kind":"`+tt.kind+`","reason":"because"}`, srv.sent(commandsRoute)[0])

			got, err := command.Wait(t.Context())

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestCheckServer(t *testing.T) {
	tests := []struct {
		name    string
		answer  reply
		wantErr string
	}{
		{name: "a server with this contract", answer: reply{status: http.StatusNotFound, body: `{"code":"not_found","message":"The session does not exist."}`}},
		{name: "a server from before this contract", answer: reply{status: http.StatusNotFound, body: `{"code":404,"status":"NotFound","error":"agent session not found"}`}, wantErr: ErrNotSupported.Error()},
		{name: "a server with no agent sessions", answer: reply{status: http.StatusNotFound, body: "404 page not found\n"}, wantErr: ErrNotSupported.Error()},
		{name: "a server that refuses the login", answer: reply{status: http.StatusForbidden, body: `{"code":"forbidden","message":"No access."}`}, wantErr: "No access."},
		{name: "a server that fails", answer: reply{status: http.StatusBadGateway, body: "bad gateway"}, wantErr: "502"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tt.answer.status)
				_, _ = io.WriteString(w, tt.answer.body)
			}))
			t.Cleanup(srv.Close)

			err := CheckServer(t.Context(), &api.Client{BaseURL: srv.URL, HTTPClient: srv.Client()})

			require.Contains(t, fmt.Sprint(err), cmp.Or(tt.wantErr, "<nil>"))
		})
	}
}

func TestList(t *testing.T) {
	page := func(next string, ids ...string) reply {
		out := models.EndpointsListAgentSessionsOutput{NextCursor: optional(next)}
		for _, id := range ids {
			out.Sessions = append(out.Sessions, models.EndpointsAgentSession{ID: id})
		}
		return ok(t, out)
	}
	tests := []struct {
		name     string
		pages    []reply
		limit    int
		want     []string
		wantMore bool
		wantErr  error
	}{
		{name: "every page", pages: []reply{page("n", "a", "b"), page("", "c")}, limit: 9, want: []string{"a", "b", "c"}},
		{name: "an empty page before the last", pages: []reply{page("n"), page("", "c")}, limit: 9, want: []string{"c"}},
		{name: "stops at the limit", pages: []reply{page("n", "a", "b"), page("", "c")}, limit: 2, want: []string{"a", "b"}, wantMore: true},
		{name: "a server from before this contract", pages: []reply{beforeContract}, limit: 9, wantErr: ErrServerVersion},
		{name: "a server that repeats a page", pages: []reply{page("n", "a")}, limit: 9, wantErr: ErrPaging},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := newServer(t, map[string][]reply{listRoute: tt.pages}, nil)

			sessions, more, err := List(t.Context(), srv.client(), api.ListManagerAgentSessionsInput{}, tt.limit)

			var got []string
			for _, session := range sessions {
				got = append(got, session.ID)
			}
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
			require.Equal(t, tt.wantMore, more)
		})
	}
}

func TestStart(t *testing.T) {
	repos := ok(t, map[string]any{"repositories": []map[string]any{{"id": "r1", "owner": "acme", "repository": "api"}, {"id": "r2", "owner": "other", "repository": "api"}, {"id": "r3", "owner": "other", "repository": "web"}}})
	created := ok(t, models.EndpointsAgentSession{ID: testSession})
	const base = `"hostKind":"sandbox","origin":{"kind":"cli"},"controlId":"CONTROL-ID",`
	tests := []struct {
		name    string
		in      StartInput
		create  []reply
		want    string
		tries   int
		wantErr error
	}{
		{name: "defaults", in: StartInput{Repository: "Acme/API", Prompt: " do it "}, create: []reply{created}, tries: 1,
			want: `{` + base + `"repositoryId":"r1","mode":"coding","agentBackend":"nullify","prompt":"do it"}`},
		{name: "everything", in: StartInput{Repository: "other/api", Prompt: "p", Mode: "security", Backend: "codex", Model: "m", Title: "t", Branch: "b", BudgetMicrocredits: 1_500_000, TTLSeconds: 60}, create: []reply{created}, tries: 1,
			want: `{` + base + `"repositoryId":"r2","mode":"security","agentBackend":"codex","prompt":"p","model":"m","title":"t","branch":"b","budgetLimitMicrocredits":1500000,"ttlSeconds":60}`},
		{name: "a name that one owner has", in: StartInput{Repository: "Web", Prompt: "p"}, create: []reply{created}, tries: 1,
			want: `{` + base + `"repositoryId":"r3","mode":"coding","agentBackend":"nullify","prompt":"p"}`},
		{name: "a name that two owners have", in: StartInput{Repository: "api", Prompt: "p"}, wantErr: ErrStart},
		{name: "an unknown repository", in: StartInput{Repository: "acme/web", Prompt: "p"}, wantErr: ErrStart},
		{name: "no repository", in: StartInput{Prompt: "p"}, wantErr: ErrStart},
		{name: "no prompt", in: StartInput{Repository: "acme/api"}, wantErr: ErrStart},
		{name: "an unknown template", in: StartInput{Repository: "acme/api", Template: "nope"}, wantErr: ErrStart},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := newServer(t, map[string][]reply{"GET /admin/repositories": {repos}, "POST /manager/agent-sessions": tt.create}, nil)

			_, err := Start(t.Context(), srv.client(), tt.in)

			require.ErrorIs(t, err, tt.wantErr)
			bodies := srv.sent("POST /manager/agent-sessions")
			require.Len(t, bodies, tt.tries)
			for _, body := range bodies {
				var first struct{ ControlID string }
				require.NoError(t, json.Unmarshal([]byte(bodies[0]), &first))
				require.Len(t, first.ControlID, 26)
				require.JSONEq(t, strings.ReplaceAll(tt.want, controlMark, first.ControlID), body)
			}
		})
	}
}

// flaky fails the first starts with errs and sends the others.
type flaky struct {
	errs []error
}

func (f *flaky) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != http.MethodPost || len(f.errs) == 0 {
		return http.DefaultTransport.RoundTrip(r)
	}
	err := f.errs[0]
	f.errs = f.errs[1:]
	return nil, err
}

func TestStartAfterAFailure(t *testing.T) {
	started := models.EndpointsAgentSession{ID: testSession, Status: "running"}
	created := ok(t, started)
	tests := []struct {
		name     string
		errs     []error
		create   reply
		want     *models.EndpointsAgentSession
		wantSent int
		wantErr  error
	}{
		{name: "no connection to the server at first", errs: []error{&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}}, create: created, want: &started, wantSent: 1},
		{name: "the connection ends before the answer", errs: []error{&net.OpError{Op: "read", Err: syscall.ECONNRESET}}, create: created, wantErr: ErrMayRun},
		{name: "a gateway fails", create: reply{status: http.StatusBadGateway, body: `{}`}, wantSent: 1, wantErr: ErrMayRun},
		{name: "the server fails", create: reply{status: http.StatusInternalServerError, body: `{"code":"internal","message":"failed"}`}, wantSent: 1, wantErr: ErrMayRun},
		{name: "the person stops the command", errs: []error{context.Canceled}, create: created, wantErr: ErrMayRun},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := newServer(t, map[string][]reply{
				"GET /admin/repositories":      {ok(t, map[string]any{"repositories": []map[string]any{{"id": "r1", "owner": "acme", "repository": "api"}}})},
				"POST /manager/agent-sessions": {tt.create},
			}, nil)
			client := &api.Client{BaseURL: srv.URL, HTTPClient: &http.Client{Transport: &flaky{errs: tt.errs}}}
			session, err := Start(t.Context(), client, StartInput{Repository: "acme/api", Prompt: "p"})
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, session)
			require.Len(t, srv.sent("POST /manager/agent-sessions"), tt.wantSent)
		})
	}
}

func TestStartDoesNotRepeatARefusal(t *testing.T) {
	tests := []struct {
		name    string
		refuse  reply
		wantErr string
	}{
		{name: "a start key of another start", refuse: reply{status: http.StatusConflict, body: `{"code":"start_key_reused","message":"used"}`}, wantErr: ErrStartKeyReused.Error()},
		{name: "a server from before this contract", refuse: beforeContract, wantErr: "the session started and the web app shows it, but " + ErrServerVersion.Error()},
		{name: "a limit", refuse: reply{status: http.StatusTooManyRequests, body: `{"code":"user_limit","message":"no budget"}`}, wantErr: "no budget"},
		{name: "a server that offers no sandbox", refuse: reply{status: http.StatusServiceUnavailable, body: `{"code":"not_offered","message":"no sandbox here"}`}, wantErr: "no sandbox here"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := newServer(t, map[string][]reply{
				"GET /admin/repositories":      {ok(t, map[string]any{"repositories": []map[string]any{{"id": "r1", "owner": "acme", "repository": "api"}}})},
				"POST /manager/agent-sessions": {tt.refuse},
			}, nil)
			_, err := Start(t.Context(), srv.client(), StartInput{Repository: "acme/api", Prompt: "p"})
			require.ErrorContains(t, err, tt.wantErr)
			require.NotErrorIs(t, err, ErrMayRun)
			require.Len(t, srv.sent("POST /manager/agent-sessions"), 1)
		})
	}
}
