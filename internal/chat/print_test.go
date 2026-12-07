package chat

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type resultServer struct {
	*httptest.Server
	status map[string]int

	mu    sync.Mutex
	posts []string
}

func newResultServer(t *testing.T, status map[string]int) *resultServer {
	t.Helper()
	s := &resultServer{status: status}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		callID := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		s.mu.Lock()
		s.posts = append(s.posts, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery+" "+string(body))
		s.mu.Unlock()
		w.WriteHeader(max(s.status[callID], http.StatusOK))
		_, _ = w.Write([]byte(`{"accepted":true}`))
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *resultServer) rest() *REST {
	return &REST{
		BaseURL:    s.URL,
		HTTPClient: s.Client(),
		Query:      map[string]string{QueryGitHub: "42"},
		RetryDelay: time.Millisecond,
		Retries:    3,
	}
}

func turnAttempt(sendReply wsReply) wsAttempt {
	return wsAttempt{replies: map[string]wsReply{"subscribe": {frames: []string{ack}}, "sendMessage": sendReply}}
}

func localCall(requestID, callID, tool string) string {
	return frame("chat.localToolCall", `{"requestId":"`+requestID+`","status":"In Progress","message":"","callId":"`+callID+
		`","toolName":"`+tool+`","input":{"path":"main.go"},"deadline":"2026-12-06T10:05:00Z"}`)
}

var finished = frame("chat.response", `{"requestId":"r1","status":"Finished","message":"Done: main.go has 3 lines."}`)

func TestRunTurn(t *testing.T) {
	readOK := LocalToolOutcome{Outcome: OutcomeOK, Output: "package main", Summary: "Read 3 lines", Ran: true}
	tests := []struct {
		name         string
		attempts     []wsAttempt
		restStatus   map[string]int
		outcome      LocalToolOutcome
		wantHandled  []string
		wantPosts    []string
		wantProgress []string
		wantStatus   string
		wantTools    []TurnToolCall
		wantErr      error
	}{
		{
			name:        "local call runs and its result is posted",
			attempts:    []wsAttempt{turnAttempt(wsReply{frames: []string{localCall("r1", "c1", "read"), finished}})},
			outcome:     readOK,
			wantHandled: []string{"c1"},
			wantPosts: []string{
				`POST /manager/chat/sessions/01JCHAT/local-tool-calls/c1?githubOwnerId=42 {"requestId":"r1","outcome":"ok","output":"package main"}`,
			},
			wantProgress: []string{"Read 3 lines"},
			wantStatus:   StatusFinished,
			wantTools:    []TurnToolCall{{Name: "read", Local: true, Success: true, Summary: "Read 3 lines"}},
		},
		{
			name:        "denied call posts the refusal",
			attempts:    []wsAttempt{turnAttempt(wsReply{frames: []string{localCall("r1", "c1", "read"), finished}})},
			outcome:     LocalToolOutcome{Outcome: OutcomeDenied, Output: "This needs approval.", Summary: "Needs approval"},
			wantHandled: []string{"c1"},
			wantPosts: []string{
				`POST /manager/chat/sessions/01JCHAT/local-tool-calls/c1?githubOwnerId=42 {"requestId":"r1","outcome":"denied","output":"This needs approval."}`,
			},
			wantProgress: []string{"Needs approval"},
			wantStatus:   StatusFinished,
			wantTools:    []TurnToolCall{{Name: "read", Local: true, Summary: "Needs approval"}},
		},
		{
			name:        "404 after the call ran is shown",
			attempts:    []wsAttempt{turnAttempt(wsReply{frames: []string{localCall("r1", "c1", "read"), finished}})},
			restStatus:  map[string]int{"c1": http.StatusNotFound},
			outcome:     readOK,
			wantHandled: []string{"c1"},
			wantPosts: []string{
				`POST /manager/chat/sessions/01JCHAT/local-tool-calls/c1?githubOwnerId=42 {"requestId":"r1","outcome":"ok","output":"package main"}`,
			},
			wantProgress: []string{"Read 3 lines", NotAwaitedNotice},
			wantStatus:   StatusFinished,
			wantTools:    []TurnToolCall{{Name: "read", Local: true, Success: true, Summary: "Read 3 lines"}},
		},
		{
			name:        "404 after an invalid call is quiet",
			attempts:    []wsAttempt{turnAttempt(wsReply{frames: []string{localCall("r1", "c1", "read"), finished}})},
			restStatus:  map[string]int{"c1": http.StatusNotFound},
			outcome:     LocalToolOutcome{Outcome: OutcomeError, Output: "local_read: invalid input", Summary: "local_read: invalid input"},
			wantHandled: []string{"c1"},
			wantPosts: []string{
				`POST /manager/chat/sessions/01JCHAT/local-tool-calls/c1?githubOwnerId=42 {"requestId":"r1","outcome":"error","output":"local_read: invalid input"}`,
			},
			wantProgress: []string{"local_read: invalid input"},
			wantStatus:   StatusFinished,
			wantTools:    []TurnToolCall{{Name: "read", Local: true, Summary: "local_read: invalid input"}},
		},
		{
			name:        "409 is quiet",
			attempts:    []wsAttempt{turnAttempt(wsReply{frames: []string{localCall("r1", "c1", "read"), finished}})},
			restStatus:  map[string]int{"c1": http.StatusConflict},
			outcome:     readOK,
			wantHandled: []string{"c1"},
			wantPosts: []string{
				`POST /manager/chat/sessions/01JCHAT/local-tool-calls/c1?githubOwnerId=42 {"requestId":"r1","outcome":"ok","output":"package main"}`,
			},
			wantProgress: []string{"Read 3 lines"},
			wantStatus:   StatusFinished,
			wantTools:    []TurnToolCall{{Name: "read", Local: true, Success: true, Summary: "Read 3 lines"}},
		},
		{
			name: "calls of other turns and undeclared tools never run",
			attempts: []wsAttempt{turnAttempt(wsReply{frames: []string{
				localCall("r-browser", "c9", "read"),
				localCall("r1", "c2", "shell"),
				finished,
			}})},
			outcome: readOK,
			wantPosts: []string{
				`POST /manager/chat/sessions/01JCHAT/local-tool-calls/c2?githubOwnerId=42 {"requestId":"r1","outcome":"error","output":"The tool \"shell\" was not offered in this turn."}`,
			},
			wantStatus: StatusFinished,
			wantTools:  []TurnToolCall{},
		},
		{
			name: "a dropped connection stops the turn",
			attempts: []wsAttempt{
				turnAttempt(wsReply{drop: true}),
				{replies: map[string]wsReply{"subscribe": {frames: []string{ack}}}},
			},
			outcome:      readOK,
			wantProgress: []string{"Reconnecting to Nullify (1/6)…"},
			wantTools:    []TurnToolCall{},
			wantErr:      ErrConnectionDropped,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ws := newWSServer(t, tt.attempts...)
			results := newResultServer(t, tt.restStatus)
			sess, err := Open(context.Background(), ws.config(testTokens))
			require.NoError(t, err)
			defer sess.Close()

			var handled, progress []string
			got, err := RunTurn(context.Background(), sess, results.rest(), Turn{
				ChatID: testChatID,
				Message: Message{
					RequestID:  "r1",
					Text:       "read main.go",
					LocalTools: []LocalToolDeclaration{{Name: "read", Description: "Read a file.", InputSchema: json.RawMessage(`{"type":"object"}`)}},
				},
				Handle: func(_ context.Context, call LocalToolCallFrame) LocalToolOutcome {
					handled = append(handled, call.CallID)
					return tt.outcome
				},
				Progress:   func(line string) { progress = append(progress, line) },
				Now:        func() time.Time { return time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC) },
				CancelWait: time.Second,
			})

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantStatus, got.Status)
			require.Equal(t, tt.wantTools, got.ToolCalls)
			require.Equal(t, tt.wantHandled, handled)
			require.Equal(t, tt.wantPosts, results.posts)
			require.Equal(t, tt.wantProgress, progress)
		})
	}
}

func TestSubmitResultRetries(t *testing.T) {
	tests := []struct {
		name      string
		status    int
		wantPosts int
		wantErr   error
	}{
		{name: "accepted", status: http.StatusOK, wantPosts: 1},
		{name: "not awaited", status: http.StatusNotFound, wantPosts: 1, wantErr: ErrCallNotAwaited},
		{name: "already answered", status: http.StatusConflict, wantPosts: 1, wantErr: ErrCallAnswered},
		{name: "server error is retried three times", status: http.StatusBadGateway, wantPosts: 4, wantErr: ErrResultNotSent},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			results := newResultServer(t, map[string]int{"c1": tt.status})

			err := results.rest().SubmitResult(context.Background(), testChatID, "c1", LocalToolResult{RequestID: "r1", Outcome: OutcomeOK})

			require.ErrorIs(t, err, tt.wantErr)
			require.Len(t, results.posts, tt.wantPosts)
		})
	}
}

func TestEnsureGeneral(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		want    General
		wantErr error
	}{
		{name: "server runs local tools", body: `{"chatId":"01JCHAT","localTools":true}`, want: General{ChatID: "01JCHAT", LocalTools: true}},
		{name: "older server", body: `{"chatId":"01JCHAT"}`, want: General{ChatID: "01JCHAT"}},
		{name: "no chat id", body: `{}`, wantErr: ErrUnexpectedResponse},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				require.Equal(t, http.MethodPut, r.Method)
				require.Equal(t, "/manager/chat/general?githubOwnerId=42", r.URL.RequestURI())
				_, _ = w.Write([]byte(tt.body))
			}))
			defer srv.Close()
			rest := &REST{BaseURL: srv.URL, HTTPClient: srv.Client(), Query: map[string]string{QueryGitHub: "42"}}

			got, err := rest.EnsureGeneral(context.Background())

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}
