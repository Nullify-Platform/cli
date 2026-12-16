package chat

import (
	"context"
	"encoding/json"
	"fmt"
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
		status := max(s.status[callID], http.StatusOK)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(map[bool]string{true: "refused\x1b]0;PWNED\x07\nnow", false: `{"accepted":true}`}[status >= 400]))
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
	return localCallDue(requestID, callID, tool, "2026-12-06T10:05:00Z")
}

func localCallDue(requestID, callID, tool, deadline string) string {
	return frame("chat.localToolCall", `{"requestId":"`+requestID+`","status":"In Progress","message":"","callId":"`+callID+
		`","toolName":"`+tool+`","input":{"path":"main.go"},"deadline":"`+deadline+`"}`)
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
			name:       "a call with too little time left does not run and posts an error",
			attempts:   []wsAttempt{turnAttempt(wsReply{frames: []string{localCallDue("r1", "c1", "read", "2026-12-06T10:00:10Z"), finished}})},
			outcome:    readOK,
			wantStatus: StatusFinished,
			wantPosts: []string{
				`POST /manager/chat/sessions/01JCHAT/local-tool-calls/c1?githubOwnerId=42 {"requestId":"r1","outcome":"error",` +
					`"output":"The action did not run on the user's computer: too little time was left before its deadline."}`,
			},
			wantProgress: []string{"Not run: " + ErrCallTooLate.Error()},
			wantTools:    []TurnToolCall{{Name: "read", Local: true, Summary: "Not run: " + ErrCallTooLate.Error()}},
		},
		{
			name:       "a call past its deadline does not run and a refused error result is quiet",
			attempts:   []wsAttempt{turnAttempt(wsReply{frames: []string{localCallDue("r1", "c1", "read", "2026-12-06T09:59:00Z"), finished}})},
			restStatus: map[string]int{"c1": http.StatusNotFound},
			outcome:    readOK,
			wantStatus: StatusFinished,
			wantPosts: []string{
				`POST /manager/chat/sessions/01JCHAT/local-tool-calls/c1?githubOwnerId=42 {"requestId":"r1","outcome":"error",` +
					`"output":"The action did not run on the user's computer: too little time was left before its deadline."}`,
			},
			wantProgress: []string{"Not run: " + ErrCallExpired.Error()},
			wantTools:    []TurnToolCall{{Name: "read", Local: true, Summary: "Not run: " + ErrCallExpired.Error()}},
		},
		{
			name:        "server text in a refused result is shown on one safe line",
			attempts:    []wsAttempt{turnAttempt(wsReply{frames: []string{localCall("r1", "c1", "read"), finished}})},
			restStatus:  map[string]int{"c1": http.StatusBadRequest},
			outcome:     readOK,
			wantHandled: []string{"c1"},
			wantPosts: []string{
				`POST /manager/chat/sessions/01JCHAT/local-tool-calls/c1?githubOwnerId=42 {"requestId":"r1","outcome":"ok","output":"package main"}`,
			},
			wantProgress: []string{"Read 3 lines", "✗ Could not send the result to Nullify: API error 400 on /manager/chat/sessions/01JCHAT/local-tool-calls/c1: refused now"},
			wantStatus:   StatusFinished,
			wantTools:    []TurnToolCall{{Name: "read", Local: true, Success: true, Summary: "Read 3 lines"}},
		},
		{
			name:       "an error frame with no request id ends the turn as a server failure",
			attempts:   []wsAttempt{turnAttempt(wsReply{frames: []string{frame("chat.error", `{"status":"Errored","message":"Nullify could not answer this message."}`)}})},
			wantStatus: StatusErrored,
			wantTools:  []TurnToolCall{},
		},
		{
			name: "a dropped connection with a cursor keeps the turn",
			attempts: []wsAttempt{
				turnAttempt(wsReply{frames: []string{frameWithID("chat.statusMessage", "f1", "v1:00000000000000000042", `{"requestId":"r1","status":"In Progress","message":"Searching"}`)}, drop: true}),
				{replies: map[string]wsReply{"subscribe": {frames: []string{ack, finished}}}},
			},
			wantProgress: []string{"Searching", "Reconnecting to Nullify (1/6)…"},
			wantTools:    []TurnToolCall{},
			wantStatus:   StatusFinished,
		},
		{
			name: "a dropped connection without a cursor stops the turn",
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
				StallLimit: StallLimit,
				TurnLimit:  TurnLimit,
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

func TestRunTurnUsesTheServerClock(t *testing.T) {
	notRun := "Not run: " + ErrCallExpired.Error()
	tests := []struct {
		name         string
		local        time.Time
		date         string
		wantHandled  []string
		wantProgress []string
	}{
		{name: "a local clock 8 minutes ahead still runs the call", local: time.Date(2026, 12, 6, 10, 8, 0, 0, time.UTC),
			date: "Sun, 06 Dec 2026 10:00:00 GMT", wantHandled: []string{"c1"}, wantProgress: []string{"Read 1 line"}},
		{name: "a local clock 8 minutes behind does not run a call past its deadline", local: time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC),
			date: "Sun, 06 Dec 2026 10:08:00 GMT", wantProgress: []string{notRun}},
		{name: "a local clock an hour fast warns and still posts the result", local: time.Date(2026, 12, 6, 11, 0, 0, 0, time.UTC),
			date: "Sun, 06 Dec 2026 10:00:00 GMT", wantProgress: []string{ClockSkewNotice, notRun}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			attempt := turnAttempt(wsReply{frames: []string{localCall("r1", "c1", "read"), finished}})
			attempt.date = tt.date
			ws := newWSServer(t, attempt)
			results := newResultServer(t, nil)
			cfg := ws.config(testTokens)
			cfg.Now = func() time.Time { return tt.local }
			sess, err := Open(context.Background(), cfg)
			require.NoError(t, err)
			defer sess.Close()

			var handled, progress []string
			_, err = RunTurn(context.Background(), sess, results.rest(), Turn{
				ChatID:  testChatID,
				Message: Message{RequestID: "r1", Text: "read main.go", LocalTools: []LocalToolDeclaration{{Name: "read"}}},
				Handle: func(_ context.Context, call LocalToolCallFrame) LocalToolOutcome {
					handled = append(handled, call.CallID)
					return LocalToolOutcome{Outcome: OutcomeOK, Summary: "Read 1 line", Ran: true}
				},
				Progress:   func(line string) { progress = append(progress, line) },
				Now:        func() time.Time { return tt.local },
				CancelWait: time.Second,
				StallLimit: StallLimit,
				TurnLimit:  TurnLimit,
			})

			require.ErrorIs(t, err, nil)
			require.Equal(t, tt.wantHandled, handled)
			require.Equal(t, tt.wantProgress, progress)
			require.Len(t, results.posts, 1)
		})
	}
}

func TestRunTurnWatchdogs(t *testing.T) {
	status := frame("chat.statusMessage", `{"requestId":"r1","status":"In Progress","message":"Searching findings"}`)
	tests := []struct {
		name       string
		frames     []string
		stallLimit time.Duration
		turnLimit  time.Duration
		wantErr    error
	}{
		{name: "no frame for the stall limit stops the turn", frames: []string{status}, stallLimit: 100 * time.Millisecond, turnLimit: time.Minute, wantErr: ErrReplyStalled},
		{name: "a turn longer than the turn limit stops", frames: []string{status}, stallLimit: time.Minute, turnLimit: 100 * time.Millisecond, wantErr: ErrNoReply},
		{name: "a turn that ends in time finishes", frames: []string{status, finished}, stallLimit: time.Minute, turnLimit: time.Minute},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ws := newWSServer(t, turnAttempt(wsReply{frames: tt.frames}))
			sess, err := Open(context.Background(), ws.config(testTokens))
			require.NoError(t, err)
			defer sess.Close()

			_, err = RunTurn(context.Background(), sess, newResultServer(t, nil).rest(), Turn{
				ChatID:     testChatID,
				Message:    Message{RequestID: "r1", Text: "hi"},
				Now:        time.Now,
				CancelWait: 100 * time.Millisecond,
				StallLimit: tt.stallLimit,
				TurnLimit:  tt.turnLimit,
			})

			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestRunTurnReadsTheHistoryWhenNoFrameComes(t *testing.T) {
	sent := "2026-12-06T10:00:00Z"
	tests := []struct {
		name         string
		history      string
		wantStatus   string
		wantReply    string
		wantProgress []string
		wantErr      error
	}{
		{
			name: "a reply stored after the message ends the turn and stops it on Nullify",
			history: `{"messages":[{"body":"hi","isNullify":false,"createdAt":"` + sent + `"},` +
				`{"body":"Nullify could not finish this reply.","isNullify":true,"createdAt":"` + sent + `"}]}`,
			wantStatus: StatusFromHistory,
			wantReply:  "Nullify could not finish this reply.",
		},
		{
			name:         "a stored message with no reply keeps waiting",
			history:      `{"messages":[{"body":"hi","isNullify":false,"createdAt":"` + sent + `"}]}`,
			wantStatus:   StatusCancelled,
			wantProgress: []string{StillWaitingNotice},
			wantErr:      ErrReplyStalled,
		},
		{
			name:         "a message that Nullify has not stored keeps waiting and says so",
			history:      `{"messages":[]}`,
			wantStatus:   StatusCancelled,
			wantProgress: []string{NotStoredNotice},
			wantErr:      ErrReplyStalled,
		},
		{
			name:         "an earlier answer to the same text does not end the turn",
			history:      `{"messages":[{"body":"hi","isNullify":false,"createdAt":"2026-12-06T09:00:00Z"},{"body":"old","isNullify":true,"createdAt":"2026-12-06T09:00:01Z"}]}`,
			wantStatus:   StatusCancelled,
			wantProgress: []string{NotStoredNotice},
			wantErr:      ErrReplyStalled,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ws := newWSServer(t, turnAttempt(wsReply{}))
			var requests []string
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests = append(requests, r.Method+" "+r.URL.Path)
				_, _ = w.Write([]byte(tt.history))
			}))
			defer api.Close()
			sess, err := Open(context.Background(), ws.config(testTokens))
			require.NoError(t, err)
			defer sess.Close()

			var progress []string
			got, err := RunTurn(context.Background(), sess, &REST{BaseURL: api.URL, HTTPClient: api.Client()}, Turn{
				ChatID:     testChatID,
				Message:    Message{RequestID: "r1", Text: "hi"},
				Progress:   func(line string) { progress = append(progress, line) },
				Now:        func() time.Time { return time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC) },
				CancelWait: 50 * time.Millisecond,
				ProbeAfter: 50 * time.Millisecond,
				StallLimit: 500 * time.Millisecond,
				TurnLimit:  time.Minute,
			})

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantStatus, got.Status)
			require.Equal(t, tt.wantReply, got.Reply)
			require.Equal(t, tt.wantProgress, progress)
			require.Equal(t, []string{"GET /manager/chat/sessions/" + testChatID + "/history"}, requests)
			require.Eventually(t, func() bool { return strings.Contains(fmt.Sprint(ws.actions()), `"action":"cancelTurn"`) },
				time.Second, 10*time.Millisecond)
		})
	}
}

func TestStallErrorNamesTheChatAndTheRequest(t *testing.T) {
	tests := []struct {
		name string
		want string
	}{
		{name: "no frame for the stall limit", want: "no answer from Nullify within 2 minutes, so the reply was stopped; ask again to continue (chat 01JCHAT, request r1)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ws := newWSServer(t, turnAttempt(wsReply{}))
			sess, err := Open(context.Background(), ws.config(testTokens))
			require.NoError(t, err)
			defer sess.Close()

			_, err = RunTurn(context.Background(), sess, newResultServer(t, nil).rest(), Turn{
				ChatID:     testChatID,
				Message:    Message{RequestID: "r1", Text: "hi"},
				Now:        time.Now,
				CancelWait: 50 * time.Millisecond,
				StallLimit: 100 * time.Millisecond,
				TurnLimit:  time.Minute,
			})

			require.ErrorIs(t, err, ErrReplyStalled)
			require.Equal(t, tt.want, err.Error())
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
		{name: "server model list", body: `{"chatId":"01JCHAT","models":[{"id":"choice","name":"Available","default":true}]}`, want: General{ChatID: "01JCHAT", Models: []ModelOption{{ID: "choice", Name: "Available", Default: true}}}},
		{name: "server runs local tools", body: `{"chatId":"01JCHAT","localTools":true}`, want: General{ChatID: "01JCHAT", LocalTools: true}},
		{name: "older server", body: `{"chatId":"01JCHAT"}`, want: General{ChatID: "01JCHAT"}},
		{name: "no chat id", body: `{}`, wantErr: ErrUnexpectedResponse},
		{name: "a chat id that leaves its path", body: `{"chatId":".."}`, wantErr: ErrInvalidChatID},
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

func TestChatIDsAreCheckedBeforeTheyGoIntoAPath(t *testing.T) {
	tests := []struct {
		name    string
		chatID  string
		wantErr error
	}{
		{name: "a ulid", chatID: "01JCHAT6V0Z9W8Y7X6Q5R4P3N2"},
		{name: "a uuid", chatID: "3f2504e0-4f89-11d3-9a0c-0305e82c3301"},
		{name: "an underscore", chatID: "chat_1"},
		{name: "empty", chatID: "", wantErr: ErrInvalidChatID},
		{name: "dot", chatID: ".", wantErr: ErrInvalidChatID},
		{name: "dot dot", chatID: "..", wantErr: ErrInvalidChatID},
		{name: "a slash", chatID: "a/b", wantErr: ErrInvalidChatID},
		{name: "a backslash", chatID: `a\b`, wantErr: ErrInvalidChatID},
		{name: "a percent sign", chatID: "%2e%2e", wantErr: ErrInvalidChatID},
		{name: "longer than 128 characters", chatID: strings.Repeat("a", 129), wantErr: ErrInvalidChatID},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var requests []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests = append(requests, r.URL.Path)
				_, _ = w.Write([]byte(`{}`))
			}))
			defer srv.Close()
			rest := &REST{BaseURL: srv.URL, HTTPClient: srv.Client()}

			_, historyErr := rest.History(context.Background(), tt.chatID, 20)
			_, actionsErr := rest.PendingActions(context.Background(), tt.chatID)
			submitErr := rest.SubmitResult(context.Background(), tt.chatID, "c1", LocalToolResult{RequestID: "r1", Outcome: OutcomeOK})

			require.ErrorIs(t, CheckChatID(tt.chatID), tt.wantErr)
			require.ErrorIs(t, historyErr, tt.wantErr)
			require.ErrorIs(t, actionsErr, tt.wantErr)
			require.ErrorIs(t, submitErr, tt.wantErr)
			require.Equal(t, len(requests) == 0, tt.wantErr != nil)
		})
	}
}

func TestRunTurnReportsWhetherTheMessageWasSent(t *testing.T) {
	tests := []struct {
		name     string
		text     string
		wantSent bool
		wantErr  error
	}{
		{name: "a message that Nullify gets", text: "hi", wantSent: true},
		{name: "a message too large to send", text: strings.Repeat("a", 121_000), wantErr: ErrMessageTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ws := newWSServer(t, turnAttempt(wsReply{frames: []string{frame("chat.response", `{"requestId":"r1","status":"Finished","message":"ok"}`)}}))
			sess, err := Open(context.Background(), ws.config(testTokens))
			require.NoError(t, err)
			defer sess.Close()

			got, err := RunTurn(context.Background(), sess, newResultServer(t, nil).rest(), Turn{
				ChatID:     testChatID,
				Message:    Message{RequestID: "r1", Text: tt.text},
				Now:        time.Now,
				CancelWait: 50 * time.Millisecond,
				StallLimit: time.Minute,
				TurnLimit:  time.Minute,
			})

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantSent, got.Sent)
		})
	}
}
