package agentsession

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

	"github.com/coder/websocket"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/broadcast"
)

const (
	testSession = "01JFQ3Y0A1B2C3D4E5F6G7H8J9"
	testTime    = "2026-12-24T08:00:00Z"
	controlMark = "CONTROL-ID"
)

// reply is one HTTP answer of the fake server.
type reply struct {
	status int
	body   string
}

// server is a fake Nullify server. Each route gives its replies in order and repeats the last one.
type server struct {
	*httptest.Server
	mu       sync.Mutex
	replies  map[string][]reply
	requests []string
	bodies   map[string][]string
	// control is the id of the last command. It replaces the text controlMark in an answer.
	control string
	// socket handles a broadcast connection. The server refuses the connection when it is nil.
	socket func(ctx context.Context, conn *websocket.Conn)
}

func newServer(t *testing.T, replies map[string][]reply, socket func(context.Context, *websocket.Conn)) *server {
	t.Helper()
	s := &server{replies: replies, bodies: map[string][]string{}, socket: socket}
	s.Server = httptest.NewServer(s)
	t.Cleanup(s.Close)
	return s
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/broadcast" {
		if s.socket == nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer func() { _ = conn.CloseNow() }()
		s.socket(r.Context(), conn)
		return
	}

	body, _ := io.ReadAll(r.Body)
	route := r.Method + " " + strings.ReplaceAll(r.URL.Path, testSession, "{id}")
	s.mu.Lock()
	s.requests = append(s.requests, route+"?"+r.URL.RawQuery)
	s.bodies[route] = append(s.bodies[route], string(body))
	answer := reply{status: http.StatusNotFound, body: "404 page not found\n"}
	if queue := s.replies[route]; len(queue) > 0 {
		answer = queue[0]
		s.replies[route] = queue[min(1, len(queue)-1):]
	}
	var command struct{ ControlID string }
	if json.Unmarshal(body, &command) == nil && command.ControlID != "" {
		s.control = command.ControlID
	}
	answer.body = strings.ReplaceAll(answer.body, controlMark, s.control)
	s.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(answer.status)
	_, _ = io.WriteString(w, answer.body)
}

func (s *server) sent(route string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string{}, s.bodies[route]...)
}

func (s *server) client() *api.Client {
	return &api.Client{BaseURL: s.URL, HTTPClient: s.Client()}
}

type tokens struct{}

func (tokens) Token(context.Context) (string, error)   { return "token", nil }
func (tokens) Refresh(context.Context) (string, error) { return "token", nil }

func (s *server) session() *Session {
	session := New(testSession, s.client(), &broadcast.Dialer{
		URL: "ws" + strings.TrimPrefix(s.URL, "http") + "/broadcast", Origin: broadcast.DefaultOrigin, Tokens: tokens{}, HTTPClient: s.Client(),
	})
	session.timing = timing{
		poll: 5 * time.Millisecond, gather: time.Millisecond, ackWait: 50 * time.Millisecond, ackPoll: time.Millisecond, retry: time.Millisecond,
		retryMax: 5 * time.Millisecond, inputBatch: time.Millisecond, renew: time.Hour, claimRetry: time.Millisecond, claimWait: 2 * time.Second,
		rejoinWindow: time.Hour, releaseWait: time.Second, keepAlive: time.Hour, maxReconnects: 2,
	}
	return session
}

func ok(t *testing.T, v any) reply {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	return reply{status: http.StatusOK, body: string(raw)}
}

func detail(status string, requests ...models.EndpointsActionItem) models.EndpointsAgentSessionDetail {
	return models.EndpointsAgentSessionDetail{
		ID: testSession, Status: models.EndpointsAgentSessionStatus(status), UpdatedAt: testTime, Capabilities: []models.EndpointsAgentSessionCapability{agentwire.StreamPTY}, OpenRequests: requests,
		ViewerCan: []models.EndpointsAgentSessionAction{"view", "watch", "input"}, Display: models.EndpointsAgentSessionDisplay{Title: "Fix it", Status: status},
	}
}

func event(id, kind, data string) models.EndpointsAgentSessionEvent {
	return models.EndpointsAgentSessionEvent{ID: id, Type: kind, CreatedAt: testTime, Data: json.RawMessage(data)}
}

func events(next string, list ...models.EndpointsAgentSessionEvent) models.EndpointsListAgentSessionEventsOutput {
	out := models.EndpointsListAgentSessionEventsOutput{Events: list}
	if next != "" {
		out.NextCursor = &next
	}
	return out
}
