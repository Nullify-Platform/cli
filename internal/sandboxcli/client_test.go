package sandboxcli

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nullify-platform/cli/internal/client"
	"github.com/stretchr/testify/require"
)

func TestClientEndpoints(t *testing.T) {
	var lastAuth string
	mux := http.NewServeMux()

	mux.HandleFunc("POST /manager/sandboxes", func(w http.ResponseWriter, r *http.Request) {
		lastAuth = r.Header.Get("Authorization")
		require.Equal(t, "org-1", r.URL.Query().Get("orgId"))
		var req CreateRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		require.Equal(t, ModeCoding, req.Mode)
		require.Equal(t, "claude-code", req.AgentBackend)
		require.Equal(t, int64(500), req.BudgetLimitCents)
		require.Equal(t, "fix auth", req.Prompt)

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Sandbox{
			SessionID:    "sb-123",
			Mode:         req.Mode,
			AgentBackend: req.AgentBackend,
			Status:       "running",
		})
	})

	mux.HandleFunc("GET /manager/sandboxes", func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "me", r.URL.Query().Get("userId"))
		require.Equal(t, "running", r.URL.Query().Get("status"))
		require.Equal(t, "coding", r.URL.Query().Get("mode"))
		require.Equal(t, "25", r.URL.Query().Get("limit"))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ListResponse{
			Sandboxes: []Sandbox{{SessionID: "sb-123", Mode: ModeCoding, Status: "running"}},
			Total:     1,
		})
	})

	mux.HandleFunc("GET /manager/sandboxes/sb-123", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(Sandbox{SessionID: "sb-123", Status: "running"})
	})

	mux.HandleFunc("GET /manager/sandboxes/missing", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"message":"sandbox not found"}`))
	})

	mux.HandleFunc("POST /manager/sandboxes/sb-123/messages", func(w http.ResponseWriter, r *http.Request) {
		var req MessageRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		require.Equal(t, "add unit tests", req.Content)
		require.True(t, req.Steer)
		w.WriteHeader(http.StatusAccepted)
	})

	mux.HandleFunc("POST /manager/sandboxes/sb-123/control", func(w http.ResponseWriter, r *http.Request) {
		var req ControlRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		require.Equal(t, ActionPause, req.Action)
		require.Equal(t, "reviewing", req.Reason)
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("POST /manager/sandboxes/sb-123/approvals/appr-9", func(w http.ResponseWriter, r *http.Request) {
		var req ApprovalRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		require.Equal(t, DecisionApproved, req.Decision)
		require.Equal(t, "lgtm", req.Reason)
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("GET /manager/sandboxes/sb-123/diff", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(DiffResponse{
			Diff:       "diff --git a/a.go b/a.go\n+fixed\n",
			BaseBranch: "main",
		})
	})

	mux.HandleFunc("POST /manager/sandboxes/sb-123/publish-pr", func(w http.ResponseWriter, r *http.Request) {
		var req PublishPRRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		require.Equal(t, "Fix auth", req.Title)
		require.True(t, req.Draft)
		_ = json.NewEncoder(w).Encode(PublishPRResponse{
			URL:    "https://github.com/acme/repo/pull/42",
			Number: 42,
			Draft:  true,
		})
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	sc := NewClient(&client.NullifyClient{
		BaseURL:    srv.URL,
		Token:      "tok-secret",
		HttpClient: srv.Client(),
	}, map[string]string{"orgId": "org-1"})

	ctx := t.Context()

	sb, err := sc.Create(ctx, CreateRequest{
		Mode:             ModeCoding,
		AgentBackend:     "claude-code",
		Prompt:           "fix auth",
		BudgetLimitCents: 500,
	})
	require.NoError(t, err)
	require.Equal(t, "sb-123", sb.EffectiveID())
	require.Equal(t, "Bearer tok-secret", lastAuth)

	list, err := sc.List(ctx, ListParams{UserID: "me", Status: "running", Mode: ModeCoding, Limit: 25})
	require.NoError(t, err)
	require.Len(t, list.All(), 1)

	got, err := sc.Get(ctx, "sb-123")
	require.NoError(t, err)
	require.Equal(t, "running", got.Status)

	_, err = sc.Get(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	require.NoError(t, sc.SendMessage(ctx, "sb-123", MessageRequest{Content: "add unit tests", Steer: true}))
	require.NoError(t, sc.Control(ctx, "sb-123", ControlRequest{Action: ActionPause, Reason: "reviewing"}))
	require.NoError(t, sc.RespondApproval(ctx, "sb-123", "appr-9", ApprovalRequest{Decision: DecisionApproved, Reason: "lgtm"}))

	diff, err := sc.Diff(ctx, "sb-123")
	require.NoError(t, err)
	require.Contains(t, diff.Text(), "+fixed")

	pr, err := sc.PublishPR(ctx, "sb-123", PublishPRRequest{Title: "Fix auth", Draft: true})
	require.NoError(t, err)
	require.Equal(t, "https://github.com/acme/repo/pull/42", pr.EffectiveURL())
	require.Equal(t, 42, pr.Number)
}

func TestFollowDedupeBackoffAndTerminalStop(t *testing.T) {
	var calls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/manager/sandboxes/sb-tail/events", r.URL.Path)
		n := calls.Add(1)
		switch n {
		case 1:
			_ = json.NewEncoder(w).Encode(EventsResponse{
				Events: []Event{
					{Seq: 1, Type: "stdout", Content: "step 1"},
					{Seq: 2, Type: "stdout", Content: "step 2"},
				},
				Status: "running",
			})
		case 2:
			// Transient 503 error to test retry backoff.
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"temporarily unavailable"}`))
		case 3:
			// Duplicate seq 2 should be ignored; seq 3 and terminal seq 4 delivered.
			require.Equal(t, "2", r.URL.Query().Get("sinceSeq"))
			_ = json.NewEncoder(w).Encode(EventsResponse{
				Events: []Event{
					{Seq: 2, Type: "stdout", Content: "duplicate"},
					{Seq: 3, Type: "stdout", Content: "step 3"},
					{Seq: 4, Type: "status", Status: "completed", Content: "done"},
				},
				Status: "completed",
			})
		default:
			t.Errorf("unexpected extra poll #%d", n)
		}
	}))
	defer srv.Close()

	sc := NewClient(&client.NullifyClient{
		BaseURL:    srv.URL,
		Token:      "tok",
		HttpClient: srv.Client(),
	}, nil)

	var got []Event
	var errCount int
	var sleeps []time.Duration

	err := sc.Follow(t.Context(), "sb-tail", 0, FollowOptions{
		PollInterval:    10 * time.Millisecond,
		MaxPollInterval: 40 * time.Millisecond,
		StopOnTerminal:  true,
		OnError: func(_ error, _ time.Duration) {
			errCount++
		},
		Sleep: func(_ context.Context, d time.Duration) error {
			sleeps = append(sleeps, d)
			return nil
		},
	}, func(ev Event) error {
		got = append(got, ev)
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, 1, errCount)
	require.Len(t, got, 4)
	require.Equal(t, uint64(1), got[0].Seq)
	require.Equal(t, uint64(2), got[1].Seq)
	require.Equal(t, "step 2", got[1].Content)
	require.Equal(t, uint64(3), got[2].Seq)
	require.Equal(t, uint64(4), got[3].Seq)
	require.NotEmpty(t, sleeps)
}
