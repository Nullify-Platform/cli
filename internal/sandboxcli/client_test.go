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

	srv := httptest.NewTLSServer(mux)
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

func TestMonorepoSandboxWireContracts(t *testing.T) {
	created := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	started := created.Add(5 * time.Second)
	expires := created.Add(time.Hour)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /manager/sandboxes", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"sessions": [{
				"id": "sess-1",
				"userId": "user-42",
				"mode": "security",
				"agentBackend": "claude-code",
				"repoName": "acme/api",
				"branch": "fix/auth",
				"baseBranch": "main",
				"prompt": "audit auth",
				"runtimeKind": "k8s_pod",
				"status": "awaiting_approval",
				"statusReason": "waiting for shell approval",
				"budgetLimitCents": 500,
				"spentCents": 42,
				"ttlSeconds": 3600,
				"diffSummary": "2 files changed",
				"diffFilesChanged": 2,
				"lastSeq": 14,
				"startedAt": "` + started.Format(time.RFC3339) + `",
				"expiresAt": "` + expires.Format(time.RFC3339) + `",
				"createdAt": "` + created.Format(time.RFC3339) + `",
				"approvals": [
					{"id": "app-done", "status": "approved", "title": "old"},
					{"id": "app-2", "sessionId": "sess-1", "actionKind": "shell", "title": "Run db migration", "riskLevel": "high", "status": "pending", "createdAt": "` + created.Format(time.RFC3339) + `"}
				]
			}]
		}`))
	})

	mux.HandleFunc("GET /manager/sandboxes/sess-1/events", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"events": [{
				"id": "ev-1",
				"sessionId": "sess-1",
				"seq": 14,
				"eventType": "tool_call",
				"role": "assistant",
				"content": "running tests",
				"toolName": "bash",
				"toolCallId": "tc-9",
				"toolArgsSummary": "go test ./...",
				"toolOk": true,
				"inputTokens": 120,
				"outputTokens": 45,
				"costCents": 3,
				"createdAt": "` + created.Format(time.RFC3339) + `"
			}],
			"lastSeq": 15
		}`))
	})

	mux.HandleFunc("GET /manager/sandboxes/sess-1/diff", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"sessionId": "sess-1",
			"branch": "fix/auth",
			"baseBranch": "main",
			"patch": "diff --git a/auth.go b/auth.go\n+ok\n",
			"summary": "1 file changed",
			"filesChanged": 1
		}`))
	})

	mux.HandleFunc("POST /manager/sandboxes/sess-1/publish-pr", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"sessionId": "sess-1",
			"prUrl": "https://github.com/acme/api/pull/99",
			"prNumber": 99,
			"branch": "fix/auth"
		}`))
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	sc := NewClient(&client.NullifyClient{
		BaseURL:    srv.URL,
		Token:      "tok",
		HttpClient: srv.Client(),
	}, nil)

	list, err := sc.List(t.Context(), ListParams{})
	require.NoError(t, err)
	require.Len(t, list.Sessions, 1)
	require.Len(t, list.All(), 1)
	sb := list.All()[0]
	require.Equal(t, "sess-1", sb.EffectiveID())
	require.Equal(t, "main", sb.BaseBranch)
	require.Equal(t, "audit auth", sb.Prompt)
	require.Equal(t, "waiting for shell approval", sb.StatusReason)
	require.Equal(t, "2 files changed", sb.DiffSummary)
	require.Equal(t, int32(2), sb.DiffFilesChanged)
	require.Equal(t, int64(14), sb.LastSeq)
	require.Equal(t, int32(3600), sb.TTLSeconds)
	require.NotNil(t, sb.StartedAt)
	require.NotNil(t, sb.ExpiresAt)
	require.Equal(t, "2 files changed", sb.EffectiveSummary())

	activeApp := sb.ActivePendingApproval()
	require.NotNil(t, activeApp)
	require.Equal(t, "app-2", activeApp.ID)
	require.Equal(t, "Run db migration", activeApp.Summary)

	evResp, err := sc.Events(t.Context(), "sess-1", 0, 50)
	require.NoError(t, err)
	require.Equal(t, int64(15), evResp.LastSeq)
	require.Equal(t, uint64(15), evResp.EffectiveLastSeq())
	require.Len(t, evResp.Events, 1)
	ev := evResp.Events[0]
	require.Equal(t, "ev-1", ev.ID)
	require.Equal(t, "sess-1", ev.SessionID)
	require.Equal(t, "tool_call", ev.EffectiveType())
	require.Equal(t, "assistant", ev.Role)
	require.Equal(t, "bash", ev.ToolName)
	require.Equal(t, "tc-9", ev.ToolCallID)
	require.Equal(t, "go test ./...", ev.ToolArgsSummary)
	require.NotNil(t, ev.ToolOK)
	require.True(t, *ev.ToolOK)
	require.Equal(t, int64(120), ev.InputTokens)
	require.Equal(t, int64(45), ev.OutputTokens)
	require.Equal(t, int64(3), ev.CostCents)
	require.NotNil(t, ev.EffectiveTime())
	require.True(t, ev.EffectiveTime().Equal(created))

	diff, err := sc.Diff(t.Context(), "sess-1")
	require.NoError(t, err)
	require.Equal(t, "sess-1", diff.SessionID)
	require.Equal(t, "fix/auth", diff.EffectiveBranch())
	require.Equal(t, int32(1), diff.FilesChanged)
	require.Equal(t, "1 file changed", diff.Summary)
	require.Contains(t, diff.Text(), "+ok")

	pr, err := sc.PublishPR(t.Context(), "sess-1", PublishPRRequest{Title: "Fix auth"})
	require.NoError(t, err)
	require.Equal(t, "sess-1", pr.SessionID)
	require.Equal(t, "https://github.com/acme/api/pull/99", pr.EffectiveURL())
	require.Equal(t, 99, pr.EffectiveNumber())
	require.Equal(t, "fix/auth", pr.Branch)
}

func TestClientEnforcesBearerAllowedAndNoRedirects(t *testing.T) {
	var gotAuth string
	var redirectHits atomic.Int32

	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		if r.URL.Path == "/manager/sandboxes/redirect-me" {
			http.Redirect(w, r, "/manager/sandboxes/landed", http.StatusFound)
			return
		}
		if r.URL.Path == "/manager/sandboxes/landed" {
			redirectHits.Add(1)
		}
		_ = json.NewEncoder(w).Encode(Sandbox{SessionID: "sb-1", Status: "running"})
	}))
	defer plainSrv.Close()

	sc := NewClient(&client.NullifyClient{
		BaseURL:    plainSrv.URL,
		Token:      "secret-token",
		HttpClient: plainSrv.Client(),
	}, map[string]string{"orgId": "org-1"})

	// Plain HTTP must never carry Authorization header.
	_, err := sc.Get(t.Context(), "sb-1")
	require.NoError(t, err)
	require.Empty(t, gotAuth)

	// Redirects must not be followed.
	_, err = sc.Get(t.Context(), "redirect-me")
	require.Error(t, err)
	var apiErr *APIError
	require.ErrorAs(t, err, &apiErr)
	require.Equal(t, http.StatusFound, apiErr.StatusCode)
	require.Equal(t, int32(0), redirectHits.Load())
}

func TestFollowDoesNotSkipPagesWhenLastSeqExceedsReturnedEvents(t *testing.T) {
	var calls atomic.Int32
	var seenSinceSeqs []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenSinceSeqs = append(seenSinceSeqs, r.URL.Query().Get("sinceSeq"))
		switch calls.Add(1) {
		case 1:
			// Server reports stream head LastSeq=10 while returning only page [1, 2].
			_ = json.NewEncoder(w).Encode(EventsResponse{
				Events: []Event{
					{Seq: 1, Type: "stdout", Content: "one"},
					{Seq: 2, Type: "stdout", Content: "two"},
				},
				LastSeq: 10,
				HasMore: true,
				Status:  "running",
			})
		case 2:
			require.Equal(t, "2", r.URL.Query().Get("sinceSeq"))
			_ = json.NewEncoder(w).Encode(EventsResponse{
				Events: []Event{
					{Seq: 3, Type: "stdout", Content: "three"},
					{Seq: 4, Type: "status", Status: "completed", Content: "done"},
				},
				LastSeq: 4,
				HasMore: false,
				Status:  "completed",
			})
		default:
			t.Errorf("unexpected extra poll")
		}
	}))
	defer srv.Close()

	sc := NewClient(&client.NullifyClient{
		BaseURL:    srv.URL,
		HttpClient: srv.Client(),
	}, nil)

	var seqs []uint64
	err := sc.Follow(t.Context(), "sb-paged", 0, FollowOptions{
		PollInterval:   time.Millisecond,
		StopOnTerminal: true,
		Sleep:          func(context.Context, time.Duration) error { return nil },
	}, func(ev Event) error {
		seqs = append(seqs, ev.Seq)
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, []uint64{1, 2, 3, 4}, seqs)
	require.Equal(t, []string{"", "2"}, seenSinceSeqs)
}
