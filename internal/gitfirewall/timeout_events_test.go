package gitfirewall

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/stretchr/testify/require"
)

func TestReportDecisionEventsAfterCheckTimeout(t *testing.T) {
	for _, tt := range []struct {
		name         string
		mode         Mode
		action       string
		cancelParent bool
	}{
		{name: "audit", mode: Audit, action: "audit"},
		{name: "block", mode: Block, action: "block"},
		{name: "user cancellation", mode: Audit, cancelParent: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			policy := offPolicy()
			policy.Secrets = tt.mode
			policy.Incomplete = tt.mode
			decision := policy.EvaluateCommitMessage(ctx, []byte("synthetic change"), func(parent context.Context, _ []Change) ([]Finding, error) {
				check, stop := context.WithTimeout(parent, 0)
				defer stop()
				require.ErrorIs(t, check.Err(), context.DeadlineExceeded)
				return []Finding{{Rule: "incomplete", Message: triageFailureMessage(check, check.Err())}}, nil
			})
			require.NoError(t, ctx.Err())
			require.Equal(t, tt.mode == Block, decision.Blocked)

			var mu sync.Mutex
			var events []Event
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var event Event
				if r.Method != http.MethodPost || r.URL.Path != "/admin/git-firewall/events" || json.NewDecoder(r.Body).Decode(&event) != nil {
					t.Error("unexpected telemetry request")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				mu.Lock()
				events = append(events, event)
				mu.Unlock()
				w.WriteHeader(http.StatusAccepted)
			}))
			defer server.Close()
			client := &api.Client{BaseURL: server.URL, HTTPClient: server.Client()}
			if tt.cancelParent {
				cancel()
			}
			_, err := ReportDecisionEvents(ctx, client, policy, "commit", "fixture", nil, decision, "")
			require.NoError(t, err)
			mu.Lock()
			defer mu.Unlock()
			if tt.cancelParent {
				require.Empty(t, events)
				return
			}
			require.Equal(t, []Event{{
				Repository: "fixture", Command: "commit", Rule: "incomplete", Action: tt.action,
				Summary: "Secret triage timed out. Retry the check.",
			}}, events)
		})
	}
}
