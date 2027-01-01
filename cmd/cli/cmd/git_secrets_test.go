package cmd

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/nullify-platform/cli/internal/broadcast"
	"github.com/nullify-platform/cli/internal/gitfirewall"
)

func TestGitSecretSocket(t *testing.T) {
	for _, tenant := range []string{"one", "two"} {
		t.Run(tenant, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			batch := pushBatch{Action: pushTriageAction, Version: 1, RequestID: strings.Repeat("a", 32), TenantID: "one", Candidates: []gitfirewall.Evidence{{ID: strings.Repeat("b", 64), Family: "token", Checksum: "inapplicable"}}}
			var gotOrigin string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotOrigin = r.Header.Get("Origin")
				cookie, err := r.Cookie("access_token")
				if err != nil || cookie.Value != "test-only" {
					t.Error("missing authentication")
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
				if err != nil {
					t.Error(err)
					return
				}
				defer func() { _ = conn.CloseNow() }()
				_, raw, err := conn.Read(ctx)
				var got pushBatch
				if err != nil || json.Unmarshal(raw, &got) != nil || got.RequestID != batch.RequestID || len(got.Candidates) != 1 || got.Candidates[0] != batch.Candidates[0] {
					t.Error("unexpected batch")
					return
				}
				reply, _ := json.Marshal(pushReply{Action: pushTriageAction, TenantID: tenant, RequestID: got.RequestID, Results: map[string]string{got.Candidates[0].ID: "review"}})
				if err := conn.Write(ctx, websocket.MessageText, reply); err != nil {
					t.Error(err)
				}
			}))
			defer server.Close()
			wantOrigin := broadcast.Origin("nullify.example.com/api")
			results, err := classifyPushBatch(ctx, "ws"+strings.TrimPrefix(server.URL, "http"), wantOrigin, "test-only", batch)
			if gotOrigin != wantOrigin {
				t.Fatalf("Origin = %q, want %q", gotOrigin, wantOrigin)
			}
			if tenant == "one" && (err != nil || results[batch.Candidates[0].ID] != "review") {
				t.Fatalf("missing verdict: %v", err)
			}
			if tenant != "one" && err == nil {
				t.Fatal("accepted another tenant's reply")
			}
		})
	}
}
