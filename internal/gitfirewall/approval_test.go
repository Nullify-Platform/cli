package gitfirewall

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/oklog/ulid/v2"
	"github.com/stretchr/testify/require"
)

func TestGitApprovalRequiresOtherChecks(t *testing.T) {
	dir, base, _, tip := historyFixture(t)
	p := offPolicy()
	p.Author, p.Secrets, p.CodeVulns, p.Domains = Block, Block, Block, "work.example"
	updates := []Update{{Ref: "refs/heads/test", Old: base, New: tip}}
	scanned := false
	pass := func(context.Context, []Change) ([]Finding, error) {
		scanned = true
		return nil, nil
	}
	denied := p.Evaluate(t.Context(), dir, "", updates, pass, nil)
	require.True(t, denied.Blocked)
	require.False(t, scanned)
	result := p.EvaluateForApproval(t.Context(), dir, "", updates, pass, nil)
	require.True(t, scanned)
	require.True(t, result.Blocked)
	require.Equal(t, []string{"author"}, result.approvalRules)
	// Widened approvals allow overridable rules like codeVulns alongside author.
	codeVulnBlock := func(context.Context, []Change) ([]Finding, error) {
		return []Finding{{"codeVulns", "high severity vuln"}}, nil
	}
	result = p.EvaluateForApproval(t.Context(), dir, "", updates, codeVulnBlock, nil)
	require.True(t, result.Blocked)
	require.Equal(t, []string{"author", "codeVulns"}, result.approvalRules)
	// Non-overridable rules (secrets, integrity, incomplete, unknown) cannot be approved.
	for _, rule := range []string{"secrets", "integrity", "incomplete", "unknown"} {
		tp := p
		if rule == "integrity" {
			tp.Integrity = Block
		}
		block := func(context.Context, []Change) ([]Finding, error) {
			return []Finding{{rule, "cannot approve"}}, nil
		}
		result = tp.EvaluateForApproval(t.Context(), dir, "", updates, block, nil)
		require.True(t, result.Blocked)
		require.Empty(t, result.approvalRules)
	}
}

func TestGitApprovalExactResponse(t *testing.T) {
	id := ulid.Make().String()
	const repo = "github.com/acme/test"
	updates := []Update{{Ref: "refs/heads/topic", Old: strings.Repeat("0", 40), New: strings.Repeat("f", 40)}}
	result := Decision{Blocked: true, approvalRules: []string{"author"}}
	for _, test := range []struct {
		name           string
		consume, valid bool
	}{
		{"submit", false, true}, {"consume", true, true}, {"changed repo", true, false}, {"wrong id", true, false},
		{"approved only", true, false}, {"self approval", true, false}, {"expired", true, false}, {"different ref", true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body approvalBody
				if json.NewDecoder(r.Body).Decode(&body) != nil || r.Method != http.MethodPost || len(body.Refs) != 1 || body.Revision != 9 || r.Header.Get("Authorization") != "Bearer sample" || r.URL.Query().Get("githubOwnerId") != "123" {
					t.Error("invalid approval request")
					w.WriteHeader(400)
					return
				}
				wantPath := "/admin/git-firewall/requests"
				reply := map[string]any{"status": "pending", "id": id, "requestedBy": "user", "expiresAt": time.Now().Add(10 * time.Minute),
					"refs": body.Refs, "rules": body.Rules, "repository": body.Repository, "revision": body.Revision}
				if test.consume {
					wantPath += "/consume"
					if body.RequestID != id || body.Reason != "" {
						t.Error("wrong consumption body")
					}
					reply["status"], reply["consumedAt"], reply["decidedBy"] = "consumed", time.Now(), "admin"
				} else if body.Reason != "contractor" || body.RequestID != "" {
					t.Error("wrong submission body")
				}
				if r.URL.Path != wantPath {
					t.Error("wrong path")
				}
				switch test.name {
				case "changed repo":
					reply["repository"] = repo + "-other"
				case "wrong id":
					reply["id"] = ulid.Make().String()
				case "approved only":
					reply["status"] = "approved"
				case "self approval":
					reply["decidedBy"] = "user"
				case "expired":
					reply["expiresAt"] = time.Now().Add(-time.Hour)
				case "different ref":
					body.Refs[0].Ref += "-other"
				}
				if err := json.NewEncoder(w).Encode(reply); err != nil {
					t.Error(err)
				}
			}))
			defer server.Close()
			client := api.NewClient(strings.TrimPrefix(server.URL, "https://")+"/", "sample", map[string]string{"githubOwnerId": "123"}, api.WithHTTPClient(server.Client()))
			approval := Approval{Reason: "contractor"}
			if test.consume {
				approval = Approval{ID: id}
			}
			got, err := approval.Resolve(t.Context(), client, repo, 9, updates, result)
			if test.valid {
				require.NoError(t, err)
				require.Equal(t, id, got)
			} else {
				require.Error(t, err)
				require.Empty(t, got)
			}
		})
	}
}
