package gitfirewall

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/oklog/ulid/v2"
)

// Approval is either a justification for review or an existing request ID.
type Approval struct {
	Reason string
	ID     string
}

type approvalBody struct {
	Repository string   `json:"repository"`
	Revision   int64    `json:"revision"`
	Refs       []Update `json:"refs"`
	Rules      []string `json:"rules"`
	RequestID  string   `json:"requestId,omitempty"`
	Reason     string   `json:"reason,omitempty"`
}

func validApprovalID(id string) bool {
	value, err := ulid.ParseStrict(id)
	return err == nil && value != (ulid.ULID{}) && value.String() == id
}

// Resolve submits a request or consumes a matching approval. Submission always leaves the push blocked.
func (a Approval) Resolve(ctx context.Context, client *api.Client, repo string, revision int64, updates []Update, result Decision) (string, error) {
	if !result.Blocked || len(result.approvalRules) == 0 || len(updates) == 0 || len(updates) > 32 || repo == "" || revision <= 0 {
		return "", errors.New("only overridable Git firewall blocks on an eligible ref can receive an approval")
	}
	for _, rule := range result.approvalRules {
		if !approvableRule(rule) {
			return "", errors.New("only overridable Git firewall blocks on an eligible ref can receive an approval")
		}
	}
	consume := a.ID != ""
	if consume == (a.Reason != "") || (consume && !validApprovalID(a.ID)) || len(a.Reason) > 512 {
		return "", errors.New("provide a valid Git approval ID or a one-line reason")
	}
	body := approvalBody{Repository: repo, Revision: revision, Rules: result.approvalRules, RequestID: a.ID, Reason: a.Reason}
	allowProtected := slices.Contains(result.approvalRules, "protectedRefs")
	for _, update := range updates {
		if update.Delete() {
			return "", errors.New("approval cannot cover a ref deletion")
		}
		if !allowProtected && (!strings.HasPrefix(update.Ref, "refs/heads/") || protected(update.Ref)) {
			return "", errors.New("approval cannot cover a deletion, tag or protected branch")
		}
		body.Refs = append(body.Refs, update)
	}
	slices.SortFunc(body.Refs, func(a, b Update) int { return strings.Compare(a.Ref, b.Ref) })
	encoded, err := json.Marshal(body)
	if err != nil {
		return "", errors.New("cannot encode Git approval")
	}
	data, err := client.PostGitFirewallRequest(ctx, encoded, consume)
	if err != nil {
		return "", errors.New("approval unavailable. Check the request, workspace, expiry and exact push")
	}
	var reply struct {
		approvalBody
		ID          string     `json:"id"`
		Status      string     `json:"status"`
		RequestedBy string     `json:"requestedBy"`
		DecidedBy   string     `json:"decidedBy"`
		ExpiresAt   time.Time  `json:"expiresAt"`
		ConsumedAt  *time.Time `json:"consumedAt"`
	}
	if len(data) > 65536 || json.Unmarshal(data, &reply) != nil || !validApprovalID(reply.ID) || reply.Repository != repo || reply.Revision != revision ||
		!slices.Equal(body.Refs, reply.Refs) || !slices.Equal(body.Rules, reply.Rules) || reply.RequestedBy == "" || !reply.ExpiresAt.After(time.Now()) {
		return "", errors.New("invalid or expired Git approval response")
	}
	if consume {
		if reply.ID != a.ID || reply.Status != "consumed" || reply.ConsumedAt == nil || reply.DecidedBy == "" || reply.DecidedBy == reply.RequestedBy {
			return "", errors.New("the Git approval was not consumed for this push")
		}
		return reply.ID, nil
	}
	if reply.Status != "pending" && reply.Status != "approved" {
		return "", errors.New("the Git request is no longer active")
	}
	return reply.ID, nil
}
