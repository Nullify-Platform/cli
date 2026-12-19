package gitfirewall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/api"
)

const (
	// MinOverrideReasonLen is the minimum required length for a break-glass override justification.
	MinOverrideReasonLen = 8
	// MaxOverrideReasonLen is the maximum allowed length for a break-glass override justification.
	MaxOverrideReasonLen = 512

	eventPostTimeout = 5 * time.Second
)

// ErrInvalidOverrideReason is returned when a break-glass override reason is missing or malformed.
var ErrInvalidOverrideReason = errors.New("override reason must be a single line between 8 and 512 characters")

// ErrOverrideNotificationRequired is returned when break-glass override telemetry cannot be recorded.
var ErrOverrideNotificationRequired = errors.New("cannot notify Nullify security telemetry of this break-glass override")

// Event is recorded on POST /admin/git-firewall/events.
type Event struct {
	Action         string    `json:"action"`
	Phase          string    `json:"phase"`
	Repository     string    `json:"repository,omitempty"`
	PolicyRevision int64     `json:"policyRevision"`
	Rules          []string  `json:"rules"`
	Findings       []Finding `json:"findings,omitempty"`
	OverrideReason string    `json:"overrideReason,omitempty"`
	Refs           []Update  `json:"refs,omitempty"`
	Timestamp      time.Time `json:"timestamp"`
}

// ValidateOverrideReason checks that a break-glass override justification meets length and format rules.
func ValidateOverrideReason(reason string) (string, error) {
	if strings.ContainsAny(reason, "\r\n\x00") {
		return "", ErrInvalidOverrideReason
	}
	trimmed := strings.TrimSpace(reason)
	if len(trimmed) < MinOverrideReasonLen || len(trimmed) > MaxOverrideReasonLen {
		return "", ErrInvalidOverrideReason
	}
	return trimmed, nil
}

// PostEvent submits one Git firewall audit, warn, block, or override event to Nullify.
func PostEvent(ctx context.Context, client *api.Client, event Event) error {
	if client == nil || client.BaseURL == "" {
		return errors.New("missing Nullify API client")
	}
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}
	body, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("encode git firewall event: %w", err)
	}

	reqCtx, cancel := context.WithTimeout(ctx, eventPostTimeout)
	defer cancel()

	endpoint := buildClientURL(client, "/admin/git-firewall/events")
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Nullify-CLI/"+api.Version)
	if client.Token != "" {
		req.Header.Set("Authorization", "Bearer "+client.Token)
	}

	hc := http.Client{Timeout: eventPostTimeout}
	if client.HTTPClient != nil {
		hc = *client.HTTPClient
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("git firewall events endpoint returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func buildClientURL(client *api.Client, endpointPath string) string {
	base := strings.TrimRight(client.BaseURL, "/")
	if len(client.DefaultParams) == 0 {
		return base + endpointPath
	}
	query := url.Values{}
	for k, v := range client.DefaultParams {
		query.Set(k, v)
	}
	return base + endpointPath + "?" + query.Encode()
}

func rulesOfFindings(findings []Finding) []string {
	var rules []string
	for _, f := range findings {
		if !slices.Contains(rules, f.Rule) {
			rules = append(rules, f.Rule)
		}
	}
	slices.Sort(rules)
	return rules
}

// ReportDecisionEvents posts audit, warn, block, and override events for a firewall decision.
// Telemetry errors for audit, warn, and block are fail-open. When overrideReason is supplied
// for an overridable block, override telemetry fails closed if policy.OverrideNotifySecurity is true.
func ReportDecisionEvents(
	ctx context.Context,
	client *api.Client,
	policy Policy,
	phase string,
	repo string,
	updates []Update,
	decision Decision,
	overrideReason string,
) (overridden bool, err error) {
	now := time.Now().UTC()
	if len(decision.AuditFindings) > 0 {
		_ = PostEvent(ctx, client, Event{
			Action:         "audit",
			Phase:          phase,
			Repository:     repo,
			PolicyRevision: policy.Revision,
			Rules:          rulesOfFindings(decision.AuditFindings),
			Findings:       decision.AuditFindings,
			Refs:           updates,
			Timestamp:      now,
		})
	}
	if len(decision.WarnFindings) > 0 {
		_ = PostEvent(ctx, client, Event{
			Action:         "warn",
			Phase:          phase,
			Repository:     repo,
			PolicyRevision: policy.Revision,
			Rules:          rulesOfFindings(decision.WarnFindings),
			Findings:       decision.WarnFindings,
			Refs:           updates,
			Timestamp:      now,
		})
	}
	if !decision.Blocked {
		return false, nil
	}

	if overrideReason != "" && decision.OverridableOnly {
		cleanReason, verr := ValidateOverrideReason(overrideReason)
		if verr != nil {
			return false, verr
		}
		postErr := PostEvent(ctx, client, Event{
			Action:         "override",
			Phase:          phase,
			Repository:     repo,
			PolicyRevision: policy.Revision,
			Rules:          decision.OverridableRules,
			Findings:       decision.BlockedFindings,
			OverrideReason: cleanReason,
			Refs:           updates,
			Timestamp:      now,
		})
		if postErr != nil && policy.OverrideNotifySecurity {
			return false, fmt.Errorf("%w: %w", ErrOverrideNotificationRequired, postErr)
		}
		return true, nil
	}

	_ = PostEvent(ctx, client, Event{
		Action:         "block",
		Phase:          phase,
		Repository:     repo,
		PolicyRevision: policy.Revision,
		Rules:          decision.BlockedRules,
		Findings:       decision.BlockedFindings,
		Refs:           updates,
		Timestamp:      now,
	})
	return false, nil
}
