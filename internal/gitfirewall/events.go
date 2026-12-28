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
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/client"
	"github.com/nullify-platform/cli/internal/firewallcache"
)

const (
	// MinOverrideReasonLen is the minimum required length for a break-glass override justification.
	MinOverrideReasonLen = firewallcache.MinOverrideReasonLen
	// MaxOverrideReasonLen is the maximum allowed length for a break-glass override justification.
	MaxOverrideReasonLen = firewallcache.MaxOverrideReasonLen

	eventPostTimeout       = 5 * time.Second
	maxEventRepoLen        = 512
	maxEventCommandLen     = 128
	maxEventRefNameLen     = 256
	maxEventCommitSHALen   = 128
	maxEventApprovalIDLen  = 128
	maxEventSummaryLen     = 1024
	defaultEventRepository = "local-repo"
)

// ErrInvalidOverrideReason is returned when a break-glass override reason is missing or malformed.
var ErrInvalidOverrideReason = firewallcache.ErrInvalidOverrideReason

// ErrOverrideNotificationRequired is returned when break-glass override telemetry cannot be recorded.
var ErrOverrideNotificationRequired = errors.New("cannot notify Nullify security telemetry of this break-glass override")

var validEventRules = []string{
	"destination",
	"signatures",
	"author",
	"committer",
	"protectedRefs",
	"secrets",
	"codeVulns",
	"dependencies",
	"packages",
	"integrity",
	"automation",
	"incomplete",
}

// Event matches the RecordGitFirewallEventInput payload for POST /admin/git-firewall/events.
type Event struct {
	Repository     string `json:"repository"`
	Command        string `json:"command"`
	RefName        string `json:"refName,omitempty"`
	CommitSHA      string `json:"commitSha,omitempty"`
	Rule           string `json:"rule"`
	Action         string `json:"action"`
	OverrideReason string `json:"overrideReason,omitempty"`
	ApprovalID     string `json:"approvalId,omitempty"`
	Summary        string `json:"summary,omitempty"`
}

// ValidateOverrideReason checks that a break-glass override justification meets length and format rules.
func ValidateOverrideReason(reason string) (string, error) {
	return firewallcache.ValidateOverrideReason(reason)
}

// PostEvent submits one Git firewall audit, warn, block, or override event to Nullify.
func PostEvent(ctx context.Context, apiClient *api.Client, event Event) error {
	if apiClient == nil || apiClient.BaseURL == "" {
		return errors.New("missing Nullify API client")
	}

	event = normalizeEvent(event)
	body, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("encode Developer firewall event for Git: %w", err)
	}

	reqCtx, cancel := context.WithTimeout(ctx, eventPostTimeout)
	defer cancel()

	endpoint := buildClientURL(apiClient, "/admin/git-firewall/events")
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Nullify-CLI/"+api.Version)
	if apiClient.Token != "" {
		if baseParsed, parseErr := url.Parse(apiClient.BaseURL); parseErr == nil && baseParsed.Host != "" {
			host := baseParsed.Host
			if baseParsed.Path != "" && baseParsed.Path != "/" {
				host += strings.TrimRight(baseParsed.Path, "/")
			}
			if client.BearerAllowed(host, req) {
				req.Header.Set("Authorization", "Bearer "+apiClient.Token)
			}
		}
	}

	hc := http.Client{Timeout: eventPostTimeout}
	if apiClient.HTTPClient != nil {
		hc = *apiClient.HTTPClient
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("the Git events endpoint returned HTTP %d", resp.StatusCode)
	}
	if event.Action != "override" {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, 32<<10))
	if err != nil {
		return fmt.Errorf("read Git override receipt: %w", err)
	}
	var receipt struct {
		Stored struct {
			ID string `json:"id"`
			Event
		} `json:"event"`
	}
	if err := json.Unmarshal(data, &receipt); err != nil || strings.TrimSpace(receipt.Stored.ID) == "" || receipt.Stored.Event != event {
		return errors.New("the server did not confirm this Git override")
	}
	return nil
}

func normalizeEvent(ev Event) Event {
	ev.Repository = fallbackEventRepository(ev.Repository)
	ev.Command = sanitizeEventField(ev.Command, maxEventCommandLen)
	if ev.Command == "" {
		ev.Command = "push"
	}
	ev.RefName = sanitizeEventField(ev.RefName, maxEventRefNameLen)
	ev.CommitSHA = sanitizeEventField(ev.CommitSHA, maxEventCommitSHALen)
	ev.Rule = normalizeEventRule(ev.Rule)
	ev.Action = sanitizeEventField(ev.Action, 32)
	ev.OverrideReason = sanitizeEventField(ev.OverrideReason, MaxOverrideReasonLen)
	ev.ApprovalID = sanitizeEventField(ev.ApprovalID, maxEventApprovalIDLen)
	ev.Summary = sanitizeEventField(ev.Summary, maxEventSummaryLen)
	return ev
}

func normalizeEventRule(rule string) string {
	canonical := canonicalRuleName(strings.TrimSpace(rule))
	if slices.Contains(validEventRules, canonical) {
		return canonical
	}
	return "incomplete"
}

func fallbackEventRepository(repo string) string {
	if clean := sanitizeEventField(repo, maxEventRepoLen); clean != "" {
		return clean
	}
	if wd, err := os.Getwd(); err == nil {
		base := sanitizeEventField(filepath.Base(wd), maxEventRepoLen)
		if base != "" && base != "." && base != string(filepath.Separator) && base != "/" {
			return base
		}
	}
	return defaultEventRepository
}

func sanitizeEventField(s string, maxBytes int) string {
	var b strings.Builder
	b.Grow(len(s))
	lastSpace := false
	for _, r := range s {
		if unicode.IsControl(r) {
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		lastSpace = unicode.IsSpace(r)
		b.WriteRune(r)
	}
	clean := strings.TrimSpace(b.String())
	if maxBytes <= 0 || len(clean) <= maxBytes {
		return clean
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(clean[cut]) {
		cut--
	}
	return strings.TrimSpace(clean[:cut])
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
		rule := normalizeEventRule(f.Rule)
		if !slices.Contains(rules, rule) {
			rules = append(rules, rule)
		}
	}
	slices.Sort(rules)
	return rules
}

func summarizeRuleFindings(findings []Finding, rule string) string {
	var parts []string
	for _, f := range findings {
		if normalizeEventRule(f.Rule) != rule {
			continue
		}
		if msg := sanitizeEventField(f.Message, maxEventSummaryLen); msg != "" {
			parts = append(parts, msg)
		}
	}
	return sanitizeEventField(strings.Join(parts, "; "), maxEventSummaryLen)
}

func eventRefAndCommit(updates []Update) (refName, commitSHA string) {
	if len(updates) == 0 {
		return "", ""
	}
	chosen := updates[0]
	for _, u := range updates {
		if !u.Delete() {
			chosen = u
			break
		}
	}
	refName = chosen.Ref
	if !chosen.Delete() && chosen.New != "" {
		commitSHA = chosen.New
	} else {
		commitSHA = chosen.Old
	}
	return refName, commitSHA
}

// ReportDecisionEvents posts audit, warn, block, and override events for a firewall decision,
// emitting one event per violated rule to match the RecordGitFirewallEventInput wire contract.
// Telemetry errors for audit, warn, and block are fail-open. When overrideReason is supplied
// for an overridable block, override telemetry always fails closed if persistence fails.
func ReportDecisionEvents(
	ctx context.Context,
	client *api.Client,
	policy Policy,
	command string,
	repo string,
	updates []Update,
	decision Decision,
	overrideReason string,
) (overridden bool, err error) {
	repository := fallbackEventRepository(repo)
	refName, commitSHA := eventRefAndCommit(updates)

	for _, rule := range rulesOfFindings(decision.AuditFindings) {
		_ = PostEvent(ctx, client, Event{
			Repository: repository,
			Command:    command,
			RefName:    refName,
			CommitSHA:  commitSHA,
			Rule:       rule,
			Action:     "audit",
			Summary:    summarizeRuleFindings(decision.AuditFindings, rule),
		})
	}
	for _, rule := range rulesOfFindings(decision.WarnFindings) {
		_ = PostEvent(ctx, client, Event{
			Repository: repository,
			Command:    command,
			RefName:    refName,
			CommitSHA:  commitSHA,
			Rule:       rule,
			Action:     "warn",
			Summary:    summarizeRuleFindings(decision.WarnFindings, rule),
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
		rules := decision.OverridableRules
		if len(rules) == 0 {
			rules = rulesOfFindings(decision.BlockedFindings)
		}
		if len(rules) == 0 || slices.ContainsFunc(rules, func(rule string) bool { return !approvableRule(rule) }) {
			return false, errors.New("the Developer firewall cannot override this rule")
		}
		for _, rule := range rules {
			postErr := PostEvent(ctx, client, Event{
				Repository:     repository,
				Command:        command,
				RefName:        refName,
				CommitSHA:      commitSHA,
				Rule:           rule,
				Action:         "override",
				OverrideReason: cleanReason,
				Summary:        summarizeRuleFindings(decision.BlockedFindings, rule),
			})
			if postErr != nil {
				return false, fmt.Errorf("%w: %w", ErrOverrideNotificationRequired, postErr)
			}
		}
		return true, nil
	}

	rules := decision.BlockedRules
	if len(rules) == 0 {
		rules = rulesOfFindings(decision.BlockedFindings)
	}
	for _, rule := range rules {
		_ = PostEvent(ctx, client, Event{
			Repository: repository,
			Command:    command,
			RefName:    refName,
			CommitSHA:  commitSHA,
			Rule:       rule,
			Action:     "block",
			Summary:    summarizeRuleFindings(decision.BlockedFindings, rule),
		})
	}
	return false, nil
}
