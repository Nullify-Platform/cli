// Package gitfirewall checks outgoing Git objects against a workspace policy.
package gitfirewall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/apierror"
	"github.com/nullify-platform/cli/internal/lib"
)

// Mode is the action for a matching rule.
type Mode string

const (
	Off               Mode = "off"
	Audit             Mode = "audit"
	Warn              Mode = "warn"
	BlockWithOverride Mode = "block_with_override"
	Block             Mode = "block"
)

// Valid reports whether m is a supported enforcement tier.
func (m Mode) Valid() bool {
	switch m {
	case Off, Audit, Warn, BlockWithOverride, Block:
		return true
	}
	return false
}

// Effective returns m, defaulting an empty mode to Off.
func (m Mode) Effective() Mode {
	if m == "" {
		return Off
	}
	return m
}

// Enabled reports whether the rule is active in any tier.
func (m Mode) Enabled() bool {
	return m.Effective() != Off
}

// Blocking reports whether the rule blocks execution unless overridden or approved.
func (m Mode) Blocking() bool {
	eff := m.Effective()
	return eff == Block || eff == BlockWithOverride
}

// Overridable reports whether the rule permits break-glass override with a reason.
func (m Mode) Overridable() bool {
	return m.Effective() == BlockWithOverride
}

// Policy is the workspace Git firewall policy.
type Policy struct {
	Revision               int64    `json:"-"`
	Version                int      `json:"version"`
	Kind                   string   `json:"kind"`
	Owners                 string   `json:"owners"`
	Domains                string   `json:"domains"`
	Destination            Mode     `json:"destination"`
	Signatures             Mode     `json:"signatures"`
	Author                 Mode     `json:"author"`
	Committer              Mode     `json:"committer"`
	ProtectedRefs          Mode     `json:"protectedRefs"`
	Secrets                Mode     `json:"secrets"`
	CodeVulns              Mode     `json:"codeVulns,omitempty"`
	Dependencies           Mode     `json:"dependencies"`
	Packages               Mode     `json:"packages"`
	Integrity              Mode     `json:"integrity"`
	Automation             Mode     `json:"automation"`
	Incomplete             Mode     `json:"incomplete"`
	VulnMinSeverity        string   `json:"vulnMinSeverity,omitempty"`
	ProtectedRefPatterns   []string `json:"protectedRefPatterns,omitempty"`
	OverrideNotifySecurity bool     `json:"overrideNotifySecurity,omitempty"`

	warnIncomplete bool
}

// ForPersonalDevice returns the policy for a computer that the organisation does not manage. A check that cannot finish
// is a warning there, because it shows no problem in the change.
func (p Policy) ForPersonalDevice() Policy {
	p.warnIncomplete = true
	return p
}

// Change holds one path at one outgoing commit. Empty object IDs mean absent files.
type Change struct {
	Commit, Path, OldOID, NewOID string
	Before, After                []byte
}

// Finding names a policy rule and a message safe for terminal output.
type Finding struct {
	Rule, Message string
}

// Check inspects the complete set of changes in a push or commit.
type Check func(context.Context, []Change) ([]Finding, error)

func (p Policy) modes() map[string]Mode {
	codeVulns := p.CodeVulns
	if codeVulns == "" {
		codeVulns = Off
	}
	return map[string]Mode{
		"destination": p.Destination, "signatures": p.Signatures, "author": p.Author,
		"committer": p.Committer, "protectedRefs": p.ProtectedRefs, "secrets": p.Secrets,
		"codeVulns": codeVulns, "dependencies": p.Dependencies, "packages": p.Packages,
		"integrity": p.Integrity, "automation": p.Automation, "incomplete": p.Incomplete,
	}
}

func canonicalRuleName(rule string) string {
	return rule
}

// ErrUnavailable means the Nullify server does not serve the Git firewall yet.
var ErrUnavailable = errors.New("this server does not offer Developer firewall checks for Git. Ask your administrator to check the server version")

// ErrPlanDisabled means the workspace plan excludes Git firewall checks.
var ErrPlanDisabled = errors.New("the Git firewall is disabled because the workspace plan does not include it")

// FetchPolicy reads the policy from the authenticated tenant only. It returns ErrUnavailable when the server does not
// have the policy route.
func FetchPolicy(ctx context.Context, client *api.Client) (Policy, error) {
	c := *client
	hc := *c.HTTPClient
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c.HTTPClient = &hc
	data, err := c.GetRaw(ctx, "/admin/git-firewall/policy")
	var apiErr *apierror.APIError
	if errors.As(err, &apiErr) && apiErr.IsRouteMissing() {
		return Policy{}, ErrUnavailable
	}
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusForbidden {
		switch apiErr.Message {
		case "permission denied: this feature is off for the organization: git_firewall: Not in your plan.",
			"permission denied: workspace plan does not include Git firewall":
			return Policy{}, ErrPlanDisabled
		}
		return Policy{}, errors.New("access denied to Developer firewall checks for Git (HTTP 403). Check your sign-in and workspace access. Ask your administrator to confirm your role and firewall subscription")
	}
	if err != nil {
		return Policy{}, errors.New("cannot load the Git policy. Check your sign-in and workspace access")
	}
	return decodePolicy(data)
}

func uniqueFields(data []byte) (map[string]json.RawMessage, bool) {
	d := json.NewDecoder(bytes.NewReader(data))
	if open, err := d.Token(); err != nil || open != json.Delim('{') {
		return nil, false
	}
	fields := make(map[string]json.RawMessage)
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok || fields[name] != nil {
			return nil, false
		}
		var raw json.RawMessage
		if d.Decode(&raw) != nil {
			return nil, false
		}
		fields[name] = raw
	}
	close, err := d.Token()
	return fields, err == nil && close == json.Delim('}') && d.Decode(new(any)) == io.EOF
}

func decodePolicy(data []byte) (Policy, error) {
	if len(data) > 65536 {
		return Policy{}, errPolicy
	}
	envelope, ok := uniqueFields(data)
	if !ok {
		return Policy{}, errPolicy
	}
	var p Policy
	if json.Unmarshal(envelope["revision"], &p.Revision) != nil || p.Revision < 0 || bytes.Equal(envelope["revision"], []byte("null")) {
		return Policy{}, errPolicy
	}
	raw := envelope["policy"]
	fields, ok := uniqueFields(raw)
	requiredKeys := []string{
		"version", "kind", "owners", "domains",
		"destination", "signatures", "author", "committer", "protectedRefs",
		"secrets", "dependencies", "packages", "integrity", "automation", "incomplete",
	}
	if !ok {
		return Policy{}, errPolicy
	}
	for _, key := range requiredKeys {
		if fields[key] == nil || bytes.Equal(fields[key], []byte("null")) {
			return Policy{}, errPolicy
		}
	}
	if val, exists := fields["codeVulns"]; exists && bytes.Equal(val, []byte("null")) {
		return Policy{}, errPolicy
	}
	if json.Unmarshal(raw, &p) != nil {
		return Policy{}, errPolicy
	}
	if fields["overrideNotifySecurity"] == nil {
		p.OverrideNotifySecurity = true
	}
	if p.CodeVulns == "" {
		p.CodeVulns = Off
	}
	if p.Kind != "git-firewall-policy" || p.Version != 1 || len(p.Owners) > 4096 || len(p.Domains) > 2048 {
		return Policy{}, errPolicy
	}
	for _, mode := range p.modes() {
		if !mode.Valid() {
			return Policy{}, errPolicy
		}
	}
	if !validVulnMinSeverity(p.VulnMinSeverity) {
		return Policy{}, errPolicy
	}
	if len(p.ProtectedRefPatterns) > 64 {
		return Policy{}, errPolicy
	}
	for _, pat := range p.ProtectedRefPatterns {
		if pat == "" || len(pat) > 256 || strings.ContainsAny(pat, "\x00\r\n") {
			return Policy{}, errPolicy
		}
	}
	if p.Destination != Off && p.Owners == "" || (p.Author != Off || p.Committer != Off) && p.Domains == "" {
		return Policy{}, errPolicy
	}
	for _, entry := range entries(p.Owners) {
		if !validOwner(entry) {
			return Policy{}, errPolicy
		}
	}
	for _, domain := range entries(p.Domains) {
		if !validDomain(domain) {
			return Policy{}, errPolicy
		}
	}
	return p.withRequiredBlocks(), nil
}

func (p Policy) withRequiredBlocks() Policy {
	p.Secrets = Block
	p.Incomplete = Block
	if p.Integrity == BlockWithOverride {
		p.Integrity = Block
	}
	return p
}

func entries(value string) []string {
	if value == "" {
		return nil
	}
	items := strings.Split(value, ",")
	for i := range items {
		items[i] = strings.TrimSpace(items[i])
	}
	return items
}

var (
	errPolicy   = errors.New("invalid or unsupported Git policy")
	emailDomain = regexp.MustCompile(`(?i)^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

	// The Nullify server and the web app check owner entries with the same two patterns. testdata/owners.json has the
	// cases that all three share.
	ownerHost = regexp.MustCompile(`(?i)^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*|\[[0-9a-f:.]{2,45}\])` +
		`(?::(?:[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5]))?$`)
	ownerPart = regexp.MustCompile(`^~?(?:[a-zA-Z0-9_.-][a-zA-Z0-9_. -]*)?[a-zA-Z0-9_-]$`)
)

func validDomain(domain string) bool { return len(domain) <= 253 && emailDomain.MatchString(domain) }

// validOwner reports whether entry is a host, with an optional port, and a path.
func validOwner(entry string) bool {
	host, path, ok := strings.Cut(entry, "/")
	if !ok || len(host) > 253 || !ownerHost.MatchString(host) {
		return false
	}
	for part := range strings.SplitSeq(path, "/") {
		if !ownerPart.MatchString(part) {
			return false
		}
	}
	return true
}

// Repository returns the host and the repository path of an https or ssh address, or an empty string for another
// address and for an address with a password. The host has a port when the port is not the default.
func Repository(remote string) string {
	r, ok := lib.ParseRemote(remote)
	if !ok || len(r.Path) < 2 || r.Password {
		return ""
	}
	switch {
	case r.Scheme == "https":
	case r.Scheme == "ssh" && r.User == "git":
	default:
		return ""
	}

	path := strings.Join(r.Path, "/")
	organization, project, name, azure := r.Azure()
	switch r.Host {
	case "github.com", "bitbucket.org":
		if len(r.Path) != 2 {
			return ""
		}
		path = strings.ToLower(path)
	case "dev.azure.com":
		if !azure || len(r.Path) != 4 {
			return ""
		}
		path = organization + "/" + project + "/" + name
	default:
		if azure {
			path = strings.Join(slices.Delete(slices.Clone(r.Path), len(r.Path)-2, len(r.Path)-1), "/")
		}
	}

	repo := r.Host + "/" + path
	if !validOwner(repo) {
		return ""
	}
	return repo
}

func approved(repo, owners string) bool {
	parts := strings.Split(repo, "/")
	if len(parts) < 3 {
		return false
	}
	owner := strings.Join(parts[:len(parts)-1], "/")
	for _, entry := range entries(owners) {
		host, path, _ := strings.Cut(entry, "/")
		host = strings.ToLower(host)
		if host == "github.com" || host == "bitbucket.org" {
			path = strings.ToLower(path)
		}
		if host+"/"+path == owner {
			return true
		}
	}
	return false
}

func employee(email, domains string) bool {
	user, domain, ok := strings.Cut(email, "@")
	return ok && user != "" && !strings.ContainsAny(email, "<> \t\r\n") && slices.Contains(entries(strings.ToLower(domains)), strings.ToLower(domain))
}

func validVulnMinSeverity(sev string) bool {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "", "critical", "high", "medium", "low":
		return true
	}
	return false
}

func severityLevel(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}
