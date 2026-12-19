// Package gitfirewall checks outgoing Git objects against a workspace policy.
package gitfirewall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/apierror"
)

// Mode is the action for a matching rule.
type Mode string

const (
	Off               Mode = "off"
	Audit             Mode = "audit"
	Warn              Mode = "warn"
	Monitor           Mode = "monitor"
	BlockWithOverride Mode = "block_with_override"
	Block             Mode = "block"
)

// Valid reports whether m is a supported enforcement tier.
func (m Mode) Valid() bool {
	switch m {
	case Off, Audit, Warn, Monitor, BlockWithOverride, Block:
		return true
	}
	return false
}

// Effective normalizes backward-compatible mode aliases (monitor -> audit).
func (m Mode) Effective() Mode {
	if m == Monitor {
		return Audit
	}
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
	ForcePush              Mode     `json:"forcePush,omitempty"`
	LargeFiles             Mode     `json:"largeFiles,omitempty"`
	MaxFileSizeBytes       int64    `json:"maxFileSizeBytes,omitempty"`
	VulnMinSeverity        string   `json:"vulnMinSeverity,omitempty"`
	ProtectedRefPatterns   []string `json:"protectedRefPatterns,omitempty"`
	OverrideNotifySecurity bool     `json:"overrideNotifySecurity,omitempty"`
	AllowSecretOverride    bool     `json:"allowSecretOverride,omitempty"`
	AllowIntegrityOverride bool     `json:"allowIntegrityOverride,omitempty"`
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
	forcePush := p.ForcePush
	if forcePush == "" {
		forcePush = Off
	}
	largeFiles := p.LargeFiles
	if largeFiles == "" {
		largeFiles = Off
	}
	return map[string]Mode{
		"destination": p.Destination, "signatures": p.Signatures, "author": p.Author,
		"committer": p.Committer, "protectedRefs": p.ProtectedRefs, "secrets": p.Secrets,
		"codeVulns": codeVulns, "dependencies": p.Dependencies, "packages": p.Packages,
		"integrity": p.Integrity, "automation": p.Automation, "incomplete": p.Incomplete,
		"forcePush": forcePush, "largeFiles": largeFiles,
	}
}

func canonicalRuleName(rule string) string {
	switch rule {
	case "code_vulns":
		return "codeVulns"
	case "protected_refs":
		return "protectedRefs"
	case "force_push":
		return "forcePush"
	case "large_files":
		return "largeFiles"
	default:
		return rule
	}
}

// ErrUnavailable means the Nullify server does not serve the Git firewall yet.
var ErrUnavailable = errors.New("the Git firewall is not available on this Nullify server yet. Ask your administrator to check the server version")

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
	if err != nil {
		return Policy{}, errors.New("cannot load the Git firewall policy. Check your sign-in and workspace access")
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
	for _, key := range []string{"codeVulns", "forcePush", "largeFiles"} {
		if val, exists := fields[key]; exists && bytes.Equal(val, []byte("null")) {
			return Policy{}, errPolicy
		}
	}
	if json.Unmarshal(raw, &p) != nil {
		return Policy{}, errPolicy
	}
	if p.CodeVulns == "" {
		p.CodeVulns = Off
	}
	if p.ForcePush == "" {
		p.ForcePush = Off
	}
	if p.LargeFiles == "" {
		p.LargeFiles = Off
	}
	if p.MaxFileSizeBytes < 0 {
		return Policy{}, errPolicy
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
		host, path, ok := strings.Cut(entry, "/")
		if !ok || !validHost(host) || !validPath(path) {
			return Policy{}, errPolicy
		}
	}
	for _, domain := range entries(p.Domains) {
		if !validHost(domain) {
			return Policy{}, errPolicy
		}
	}
	return p, nil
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
	errPolicy = errors.New("invalid or unsupported Git firewall policy")
	dnsName   = regexp.MustCompile(`(?i)^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	pathPart  = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$`)
)

func validHost(host string) bool { return len(host) <= 253 && dnsName.MatchString(host) }

func validPath(path string) bool {
	for part := range strings.SplitSeq(path, "/") {
		if !pathPart.MatchString(part) || strings.HasSuffix(part, ".") {
			return false
		}
	}
	return true
}

// Repository returns a host and repository path without credentials, or an empty string.
func Repository(remote string) string {
	if strings.ContainsAny(remote, "\\%?#\t\r\n ") {
		return ""
	}
	if host, path, ok := strings.Cut(remote, ":"); ok && strings.HasPrefix(host, "git@") && !strings.HasPrefix(path, "/") {
		remote = "ssh://" + host + "/" + path
	}
	u, err := url.Parse(remote)
	if err != nil || !validHost(u.Hostname()) || u.Host != u.Hostname() {
		return ""
	}
	switch u.Scheme {
	case "ssh":
		if u.User == nil || u.User.String() != "git" {
			return ""
		}
	case "https":
		if u.User != nil {
			return ""
		}
	default:
		return ""
	}
	host := strings.ToLower(u.Hostname())
	path := strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(u.Path, "/"), "/"), ".git")
	if !validPath(path) {
		return ""
	}
	parts := strings.Split(path, "/")
	if len(parts) < 2 {
		return ""
	}
	switch host {
	case "github.com", "bitbucket.org":
		if len(parts) != 2 {
			return ""
		}
		path = strings.ToLower(path)
	case "dev.azure.com":
		if len(parts) != 4 || parts[2] != "_git" || u.Scheme != "https" {
			return ""
		}
		path = parts[0] + "/" + parts[1] + "/" + parts[3]
	case "ssh.dev.azure.com":
		if len(parts) != 4 || parts[0] != "v3" || u.Scheme != "ssh" {
			return ""
		}
		host = "dev.azure.com"
		path = strings.Join(parts[1:], "/")
	}
	return host + "/" + path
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
