package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/apierror"
)

const (
	defaultSecurityAlertsLimit  = 50
	maxSecurityAlertsLimit      = 200
	defaultKnowledgeSearchLimit = 10
	maxKnowledgeSearchLimit     = 50
	defaultExternalScannerLimit = 50
	maxExternalScannerLimit     = 200
)

var (
	securityAlertSeverities = []string{
		"critical", "high", "medium", "low", "informational", "unknown",
	}
	securityAlertStatuses = []string{
		"new", "in_progress", "resolved", "unknown",
	}
	externalScannerComparisons = []string{
		"possible_match", "candidate_gap", "inconclusive", "inactive", "not_compared",
	}
	externalScannerReviews = []string{
		"unreviewed", "confirmed_gap", "equivalent", "noise", "scope_difference",
	}
	canonicalScannerProviders = map[string]string{
		"wiz":     "Wiz",
		"orca":    "Orca",
		"snyk":    "Snyk",
		"tenable": "Tenable",
	}
)

func registerSecurityPlatformTools(s *server.MCPServer, c *api.Client) {
	s.AddTool(
		readOnlyTool("nullify_list_security_platforms",
			mcp.WithDescription("List connected security platforms (CrowdStrike, SentinelOne, Microsoft Defender, Microsoft Sentinel, Cortex XDR, Check Point, Fortinet, Cisco XDR, Splunk ES, AWS/GCP/Cloudflare/Datadog SIEM) and whether Nullify receives alerts from each one."),
		),
		func(ctx context.Context, _ mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			data, err := doAPIGet(ctx, c, "/admin/security-platforms/status", nil)
			return wrapRaw(data, err)
		},
	)

	s.AddTool(
		readOnlyTool("nullify_list_security_alerts",
			mcp.WithDescription("List and search stored security alerts across connected security platforms, newest first. Returns alerts, nextCursor for pagination, and sources showing alert-ingestion status."),
			mcp.WithString("connection_id", mcp.Description("Security platform connection ID from nullify_list_security_platforms")),
			mcp.WithString("severity", mcp.Description("Filter by alert severity"), mcp.Enum(securityAlertSeverities...)),
			mcp.WithString("status", mcp.Description("Filter by alert status"), mcp.Enum(securityAlertStatuses...)),
			mcp.WithString("query", mcp.Description("Optional case-insensitive text filter matched against alert title, host, user, provider, vendor alert ID, or cloud asset IDs")),
			mcp.WithString("since", mcp.Description("Only alerts occurring at or after this RFC 3339 timestamp (e.g. 2026-01-01T00:00:00Z)")),
			mcp.WithNumber("limit", mcp.Description("Max alerts per page (default 50, max 200)")),
			mcp.WithString("cursor", mcp.Description("Pagination cursor (nextCursor) from a previous response")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return handleListSecurityAlerts(ctx, c, req.GetArguments())
		},
	)

	s.AddTool(
		readOnlyTool("nullify_lookup_security_host",
			mcp.WithDescription("Look up a host or endpoint by hostname, IP address, host ID, or device identifier across connected security platforms."),
			mcp.WithString("query", mcp.Required(), mcp.Description("Hostname, IP address, host ID, or device identifier to look up")),
			mcp.WithString("connection_id", mcp.Description("Optional security platform connection ID from nullify_list_security_platforms")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return handleLookupSecurityHost(ctx, c, req.GetArguments())
		},
	)
}

func registerKnowledgeSearchTool(s *server.MCPServer, c *api.Client) {
	s.AddTool(
		readOnlyTool("nullify_search_knowledge",
			mcp.WithDescription("Search connected knowledge base and indexed document sources (Confluence, Notion, SharePoint, Google Drive, and Vault documents). Omit connection_id to run hybrid semantic and lexical search across indexed knowledge base documents."),
			mcp.WithString("query", mcp.Required(), mcp.Description("Search query describing the document, policy, runbook, or topic to find")),
			mcp.WithString("connection_id", mcp.Description("Optional knowledge source connection ID to search a specific connected provider directly")),
			mcp.WithNumber("limit", mcp.Description("Max matching chunks or documents to return (default 10, max 50)")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return handleSearchKnowledge(ctx, c, req.GetArguments())
		},
	)
}

func registerExternalScannerTools(s *server.MCPServer, c *api.Client) {
	s.AddTool(
		readOnlyTool("nullify_list_external_scanner_findings",
			mcp.WithDescription("List imported findings from connected external scanners (Wiz, Orca, Snyk, Tenable) and their comparison against Nullify detections. Omit provider to query all connected external scanner integrations."),
			mcp.WithString("provider", mcp.Description("External scanner provider (e.g. Wiz, Orca, Snyk, Tenable). Omit to query all connected external scanners.")),
			mcp.WithString("severity", mcp.Description("Filter by vendor severity (e.g. CRITICAL, HIGH; comma-separated for multiple)")),
			mcp.WithString("status", mcp.Description("Filter by review status (unreviewed, confirmed_gap, equivalent, noise, scope_difference) or vendor finding status (e.g. OPEN, RESOLVED)")),
			mcp.WithString("comparison", mcp.Description("Filter by Nullify comparison status (possible_match, candidate_gap, inconclusive, inactive, not_compared; comma-separated for multiple)")),
			mcp.WithString("search", mcp.Description("Optional CVE/advisory ID (e.g. CVE-2024-1234) or case-insensitive keyword filter")),
			mcp.WithNumber("limit", mcp.Description("Max findings to return (default 50, max 200)")),
			mcp.WithString("cursor", mcp.Description("Pagination cursor (nextCursor) from a previous response when querying a single provider")),
			mcp.WithBoolean("current_only", mcp.Description("When true, return only findings from the latest import of the current connection and scope")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return handleListExternalScannerFindings(ctx, c, req.GetArguments())
		},
	)
}

type namedInput struct {
	field string
	value string
}

func checkSecretInputs(inputs ...namedInput) error {
	for _, in := range inputs {
		if err := checkSecretInput(in.field, in.value); err != nil {
			return err
		}
	}
	return nil
}

func isRouteMissing(err error) bool {
	var apiErr *apierror.APIError
	return errors.As(err, &apiErr) && apiErr.IsRouteMissing()
}

func boundLimit(raw, defaultVal, maxVal int) (int, error) {
	if raw < 0 {
		return 0, errors.New("limit must be at least 1")
	}
	if raw == 0 {
		return defaultVal, nil
	}
	if raw > maxVal {
		return maxVal, nil
	}
	return raw, nil
}

type securityAlertFields struct {
	ID              string `json:"id"`
	ConnectionID    string `json:"connectionId"`
	Provider        string `json:"provider"`
	VendorAlertID   string `json:"vendorAlertId"`
	Title           string `json:"title"`
	Severity        string `json:"severity"`
	Status          string `json:"status"`
	OccurredAt      string `json:"occurredAt"`
	HostID          string `json:"hostId"`
	HostName        string `json:"hostName"`
	HostSerial      string `json:"hostSerial"`
	EntraDeviceID   string `json:"entraDeviceId"`
	User            string `json:"user"`
	CloudProvider   string `json:"cloudProvider"`
	CloudAccountID  string `json:"cloudAccountId"`
	CloudInstanceID string `json:"cloudInstanceId"`
	CloudResourceID string `json:"cloudResourceId"`
	CloudAssetID    string `json:"cloudAssetId"`
}

type securityAlertsEnvelope struct {
	Alerts     []json.RawMessage `json:"alerts"`
	NextCursor string            `json:"nextCursor,omitempty"`
	Sources    json.RawMessage   `json:"sources,omitempty"`
}

func handleListSecurityAlerts(ctx context.Context, c *api.Client, args map[string]any) (*mcp.CallToolResult, error) {
	connID := strings.TrimSpace(getStringArg(args, "connection_id"))
	severity := strings.ToLower(strings.TrimSpace(getStringArg(args, "severity")))
	status := strings.ToLower(strings.TrimSpace(getStringArg(args, "status")))
	query := strings.TrimSpace(getStringArg(args, "query"))
	since := strings.TrimSpace(getStringArg(args, "since"))
	cursor := strings.TrimSpace(getStringArg(args, "cursor"))

	if err := checkSecretInputs(
		namedInput{"query", query},
		namedInput{"connection_id", connID},
		namedInput{"severity", severity},
		namedInput{"status", status},
		namedInput{"since", since},
		namedInput{"cursor", cursor},
	); err != nil {
		return toolError(err), nil
	}
	if severity != "" && !slices.Contains(securityAlertSeverities, severity) {
		return toolError(fmt.Errorf("severity must be one of %s", strings.Join(securityAlertSeverities, ", "))), nil
	}
	if status != "" && !slices.Contains(securityAlertStatuses, status) {
		return toolError(fmt.Errorf("status must be one of %s", strings.Join(securityAlertStatuses, ", "))), nil
	}

	var startParam string
	if since != "" {
		parsed, err := time.Parse(time.RFC3339Nano, since)
		if err != nil {
			return toolError(errors.New("since must be an RFC 3339 timestamp (e.g. 2026-01-01T00:00:00Z)")), nil
		}
		startParam = parsed.UTC().Format(time.RFC3339Nano)
	}

	limit, err := boundLimit(getIntArg(args, "limit", 0), defaultSecurityAlertsLimit, maxSecurityAlertsLimit)
	if err != nil {
		return toolError(err), nil
	}

	params := url.Values{"limit": {strconv.Itoa(limit)}}
	if connID != "" {
		params.Set("connectionId", connID)
	}
	if severity != "" {
		params.Set("severity", severity)
	}
	if startParam != "" {
		params.Set("start", startParam)
	}
	if cursor != "" {
		params.Set("cursor", cursor)
	}

	data, err := doAPIGet(ctx, c, "/admin/security-platforms/alerts", params)
	if err != nil {
		return toolError(err), nil
	}
	if status == "" && query == "" {
		return wrapRaw(data, nil)
	}

	filtered, err := filterSecurityAlerts(data, status, query)
	if err != nil {
		return wrapRaw(data, nil)
	}
	return wrapRaw(filtered, nil)
}

func filterSecurityAlerts(data []byte, status, query string) ([]byte, error) {
	var env securityAlertsEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, err
	}

	qLower := strings.ToLower(query)
	matched := make([]json.RawMessage, 0, len(env.Alerts))
	for _, raw := range env.Alerts {
		var a securityAlertFields
		if err := json.Unmarshal(raw, &a); err != nil {
			continue
		}
		if status != "" && !strings.EqualFold(a.Status, status) {
			continue
		}
		if qLower != "" && !alertMatchesQuery(a, qLower) {
			continue
		}
		matched = append(matched, raw)
	}

	env.Alerts = matched
	return json.Marshal(env)
}

func alertMatchesQuery(a securityAlertFields, qLower string) bool {
	fields := []string{
		a.Title, a.HostName, a.HostID, a.HostSerial, a.EntraDeviceID,
		a.User, a.Provider, a.VendorAlertID,
		a.CloudInstanceID, a.CloudResourceID, a.CloudAssetID,
	}
	for _, f := range fields {
		if f != "" && strings.Contains(strings.ToLower(f), qLower) {
			return true
		}
	}
	return false
}

type correlatedSecurityHost struct {
	ConnectionID    string `json:"connectionId,omitempty"`
	Provider        string `json:"provider,omitempty"`
	HostID          string `json:"hostId,omitempty"`
	HostName        string `json:"hostName,omitempty"`
	HostSerial      string `json:"hostSerial,omitempty"`
	EntraDeviceID   string `json:"entraDeviceId,omitempty"`
	User            string `json:"user,omitempty"`
	CloudProvider   string `json:"cloudProvider,omitempty"`
	CloudAccountID  string `json:"cloudAccountId,omitempty"`
	CloudInstanceID string `json:"cloudInstanceId,omitempty"`
	CloudAssetID    string `json:"cloudAssetId,omitempty"`
	AlertCount      int    `json:"alertCount"`
	LatestAlertAt   string `json:"latestAlertAt,omitempty"`
}

func handleLookupSecurityHost(ctx context.Context, c *api.Client, args map[string]any) (*mcp.CallToolResult, error) {
	query := strings.TrimSpace(getStringArg(args, "query"))
	connID := strings.TrimSpace(getStringArg(args, "connection_id"))

	if query == "" {
		return toolError(errors.New("query is required")), nil
	}
	if err := checkSecretInputs(
		namedInput{"query", query},
		namedInput{"connection_id", connID},
	); err != nil {
		return toolError(err), nil
	}

	params := url.Values{"query": {query}}
	if connID != "" {
		params.Set("connectionId", connID)
	}

	data, err := doAPIGet(ctx, c, "/admin/security-platforms/hosts", params)
	if err == nil {
		return wrapRaw(data, nil)
	}
	if !isRouteMissing(err) {
		return toolError(err), nil
	}

	alertParams := url.Values{"limit": {strconv.Itoa(maxSecurityAlertsLimit)}}
	if connID != "" {
		alertParams.Set("connectionId", connID)
	}
	alertData, alertErr := doAPIGet(ctx, c, "/admin/security-platforms/alerts", alertParams)
	if alertErr != nil {
		return toolError(alertErr), nil
	}

	out, corrErr := correlateHostsFromAlerts(alertData, query)
	if corrErr != nil {
		return toolError(corrErr), nil
	}
	return wrapTyped(out, nil)
}

type hostLookupFallbackOutput struct {
	Query          string                   `json:"query"`
	Hosts          []correlatedSecurityHost `json:"hosts"`
	MatchingAlerts []json.RawMessage        `json:"matchingAlerts"`
	Sources        json.RawMessage          `json:"sources,omitempty"`
	Note           string                   `json:"note"`
}

func correlateHostsFromAlerts(alertData []byte, query string) (*hostLookupFallbackOutput, error) {
	var env securityAlertsEnvelope
	if err := json.Unmarshal(alertData, &env); err != nil {
		return nil, fmt.Errorf("decode security platform alerts: %w", err)
	}

	qLower := strings.ToLower(query)
	byKey := map[string]*correlatedSecurityHost{}
	var order []string
	matchingAlerts := make([]json.RawMessage, 0)

	for _, raw := range env.Alerts {
		var a securityAlertFields
		if err := json.Unmarshal(raw, &a); err != nil {
			continue
		}
		if !alertMatchesQuery(a, qLower) {
			continue
		}
		matchingAlerts = append(matchingAlerts, raw)

		hostKey := hostCorrelationKey(a)
		if hostKey == "" {
			continue
		}
		h, exists := byKey[hostKey]
		if !exists {
			h = &correlatedSecurityHost{
				ConnectionID:    a.ConnectionID,
				Provider:        a.Provider,
				HostID:          a.HostID,
				HostName:        a.HostName,
				HostSerial:      a.HostSerial,
				EntraDeviceID:   a.EntraDeviceID,
				User:            a.User,
				CloudProvider:   a.CloudProvider,
				CloudAccountID:  a.CloudAccountID,
				CloudInstanceID: a.CloudInstanceID,
				CloudAssetID:    a.CloudAssetID,
				LatestAlertAt:   a.OccurredAt,
			}
			byKey[hostKey] = h
			order = append(order, hostKey)
		}
		h.AlertCount++
		if a.OccurredAt > h.LatestAlertAt {
			h.LatestAlertAt = a.OccurredAt
		}
	}

	hosts := make([]correlatedSecurityHost, 0, len(order))
	for _, k := range order {
		hosts = append(hosts, *byKey[k])
	}

	return &hostLookupFallbackOutput{
		Query:          query,
		Hosts:          hosts,
		MatchingAlerts: matchingAlerts,
		Sources:        env.Sources,
		Note:           "Live host lookup is not exposed on this server; results are correlated from stored security-platform alerts.",
	}, nil
}

func hostCorrelationKey(a securityAlertFields) string {
	for _, id := range []string{a.HostID, strings.ToLower(a.HostName), a.HostSerial, a.EntraDeviceID, a.CloudInstanceID, a.CloudAssetID} {
		if id != "" {
			return a.ConnectionID + "|" + id
		}
	}
	return ""
}

func handleSearchKnowledge(ctx context.Context, c *api.Client, args map[string]any) (*mcp.CallToolResult, error) {
	if c == nil {
		return toolError(errors.New("API client is not configured")), nil
	}

	query := strings.TrimSpace(getStringArg(args, "query"))
	connID := strings.TrimSpace(getStringArg(args, "connection_id"))

	if query == "" {
		return toolError(errors.New("query is required")), nil
	}
	if err := checkSecretInputs(
		namedInput{"query", query},
		namedInput{"connection_id", connID},
	); err != nil {
		return toolError(err), nil
	}

	limit, err := boundLimit(getIntArg(args, "limit", 0), defaultKnowledgeSearchLimit, maxKnowledgeSearchLimit)
	if err != nil {
		return toolError(err), nil
	}

	if connID != "" {
		path := "/admin/knowledge/connections/" + url.PathEscape(connID) + "/search"
		data, reqErr := doAPIRequest(ctx, c, http.MethodPost, path, nil, map[string]any{
			"query": query,
			"limit": limit,
		})
		if isRouteMissing(reqErr) {
			return toolError(fmt.Errorf("direct search on knowledge connection %q is unavailable on this server (API error 404); omit connection_id to search indexed knowledge base documents", connID)), nil
		}
		return wrapRaw(data, reqErr)
	}

	return wrapTyped(c.CreateContextVaultSearch(ctx, api.CreateContextVaultSearchInput{
		Query: query,
		Limit: limitPtr(limit),
	}))
}

type externalScannerFindingsOutput struct {
	Providers  []string                    `json:"providers"`
	Entries    []models.ScannermirrorEntry `json:"entries"`
	NextCursor string                      `json:"nextCursor,omitempty"`
	Truncated  bool                        `json:"truncated,omitempty"`
	Runs       []models.ScannermirrorRun   `json:"runs,omitempty"`
	Errors     map[string]string           `json:"errors,omitempty"`
	Note       string                      `json:"note,omitempty"`
}

func handleListExternalScannerFindings(ctx context.Context, c *api.Client, args map[string]any) (*mcp.CallToolResult, error) {
	if c == nil {
		return toolError(errors.New("API client is not configured")), nil
	}

	providerArg := strings.TrimSpace(getStringArg(args, "provider"))
	severityArg := strings.TrimSpace(getStringArg(args, "severity"))
	statusArg := strings.TrimSpace(getStringArg(args, "status"))
	comparisonArg := strings.TrimSpace(getStringArg(args, "comparison"))
	searchArg := strings.TrimSpace(getStringArg(args, "search"))
	cursorArg := strings.TrimSpace(getStringArg(args, "cursor"))

	if err := checkSecretInputs(
		namedInput{"provider", providerArg},
		namedInput{"severity", severityArg},
		namedInput{"status", statusArg},
		namedInput{"comparison", comparisonArg},
		namedInput{"search", searchArg},
		namedInput{"cursor", cursorArg},
	); err != nil {
		return toolError(err), nil
	}

	limit, err := boundLimit(getIntArg(args, "limit", 0), defaultExternalScannerLimit, maxExternalScannerLimit)
	if err != nil {
		return toolError(err), nil
	}

	severities := splitCSV(severityArg)
	comparisons, err := normalizeScannerComparisons(splitCSV(comparisonArg))
	if err != nil {
		return toolError(err), nil
	}

	reviewFilters, clientStatusFilters := classifyScannerStatuses(splitCSV(statusArg))

	var currentOnly *bool
	if cur, ok := getBoolArg(args, "current_only"); ok {
		currentOnly = &cur
	}

	var cveParam *string
	if isAdvisoryID(searchArg) {
		cveParam = optionalString(searchArg)
	}

	providers, note, err := resolveScannerProviders(ctx, c, providerArg, cursorArg)
	if err != nil {
		return toolError(err), nil
	}
	if len(providers) == 0 {
		return wrapTyped(&externalScannerFindingsOutput{
			Providers: []string{},
			Entries:   []models.ScannermirrorEntry{},
			Note:      note,
		}, nil)
	}

	out := &externalScannerFindingsOutput{
		Providers: providers,
		Entries:   make([]models.ScannermirrorEntry, 0),
	}

	var providerErrors map[string]string
	var firstRouteMissing error
	succeeded := 0

	for _, prov := range providers {
		in := api.ListAdminScannersProviderFindingsInput{
			Provider:   prov,
			Severity:   severities,
			Comparison: comparisons,
			Review:     reviewFilters,
			Cve:        cveParam,
			Current:    currentOnly,
		}
		if len(providers) == 1 && cursorArg != "" {
			in.After = optionalString(cursorArg)
		}

		listing, listErr := c.ListAdminScannersProviderFindings(ctx, in)
		if listErr != nil {
			if len(providers) == 1 {
				return toolError(listErr), nil
			}
			if isRouteMissing(listErr) && firstRouteMissing == nil {
				firstRouteMissing = listErr
			}
			if providerErrors == nil {
				providerErrors = map[string]string{}
			}
			providerErrors[prov] = listErr.Error()
			continue
		}

		succeeded++
		if len(providers) == 1 && listing.NextCursor != nil {
			out.NextCursor = *listing.NextCursor
		}
		out.Runs = append(out.Runs, listing.Runs...)
		for _, entry := range listing.Entries {
			if !scannerEntryMatches(entry, clientStatusFilters, searchArg, cveParam != nil) {
				continue
			}
			if len(out.Entries) >= limit {
				out.Truncated = true
				break
			}
			out.Entries = append(out.Entries, entry)
		}
	}

	if succeeded == 0 && firstRouteMissing != nil {
		return toolError(firstRouteMissing), nil
	}
	if len(providerErrors) > 0 {
		out.Errors = providerErrors
	}
	return wrapTyped(out, nil)
}

func normalizeScannerProvider(provider string) string {
	trimmed := strings.TrimSpace(provider)
	if canonical, ok := canonicalScannerProviders[strings.ToLower(trimmed)]; ok {
		return canonical
	}
	return trimmed
}

func normalizeScannerComparisons(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		lower := strings.ToLower(v)
		if !slices.Contains(externalScannerComparisons, lower) {
			return nil, fmt.Errorf("comparison must be one of %s", strings.Join(externalScannerComparisons, ", "))
		}
		out = append(out, lower)
	}
	return out, nil
}

func classifyScannerStatuses(raw []string) (reviewFilters, clientStatusFilters []string) {
	if len(raw) == 0 {
		return nil, nil
	}
	allReviews := true
	lowered := make([]string, 0, len(raw))
	for _, v := range raw {
		l := strings.ToLower(v)
		lowered = append(lowered, l)
		if !slices.Contains(externalScannerReviews, l) {
			allReviews = false
		}
	}
	if allReviews {
		return lowered, nil
	}
	return nil, lowered
}

func isAdvisoryID(s string) bool {
	if s == "" || strings.ContainsAny(s, " \t\n\r") {
		return false
	}
	upper := strings.ToUpper(s)
	return strings.HasPrefix(upper, "CVE-") || strings.HasPrefix(upper, "GHSA-")
}

func resolveScannerProviders(ctx context.Context, c *api.Client, providerArg, cursorArg string) ([]string, string, error) {
	if providerArg != "" {
		return []string{normalizeScannerProvider(providerArg)}, "", nil
	}
	if cursorArg != "" {
		return nil, "", errors.New("cursor requires provider to be set")
	}

	conns, err := c.ListAdminIntegrationsConnections(ctx, api.ListAdminIntegrationsConnectionsInput{
		Capability: optionalString("scanner_source"),
	})
	if err != nil {
		return nil, "", err
	}

	seen := map[string]struct{}{}
	providers := make([]string, 0)
	for _, conn := range conns.Connections {
		if conn.ProviderID == nil || strings.TrimSpace(*conn.ProviderID) == "" {
			continue
		}
		if conn.Status != nil && strings.EqualFold(*conn.Status, "disconnected") {
			continue
		}
		prov := normalizeScannerProvider(*conn.ProviderID)
		if _, dup := seen[prov]; dup {
			continue
		}
		seen[prov] = struct{}{}
		providers = append(providers, prov)
	}
	sort.Strings(providers)

	if len(providers) == 0 {
		return nil, "No external scanner connections (capability=scanner_source) are configured for this organization.", nil
	}
	return providers, "", nil
}

func scannerEntryMatches(entry models.ScannermirrorEntry, clientStatusFilters []string, search string, serverFilteredCVE bool) bool {
	if len(clientStatusFilters) > 0 {
		matchedStatus := false
		entryReview := strings.ToLower(derefStr(entry.Review))
		var findingStatus string
		if entry.Comparison != nil && entry.Comparison.Finding != nil {
			findingStatus = strings.ToLower(derefStr(entry.Comparison.Finding.Status))
		}
		for _, want := range clientStatusFilters {
			if (entryReview != "" && entryReview == want) || (findingStatus != "" && findingStatus == want) {
				matchedStatus = true
				break
			}
		}
		if !matchedStatus {
			return false
		}
	}

	if search == "" || serverFilteredCVE {
		return true
	}

	qLower := strings.ToLower(search)
	if strings.Contains(strings.ToLower(derefStr(entry.ID)), qLower) ||
		strings.Contains(strings.ToLower(derefStr(entry.ReviewNote)), qLower) {
		return true
	}
	if entry.Comparison == nil || entry.Comparison.Finding == nil {
		return false
	}
	f := entry.Comparison.Finding
	fields := []string{
		derefStr(f.ID), derefStr(f.Title), derefStr(f.Description),
		derefStr(f.Package), derefStr(f.RuleID), derefStr(f.Repository),
		derefStr(f.CurrentRepository), derefStr(f.FilePath), derefStr(f.Account),
		derefStr(f.BaseImage), derefStr(f.Provider),
	}
	for _, field := range fields {
		if field != "" && strings.Contains(strings.ToLower(field), qLower) {
			return true
		}
	}
	for _, cve := range f.Cves {
		if strings.Contains(strings.ToLower(cve), qLower) {
			return true
		}
	}
	for _, target := range f.Targets {
		if strings.Contains(strings.ToLower(target), qLower) {
			return true
		}
	}
	return false
}

func derefStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
