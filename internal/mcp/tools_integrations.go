package mcp

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/apierror"
)

const (
	defaultKnowledgeSearchLimit = 10
	maxKnowledgeSearchLimit     = 50
	defaultExternalScannerLimit = 50
	maxExternalScannerLimit     = 200
)

var (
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
			mcp.WithDescription("List connected security platforms (CrowdStrike, SentinelOne, Microsoft Defender, Microsoft Sentinel, Cortex XDR, Check Point, Fortinet, Cisco XDR, Splunk ES, AWS/GCP/Cloudflare/Datadog SIEM) and their connection status."),
		),
		func(ctx context.Context, _ mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			if c == nil {
				return toolError(errors.New("API client is not configured")), nil
			}
			return wrapTyped(c.ListAdminIntegrationsConnections(ctx, api.ListAdminIntegrationsConnectionsInput{
				Capability: optionalString("security_platform"),
			}))
		},
	)
}

func registerKnowledgeTools(s *server.MCPServer, c *api.Client) {
	s.AddTool(
		readOnlyTool("nullify_list_knowledge_sources",
			mcp.WithDescription("List connected knowledge base and document sources (Confluence, Notion, SharePoint, Google Drive) configured for the organization."),
		),
		func(ctx context.Context, _ mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			if c == nil {
				return toolError(errors.New("API client is not configured")), nil
			}
			return wrapTyped(c.ListAdminIntegrationsConnections(ctx, api.ListAdminIntegrationsConnectionsInput{
				Capability: optionalString("knowledgebase"),
			}))
		},
	)

	s.AddTool(
		readOnlyTool("nullify_search_knowledge",
			mcp.WithDescription("Run hybrid semantic and lexical search across indexed knowledge base and Vault documents (runbooks, policies, architecture docs, and synced Confluence pages)."),
			mcp.WithString("query", mcp.Required(), mcp.Description("Search query describing the document, policy, runbook, or topic to find")),
			mcp.WithNumber("limit", mcp.Description("Max matching chunks to return (default 10, max 50)")),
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

	s.AddTool(
		readOnlyTool("nullify_get_external_scanner_counts",
			mcp.WithDescription("Get finding counts and facet breakdowns (by severity, comparison status, and review state) for connected external scanners (Wiz, Orca, Snyk, Tenable). Omit provider to aggregate across all connected external scanner integrations."),
			mcp.WithString("provider", mcp.Description("External scanner provider (e.g. Wiz, Orca, Snyk, Tenable). Omit to aggregate across all connected external scanners.")),
			mcp.WithString("severity", mcp.Description("Filter by vendor severity (e.g. CRITICAL, HIGH; comma-separated for multiple)")),
			mcp.WithString("status", mcp.Description("Filter by review state (unreviewed, confirmed_gap, equivalent, noise, scope_difference; comma-separated for multiple)")),
			mcp.WithString("comparison", mcp.Description("Filter by Nullify comparison status (possible_match, candidate_gap, inconclusive, inactive, not_compared; comma-separated for multiple)")),
			mcp.WithString("cve", mcp.Description("Filter by exact advisory ID (e.g. CVE-2024-1234)")),
			mcp.WithBoolean("current_only", mcp.Description("When true, count only findings from the latest import of the current connection and scope")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return handleGetExternalScannerCounts(ctx, c, req.GetArguments())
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

func handleSearchKnowledge(ctx context.Context, c *api.Client, args map[string]any) (*mcp.CallToolResult, error) {
	if c == nil {
		return toolError(errors.New("API client is not configured")), nil
	}

	query := strings.TrimSpace(getStringArg(args, "query"))
	if query == "" {
		return toolError(errors.New("query is required")), nil
	}
	if err := checkSecretInput("query", query); err != nil {
		return toolError(err), nil
	}

	limit, err := boundLimit(getIntArg(args, "limit", 0), defaultKnowledgeSearchLimit, maxKnowledgeSearchLimit)
	if err != nil {
		return toolError(err), nil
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

type externalScannerCountsOutput struct {
	Providers  []string                              `json:"providers"`
	Total      int64                                 `json:"total"`
	Severity   map[string]int64                      `json:"severity,omitempty"`
	Comparison map[string]int64                      `json:"comparison,omitempty"`
	Review     map[string]int64                      `json:"review,omitempty"`
	ByProvider map[string]models.ScannermirrorCounts `json:"byProvider,omitempty"`
	Errors     map[string]string                     `json:"errors,omitempty"`
	Note       string                                `json:"note,omitempty"`
}

func handleGetExternalScannerCounts(ctx context.Context, c *api.Client, args map[string]any) (*mcp.CallToolResult, error) {
	if c == nil {
		return toolError(errors.New("API client is not configured")), nil
	}

	providerArg := strings.TrimSpace(getStringArg(args, "provider"))
	severityArg := strings.TrimSpace(getStringArg(args, "severity"))
	statusArg := strings.TrimSpace(getStringArg(args, "status"))
	comparisonArg := strings.TrimSpace(getStringArg(args, "comparison"))
	cveArg := strings.TrimSpace(getStringArg(args, "cve"))

	if err := checkSecretInputs(
		namedInput{"provider", providerArg},
		namedInput{"severity", severityArg},
		namedInput{"status", statusArg},
		namedInput{"comparison", comparisonArg},
		namedInput{"cve", cveArg},
	); err != nil {
		return toolError(err), nil
	}

	severities := splitCSV(severityArg)
	comparisons, err := normalizeScannerComparisons(splitCSV(comparisonArg))
	if err != nil {
		return toolError(err), nil
	}
	reviews, err := normalizeScannerReviews(splitCSV(statusArg))
	if err != nil {
		return toolError(err), nil
	}

	var currentOnly *bool
	if cur, ok := getBoolArg(args, "current_only"); ok {
		currentOnly = &cur
	}

	providers, note, err := resolveScannerProviders(ctx, c, providerArg, "")
	if err != nil {
		return toolError(err), nil
	}
	if len(providers) == 0 {
		return wrapTyped(&externalScannerCountsOutput{
			Providers: []string{},
			Note:      note,
		}, nil)
	}

	out := &externalScannerCountsOutput{
		Providers:  providers,
		Severity:   map[string]int64{},
		Comparison: map[string]int64{},
		Review:     map[string]int64{},
		ByProvider: map[string]models.ScannermirrorCounts{},
	}

	var providerErrors map[string]string
	var firstRouteMissing error
	succeeded := 0

	for _, prov := range providers {
		counts, countErr := c.ListAdminScannersProviderFindingsCounts(ctx, api.ListAdminScannersProviderFindingsCountsInput{
			Provider:   prov,
			Severity:   severities,
			Comparison: comparisons,
			Review:     reviews,
			Cve:        optionalString(cveArg),
			Current:    currentOnly,
		})
		if countErr != nil {
			if len(providers) == 1 {
				return toolError(countErr), nil
			}
			if isRouteMissing(countErr) && firstRouteMissing == nil {
				firstRouteMissing = countErr
			}
			if providerErrors == nil {
				providerErrors = map[string]string{}
			}
			providerErrors[prov] = countErr.Error()
			continue
		}

		succeeded++
		if counts == nil {
			continue
		}
		out.ByProvider[prov] = *counts
		if counts.Total != nil {
			out.Total += *counts.Total
		}
		for k, v := range counts.Severity {
			out.Severity[k] += v
		}
		for k, v := range counts.Comparison {
			out.Comparison[k] += v
		}
		for k, v := range counts.Review {
			out.Review[k] += v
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

func normalizeScannerReviews(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		lower := strings.ToLower(v)
		if !slices.Contains(externalScannerReviews, lower) {
			return nil, fmt.Errorf("status must be one of %s", strings.Join(externalScannerReviews, ", "))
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
