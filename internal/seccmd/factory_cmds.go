package seccmd

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/output"
	"github.com/nullify-platform/cli/internal/scanfile"
)

const (
	ownersUsage      = "/owners [file|repo]"
	logsUsage        = "/logs [--connection ID] [--since 1h] <query>"
	tracesUsage      = "/traces [--connection ID] [--since 1h] <query|trace-id>"
	docsUsage        = "/docs [query | read <doc-id>]"
	blastRadiusUsage = "/blast-radius [repo|node]"
	rulesUsage       = "/rules"
	rememberUsage    = "/remember [--scope org|repo|team|personal|cloud] [--class procedural|semantic] <fact>"
	recipeUsage      = "/recipe [owner/name]"
	budgetUsage      = "/budget"
	firewallUsage    = "/firewall"
	overridesUsage   = "/overrides [git|packages]"
)

var hexTraceIDRe = regexp.MustCompile(`^[0-9a-fA-F]{16,64}$`)

type codeOwnerEntry struct {
	UserID   string `json:"userId,omitempty"`
	Name     string `json:"name,omitempty"`
	Email    string `json:"email,omitempty"`
	Username string `json:"username,omitempty"`
	Role     string `json:"role,omitempty"`
}

func (e *codeOwnerEntry) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	if strings.HasPrefix(trimmed, `"`) {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		e.Name = s
		return nil
	}
	type alias codeOwnerEntry
	var a alias
	if err := json.Unmarshal(data, &a); err != nil {
		return err
	}
	*e = codeOwnerEntry(a)
	return nil
}

func (e codeOwnerEntry) display() string {
	switch {
	case e.Name != "" && e.Username != "":
		return fmt.Sprintf("%s (@%s)", e.Name, strings.TrimPrefix(e.Username, "@"))
	case e.Name != "":
		return e.Name
	case e.Username != "":
		return "@" + strings.TrimPrefix(e.Username, "@")
	case e.Email != "":
		return e.Email
	default:
		return e.UserID
	}
}

func formatOwnerEntries(entries []codeOwnerEntry) string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		if d := strings.TrimSpace(e.display()); d != "" {
			out = append(out, safeCell(d, 80))
		}
	}
	return listOrNone(out)
}

type codeOwnershipResp struct {
	Owners        []codeOwnerEntry `json:"owners"`
	Team          string           `json:"team"`
	Lead          *codeOwnerEntry  `json:"lead"`
	SlackChannel  string           `json:"slackChannel"`
	TicketProject string           `json:"ticketProject"`
	Reviewers     []codeOwnerEntry `json:"reviewers"`
}

// Owners shows the owning team, CODEOWNERS, lead, Slack channel, ticket project,
// and suggested reviewers for a repository or file path.
func (s *Service) Owners(ctx context.Context, line string) (Result, error) {
	words := strings.Fields(line)
	if len(words) > 2 {
		return Result{}, fmt.Errorf("%w: %s", ErrUsage, ownersUsage)
	}

	repo := s.deps.Repo()
	var filePath string
	switch len(words) {
	case 1:
		arg := words[0]
		if looksLikeRepoArg(arg, s.deps.Dir) {
			repo = arg
		} else {
			filePath = arg
		}
	case 2:
		repo, filePath = words[0], words[1]
	}

	if repo == "" {
		return Result{Text: "No git remote here. Pass a repository as owner/name, for example /owners acme/api."}, nil
	}

	c, err := s.deps.Client(ctx)
	if err != nil {
		return Result{}, err
	}

	repoID := repo
	if r, found, err := monitoredRepository(ctx, c, repo); err == nil && found && r.RepositoryID != "" {
		repoID = r.RepositoryID
	}

	params := url.Values{"repositoryId": {repoID}}
	if filePath != "" {
		params.Set("filePath", filePath)
	}
	data, err := doAPIGet(ctx, c, "/admin/code-ownership", params)
	if err != nil {
		return Result{}, fmt.Errorf("read code ownership: %w", err)
	}

	var resp codeOwnershipResp
	if err := json.Unmarshal(data, &resp); err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrUnreadableResponse, err)
	}

	var b strings.Builder
	scope := safeCell(repo, 120)
	if filePath != "" {
		scope += " (" + safeCell(filePath, 160) + ")"
	}
	leadStr := ""
	if resp.Lead != nil {
		leadStr = resp.Lead.display()
	}
	fmt.Fprintf(&b, "Ownership for %s\n", scope)
	fmt.Fprintf(&b, "  Team:           %s\n", safeOrNone(resp.Team))
	fmt.Fprintf(&b, "  Lead:           %s\n", safeOrNone(leadStr))
	fmt.Fprintf(&b, "  CODEOWNERS:     %s\n", formatOwnerEntries(resp.Owners))
	fmt.Fprintf(&b, "  Slack channel:  %s\n", safeOrNone(resp.SlackChannel))
	fmt.Fprintf(&b, "  Ticket project: %s\n", safeOrNone(resp.TicketProject))
	fmt.Fprintf(&b, "  Reviewers:      %s", formatOwnerEntries(resp.Reviewers))
	return Result{Text: b.String()}, nil
}

func looksLikeRepoArg(arg, dir string) bool {
	if strings.HasPrefix(arg, "./") || strings.HasPrefix(arg, "/") || strings.Contains(arg, ".") {
		return false
	}
	if strings.Count(arg, "/") != 1 {
		return false
	}
	if dir != "" {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(arg))); err == nil {
			return false
		}
	}
	return true
}

// Logs queries connected observability providers for recent matching logs.
func (s *Service) Logs(ctx context.Context, line string) (Result, error) {
	connID, since, query, err := parseObservabilityArgs(line, time.Hour, logsUsage)
	if err != nil {
		return Result{}, err
	}
	return s.runObservabilityCmd(ctx, "logs", connID, since, query)
}

// Traces queries distributed traces from connected observability providers.
func (s *Service) Traces(ctx context.Context, line string) (Result, error) {
	connID, since, query, err := parseObservabilityArgs(line, time.Hour, tracesUsage)
	if err != nil {
		return Result{}, err
	}
	if hexTraceIDRe.MatchString(query) {
		query = "trace_id=" + query
	}
	return s.runObservabilityCmd(ctx, "traces", connID, since, query)
}

func parseObservabilityArgs(line string, defaultSince time.Duration, usage string) (connID string, since time.Duration, query string, err error) {
	since = defaultSince
	rest := strings.TrimSpace(line)
	for strings.HasPrefix(rest, "--") {
		flag, after, _ := strings.Cut(rest, " ")
		key, val, inline := strings.Cut(flag, "=")
		if !inline {
			val, after, _ = strings.Cut(strings.TrimSpace(after), " ")
		}
		switch key {
		case "--connection":
			if val == "" {
				return "", 0, "", fmt.Errorf("%w: %s", ErrUsage, usage)
			}
			connID = val
		case "--since":
			d, parseErr := time.ParseDuration(val)
			if parseErr != nil || d <= 0 {
				return "", 0, "", fmt.Errorf("%w: invalid --since duration %q; %s", ErrUsage, val, usage)
			}
			since = d
		default:
			return "", 0, "", fmt.Errorf("%w: unknown flag %s; %s", ErrUsage, key, usage)
		}
		rest = strings.TrimSpace(after)
	}
	if rest == "" {
		return "", 0, "", fmt.Errorf("%w: %s", ErrUsage, usage)
	}
	if len(scanfile.Find(rest)) > 0 {
		return "", 0, "", fmt.Errorf("%w: remove credentials from the query", ErrUsage)
	}
	return connID, since, rest, nil
}

func (s *Service) runObservabilityCmd(ctx context.Context, signal, connID string, since time.Duration, query string) (Result, error) {
	c, err := s.deps.Client(ctx)
	if err != nil {
		return Result{}, err
	}
	if connID == "" {
		resolved, err := discoverObservabilityConnection(ctx, c, signal)
		if err != nil {
			return Result{}, err
		}
		if resolved == "" {
			return Result{Text: "No observability telemetry source is configured for this organization."}, nil
		}
		connID = resolved
	}

	now := time.Now().UTC()
	out, err := c.CreateAdminIntegrationsConnectionsConnectionIdObservabilitySearch(ctx, api.CreateAdminIntegrationsConnectionsConnectionIdObservabilitySearchInput{
		ConnectionID: connID,
		Signal:       signal,
		Query:        query,
		Start:        now.Add(-since).Format(time.RFC3339),
		End:          now.Format(time.RFC3339),
	})
	if err != nil {
		return Result{}, fmt.Errorf("search %s: %w", signal, err)
	}

	var b strings.Builder
	shown := min(len(out.Rows), maxListRows)
	if shown == 0 {
		return Result{Text: fmt.Sprintf("No matching %s found for %q.", signal, safeCell(query, 120))}, nil
	}
	fmt.Fprintf(&b, "%d %s matching %q (connection %s):\n", len(out.Rows), signal, safeCell(query, 80), safeCell(connID, 40))
	for _, row := range out.Rows[:shown] {
		fmt.Fprintf(&b, "  %s\n", formatObservabilityRow(row))
	}
	if out.Limited || len(out.Rows) > shown {
		b.WriteString("Results truncated. Narrow the query or time window with --since.")
	}
	return Result{Text: strings.TrimRight(b.String(), "\n")}, nil
}

func discoverObservabilityConnection(ctx context.Context, c *api.Client, signal string) (string, error) {
	data, err := doAPIGet(ctx, c, "/admin/observability/sources", nil)
	if err != nil {
		return "", fmt.Errorf("list telemetry sources: %w", err)
	}

	type src struct {
		ConnectionID string   `json:"connectionId"`
		ID           string   `json:"id"`
		ProviderID   string   `json:"providerId"`
		Provider     string   `json:"provider"`
		InstanceKey  string   `json:"instanceKey"`
		Name         string   `json:"name"`
		Signals      []string `json:"signals"`
	}
	var env struct {
		Sources     []src `json:"sources"`
		Connections []src `json:"connections"`
	}
	var list []src
	if err := json.Unmarshal(data, &env); err == nil {
		list = env.Sources
		if len(list) == 0 {
			list = env.Connections
		}
	}
	if len(list) == 0 {
		_ = json.Unmarshal(data, &list)
	}

	var fallback string
	for _, item := range list {
		id := cmp.Or(item.ConnectionID, item.ID)
		if id == "" {
			continue
		}
		if fallback == "" {
			fallback = id
		}
		for _, sig := range item.Signals {
			if strings.EqualFold(sig, signal) {
				return id, nil
			}
		}
	}
	return fallback, nil
}

func formatObservabilityRow(row models.EndpointsObservabilitySearchRow) string {
	var parts []string
	if ts := value(row.Timestamp); ts != "" {
		parts = append(parts, safeCell(ts, 40))
	}
	if svc := value(row.Service); svc != "" {
		parts = append(parts, safeCell(svc, 50))
	}
	if traceID := value(row.TraceID); traceID != "" {
		parts = append(parts, "trace="+safeCell(traceID, 48))
	}
	if row.DurationMs != nil {
		parts = append(parts, fmt.Sprintf("%dms", *row.DurationMs))
	}
	if excerpt := value(row.Excerpt); excerpt != "" {
		parts = append(parts, safeCell(excerpt, 180))
	}
	if len(parts) > 0 {
		return strings.Join(parts, "  ")
	}
	return "(empty row)"
}

// Docs lists, searches, or reads Vault runbooks and architecture documents.
func (s *Service) Docs(ctx context.Context, line string) (Result, error) {
	c, err := s.deps.Client(ctx)
	if err != nil {
		return Result{}, err
	}

	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return listVaultDocs(ctx, c)
	}

	first, rest, _ := strings.Cut(trimmed, " ")
	if first == "read" {
		docID := strings.TrimSpace(rest)
		if docID == "" || strings.ContainsAny(docID, " \t") {
			return Result{}, fmt.Errorf("%w: %s", ErrUsage, docsUsage)
		}
		out, err := c.ListContextVaultDocumentDocumentIdText(ctx, api.ListContextVaultDocumentDocumentIdTextInput{
			DocumentID: docID,
			MaxChars:   new(4000),
		})
		if err != nil {
			return Result{}, fmt.Errorf("read vault document: %w", err)
		}
		var b strings.Builder
		fmt.Fprintf(&b, "%s (%s)\n", safeCell(out.FileName, 120), safeCell(out.DocumentID, 64))
		if out.Text == "" {
			b.WriteString("No extracted text available.")
		} else {
			b.WriteString(safeCell(out.Text, 3800))
		}
		if out.Truncated {
			b.WriteString("\n[truncated]")
		}
		return Result{Text: b.String()}, nil
	}

	if len(scanfile.Find(trimmed)) > 0 {
		return Result{}, fmt.Errorf("%w: remove credentials from the search", ErrUsage)
	}
	out, err := c.CreateContextVaultSearch(ctx, api.CreateContextVaultSearchInput{
		Query: trimmed,
		Limit: new(maxListRows),
	})
	if err != nil {
		return Result{}, fmt.Errorf("search vault documents: %w", err)
	}
	if len(out.Results) == 0 {
		return Result{Text: fmt.Sprintf("No Vault documents matched %q.", safeCell(trimmed, 100))}, nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d Vault document matches for %q:\n", len(out.Results), safeCell(trimmed, 80))
	for _, r := range out.Results[:min(len(out.Results), maxListRows)] {
		name := cmp.Or(r.FileName, r.DocumentID)
		docID := r.DocumentID
		snippet := safeCell(r.Text, 160)
		fmt.Fprintf(&b, "  %s  %s  %s\n", safeCell(docID, 36), safeCell(name, 50), snippet)
	}
	b.WriteString("Run /docs read <doc-id> to read a document.")
	return Result{Text: b.String()}, nil
}

func listVaultDocs(ctx context.Context, c *api.Client) (Result, error) {
	out, err := c.ListContextVaultFiles(ctx, api.ListContextVaultFilesInput{Limit: new(20)})
	if err != nil {
		return Result{}, fmt.Errorf("list vault documents: %w", err)
	}
	data, err := json.Marshal(out)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrUnreadableResponse, err)
	}

	var resp struct {
		Files []struct {
			FileID     string `json:"fileId"`
			DocumentID string `json:"documentId"`
			FileName   string `json:"fileName"`
			CreatedAt  string `json:"createdAt"`
		} `json:"files"`
	}
	if err := json.Unmarshal(data, &resp); err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrUnreadableResponse, err)
	}
	if len(resp.Files) == 0 {
		return Result{Text: "No Vault documents uploaded yet."}, nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d Vault documents:\n", len(resp.Files))
	for _, f := range resp.Files[:min(len(resp.Files), maxListRows)] {
		id := cmp.Or(f.DocumentID, f.FileID)
		fmt.Fprintf(&b, "  %s  %s\n", safeCell(id, 36), safeCell(f.FileName, 90))
	}
	b.WriteString("Run /docs read <doc-id> to read a document, or /docs <query> to search.")
	return Result{Text: b.String()}, nil
}

// BlastRadius shows asset graph internet reachability and attack paths for a repository or node.
func (s *Service) BlastRadius(ctx context.Context, line string) (Result, error) {
	words := strings.Fields(line)
	if len(words) > 1 {
		return Result{}, fmt.Errorf("%w: %s", ErrUsage, blastRadiusUsage)
	}

	target := s.deps.Repo()
	if len(words) == 1 {
		target = words[0]
	}
	if target == "" {
		return Result{Text: "No git remote here. Pass a repository or asset node ID, for example /blast-radius acme/api."}, nil
	}

	c, err := s.deps.Client(ctx)
	if err != nil {
		return Result{}, err
	}

	nodeID := target
	nodeLabel := target
	if strings.Contains(target, "/") {
		if ret, err := c.ListContextAssetGraphRetrieve(ctx, api.ListContextAssetGraphRetrieveInput{
			Q:          &target,
			MaxResults: new(5),
		}); err == nil && ret != nil && len(ret.Results) > 0 {
			if id := value(ret.Results[0].NodeID); id != "" {
				nodeID = id
				nodeLabel = cmp.Or(value(ret.Results[0].Name), target)
			}
		}
	}

	var reachData []byte
	reachOut, reachErr := c.ListContextAssetGraphReachability(ctx, api.ListContextAssetGraphReachabilityInput{
		NodeID: &nodeID,
	})
	if reachErr == nil && reachOut != nil {
		reachData, reachErr = json.Marshal(reachOut)
	}

	attackOut, attackErr := c.ListContextAssetGraphAttackPaths(ctx, api.ListContextAssetGraphAttackPathsInput{
		NodeID: &nodeID,
		Limit:  new(maxListRows),
	})
	if reachErr != nil && attackErr != nil {
		return Result{}, fmt.Errorf("read blast radius for %s: %w", safeCell(target, 80), reachErr)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Blast radius for %s (node %s)\n", safeCell(nodeLabel, 100), safeCell(nodeID, 64))
	if reachErr != nil {
		fmt.Fprintf(&b, "  Reachability: unavailable (%v)\n", reachErr)
	} else {
		var reach struct {
			IsInternetFacing bool   `json:"isInternetFacing"`
			Status           string `json:"status"`
			StatusReason     string `json:"statusReason"`
			Path             []any  `json:"path"`
		}
		_ = json.Unmarshal(reachData, &reach)
		exposure := "internal / not internet-facing"
		if reach.IsInternetFacing {
			exposure = "INTERNET-FACING"
		}
		fmt.Fprintf(&b, "  Exposure: %s", exposure)
		if reach.Status != "" {
			fmt.Fprintf(&b, " (%s)", safeCell(reach.Status, 40))
		}
		if len(reach.Path) > 0 {
			fmt.Fprintf(&b, " · %d ingress hops", len(reach.Path))
		}
		b.WriteByte('\n')
		if reach.StatusReason != "" {
			fmt.Fprintf(&b, "  Reason:   %s\n", safeCell(reach.StatusReason, 160))
		}
	}

	if attackErr != nil {
		fmt.Fprintf(&b, "  Attack paths: unavailable (%v)", attackErr)
	} else if attackOut == nil || len(attackOut.AttackPaths) == 0 {
		b.WriteString("  Attack paths: none found")
	} else {
		fmt.Fprintf(&b, "  Attack paths (%d):\n", len(attackOut.AttackPaths))
		for i, p := range attackOut.AttackPaths[:min(len(attackOut.AttackPaths), 5)] {
			chain := strings.Join(p.PathNodeIds, " -> ")
			if chain == "" {
				chain = fmt.Sprintf("%s (%s) -> %s (%s)", p.EntryNodeID, p.EntryNodeKind, p.TerminalNodeID, p.TerminalNodeKind)
			}
			sev := value(p.MaxFindingSeverity)
			if sev != "" {
				fmt.Fprintf(&b, "    %d. [%s] %s (%s)\n", i+1, safeCell(strings.ToUpper(sev), 16), safeCell(chain, 140), safeCell(p.ID, 36))
			} else {
				fmt.Fprintf(&b, "    %d. %s (%s)\n", i+1, safeCell(chain, 140), safeCell(p.ID, 36))
			}
		}
	}
	return Result{Text: strings.TrimRight(b.String(), "\n")}, nil
}

func resolveMemoryRepoAnchors(ctx context.Context, c *api.Client, repo string, includeLegacyName bool) []string {
	repo = strings.TrimSpace(repo)
	if repo == "" {
		return nil
	}
	if c != nil && strings.Contains(repo, "/") {
		_, name, _ := strings.Cut(repo, "/")
		var contextShortMatch string
		if ctxRepos, err := c.ListContextRepositories(ctx, api.ListContextRepositoriesInput{Limit: new(200)}); err == nil && ctxRepos != nil {
			for k, v := range ctxRepos.RepositoryIds {
				if strings.EqualFold(k, repo) && strings.TrimSpace(v) != "" {
					id := strings.TrimSpace(v)
					if includeLegacyName {
						return []string{"repo:" + id, "repo:" + repo}
					}
					return []string{"repo:" + id}
				}
			}
			for _, r := range ctxRepos.Repositories {
				rID := strings.TrimSpace(value(r.ID))
				rName := strings.TrimSpace(value(r.Name))
				if rID == "" {
					continue
				}
				if strings.EqualFold(rName, repo) || strings.EqualFold(rID, repo) {
					if includeLegacyName {
						return []string{"repo:" + rID, "repo:" + repo}
					}
					return []string{"repo:" + rID}
				}
				if strings.EqualFold(rName, name) && contextShortMatch == "" {
					contextShortMatch = rID
				}
			}
		}
		if r, found, err := monitoredRepository(ctx, c, repo); err == nil && found && r.RepositoryID != "" && r.RepositoryID != repo {
			if includeLegacyName {
				return []string{"repo:" + r.RepositoryID, "repo:" + repo}
			}
			return []string{"repo:" + r.RepositoryID}
		}
		if contextShortMatch != "" {
			if includeLegacyName {
				return []string{"repo:" + contextShortMatch, "repo:" + repo}
			}
			return []string{"repo:" + contextShortMatch}
		}
	}
	return []string{"repo:" + repo}
}

func formatGroundRules(gr *models.ModelsManagerGroundRules) []string {
	if gr == nil {
		return nil
	}
	var rules []string
	if gr.DisablePRCreation {
		rules = append(rules, "Automated PR creation is disabled")
	}
	if gr.DisablePRComments {
		rules = append(rules, "Automated PR comments are disabled")
	}
	if gr.DisablePRClosure {
		rules = append(rules, "Automated PR closure is disabled")
	}
	if gr.DisableTicketCreation {
		rules = append(rules, "Automated ticket creation is disabled")
	}
	if gr.DisableTicketComments {
		rules = append(rules, "Automated ticket comments are disabled")
	}
	if gr.DisableTicketClosure {
		rules = append(rules, "Automated ticket closure is disabled")
	}
	if gr.DisableChannelMessages {
		rules = append(rules, "Automated channel messages are disabled")
	}
	if gr.DisableDirectMessages {
		rules = append(rules, "Automated direct messages are disabled")
	}
	if gr.DisableReviewerCandidateSelection != nil && *gr.DisableReviewerCandidateSelection {
		rules = append(rules, "Automated reviewer candidate selection is disabled")
	}
	return rules
}

// Rules displays company and team ways-of-working ground rules.
func (s *Service) Rules(ctx context.Context, line string) (Result, error) {
	if strings.TrimSpace(line) != "" {
		return Result{}, fmt.Errorf("%w: %s", ErrUsage, rulesUsage)
	}
	c, err := s.deps.Client(ctx)
	if err != nil {
		return Result{}, err
	}

	var anchors []string
	if repo := s.deps.Repo(); repo != "" {
		anchors = resolveMemoryRepoAnchors(ctx, c, repo, true)
	}

	orgOut, orgErr := c.ListContextOrganization(ctx, api.ListContextOrganizationInput{})
	grOut, grErr := c.ListManagerGroundrules(ctx, api.ListManagerGroundrulesInput{})
	procedural := models.ModelsMemoryMemoryClassProcedural
	memOut, memErr := c.CreateContextMemoriesSearch(ctx, api.CreateContextMemoriesSearchInput{
		Query:          "ways of working engineering ground rules conventions standards",
		MemoryClass:    &procedural,
		Anchors:        anchors,
		IncludeOrgWide: new(true),
		Limit:          new(maxListRows),
	})
	if orgErr != nil && memErr != nil && grErr != nil {
		return Result{}, fmt.Errorf("read ways of working: %w", memErr)
	}

	var b strings.Builder
	b.WriteString("Ways of working & standing rules\n")
	if orgErr == nil && orgOut != nil {
		var org map[string]any
		if reshape(orgOut, &org) == nil {
			if summary, ok := org["summary"].(string); ok && summary != "" {
				fmt.Fprintf(&b, "\nOrganization: %s\n", safeCell(summary, 300))
			}
		}
	}

	if grErr == nil && grOut != nil && grOut.GroundRules != nil {
		if grLines := formatGroundRules(grOut.GroundRules); len(grLines) > 0 {
			b.WriteString("\nManager ground rules:\n")
			for _, line := range grLines {
				fmt.Fprintf(&b, "- %s\n", line)
			}
		}
	}

	if memErr != nil || memOut == nil || len(memOut.Results) == 0 {
		b.WriteString("\nNo standing procedural rules recorded yet. Use /remember <fact> to add one.")
		return Result{Text: b.String()}, nil
	}

	b.WriteString("\nStanding rules:\n")
	for _, r := range memOut.Results[:min(len(memOut.Results), maxListRows)] {
		title := value(r.Memory.Title)
		content := value(r.Memory.Content)
		if title != "" {
			fmt.Fprintf(&b, "- %s: %s\n", safeCell(title, 60), safeCell(content, 200))
		} else {
			fmt.Fprintf(&b, "- %s\n", safeCell(content, 240))
		}
	}
	return Result{Text: strings.TrimRight(b.String(), "\n")}, nil
}

// Remember returns an approval Proposal to save a scoped cognitive memory.
func (s *Service) Remember(ctx context.Context, line string) (Result, error) {
	scope := models.ModelsMemoryScopeOrganization
	if s.deps.Repo() != "" {
		scope = models.ModelsMemoryScopeRepository
	}
	memClass := models.ModelsMemoryMemoryClassSemantic

	rest := strings.TrimSpace(line)
	for strings.HasPrefix(rest, "--") {
		flag, after, _ := strings.Cut(rest, " ")
		key, val, inline := strings.Cut(flag, "=")
		if !inline {
			val, after, _ = strings.Cut(strings.TrimSpace(after), " ")
		}
		switch key {
		case "--scope":
			switch strings.ToLower(val) {
			case "org", "organization":
				scope = models.ModelsMemoryScopeOrganization
			case "repo", "repository":
				scope = models.ModelsMemoryScopeRepository
			case "team":
				scope = models.ModelsMemoryScope("TEAM")
			case "personal", "user":
				scope = models.ModelsMemoryScope("PERSONAL")
			case "cloud":
				scope = models.ModelsMemoryScopeCloud
			default:
				return Result{}, fmt.Errorf("%w: --scope must be org, repo, team, personal or cloud; %s", ErrUsage, rememberUsage)
			}
		case "--class":
			switch strings.ToLower(val) {
			case "episodic", "procedural", "prospective", "retrieval", "semantic":
				memClass = models.ModelsMemoryMemoryClass(strings.ToLower(val))
			default:
				return Result{}, fmt.Errorf("%w: invalid --class %q; %s", ErrUsage, val, rememberUsage)
			}
		default:
			return Result{}, fmt.Errorf("%w: unknown flag %s; %s", ErrUsage, key, rememberUsage)
		}
		rest = strings.TrimSpace(after)
	}
	if rest == "" {
		return Result{}, fmt.Errorf("%w: %s", ErrUsage, rememberUsage)
	}
	if len(scanfile.Find(rest)) > 0 {
		return Result{}, fmt.Errorf("%w: remove credentials before saving a memory", ErrUsage)
	}

	c, err := s.deps.Client(ctx)
	if err != nil {
		return Result{}, err
	}

	var anchors []string
	if repo := s.deps.Repo(); repo != "" && scope == models.ModelsMemoryScopeRepository {
		anchors = resolveMemoryRepoAnchors(ctx, c, repo, false)
	}

	fact := rest
	return Result{Proposal: &Proposal{
		Title: "Save memory (" + string(scope) + ")",
		Summary: fmt.Sprintf("Save %s memory with scope %s: %q",
			string(memClass), string(scope), safeCell(fact, 200)),
		Apply: func(ctx context.Context) (string, error) {
			out, err := c.CreateContextMemories(ctx, api.CreateContextMemoriesInput{
				Content:       fact,
				MemoryType:    models.ModelsMemoryMemoryTypeKnowledge,
				MemoryClass:   &memClass,
				Scope:         &scope,
				Anchors:       anchors,
				IsUserCreated: new(true),
			})
			if err != nil {
				return "", fmt.Errorf("save memory: %w", err)
			}
			var saved struct {
				Memory struct {
					ID string `json:"id"`
				} `json:"memory"`
				ID string `json:"id"`
			}
			_ = reshape(out, &saved)
			id := cmp.Or(saved.Memory.ID, saved.ID)
			if id != "" {
				return fmt.Sprintf("Saved memory %s (%s).", safeCell(id, 64), string(scope)), nil
			}
			return fmt.Sprintf("Saved memory (%s).", string(scope)), nil
		},
	}}, nil
}

type parsedRecipe struct {
	Name         string `json:"name"`
	ProjectID    string `json:"projectId"`
	Status       string `json:"status"`
	Verified     bool   `json:"verified"`
	SetupCommand string `json:"setupCommand"`
	BuildCommand string `json:"buildCommand"`
	TestCommand  string `json:"testCommand"`
	RunCommand   string `json:"runCommand"`
}

func recipeFromResolution(projectName, projectID string, res models.ModelsExecutionRecipeResolution) (parsedRecipe, bool) {
	if res.Recipe == nil {
		return parsedRecipe{}, false
	}
	rec := parsedRecipe{
		Name:      cmp.Or(projectName, projectID, "default"),
		ProjectID: projectID,
		Status:    cmp.Or(res.Status, res.Recipe.Status),
		Verified:  strings.EqualFold(res.Trust, "verified") || strings.EqualFold(res.Status, "verified"),
	}
	for _, st := range res.Recipe.Steps {
		cmd := strings.TrimSpace(st.Command)
		if cmd == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(st.Phase)) {
		case "setup", "install", "bootstrap", "prepare":
			if rec.SetupCommand == "" {
				rec.SetupCommand = cmd
			}
		case "build", "compile":
			if rec.BuildCommand == "" {
				rec.BuildCommand = cmd
			}
		case "test", "verify", "check":
			if rec.TestCommand == "" {
				rec.TestCommand = cmd
			}
		case "run", "start", "serve":
			if rec.RunCommand == "" {
				rec.RunCommand = cmd
			}
		}
	}
	if rec.SetupCommand == "" && rec.BuildCommand == "" && rec.TestCommand == "" && rec.RunCommand == "" && len(res.Recipe.Steps) > 0 {
		rec.RunCommand = res.Recipe.Steps[0].Command
	}
	return rec, true
}

func decodeRecipesResponse(data []byte) ([]parsedRecipe, error) {
	var resp struct {
		Recipes    []parsedRecipe                          `json:"recipes"`
		Resolution *models.ModelsExecutionRecipeResolution `json:"resolution"`
	}
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, err
	}
	if len(resp.Recipes) > 0 {
		return resp.Recipes, nil
	}
	if resp.Resolution != nil {
		if rec, ok := recipeFromResolution("", "", *resp.Resolution); ok {
			return []parsedRecipe{rec}, nil
		}
	}
	return nil, nil
}

// Recipe displays the verified build, test, and run execution recipe for the current repository.
func (s *Service) Recipe(ctx context.Context, line string) (Result, error) {
	words := strings.Fields(line)
	if len(words) > 1 {
		return Result{}, fmt.Errorf("%w: %s", ErrUsage, recipeUsage)
	}
	repo := s.deps.Repo()
	if len(words) == 1 {
		repo = words[0]
	}
	if repo == "" {
		return Result{Text: "No git remote here. Pass a repository as owner/name, for example /recipe acme/api."}, nil
	}

	c, err := s.deps.Client(ctx)
	if err != nil {
		return Result{}, err
	}

	r, found, err := monitoredRepository(ctx, c, repo)
	if err != nil {
		return Result{}, err
	}
	if !found {
		return Result{Text: notMonitored(output.Cell(repo, 0), "So there is no execution recipe for it.")}, nil
	}

	var recipes []parsedRecipe
	data, err := doAPIGet(ctx, c, "/context/repositories/"+url.PathEscape(r.RepositoryID)+"/execution-recipes", nil)
	if err == nil {
		recipes, err = decodeRecipesResponse(data)
		if err != nil {
			return Result{}, fmt.Errorf("%w: %w", ErrUnreadableResponse, err)
		}
	}
	if len(recipes) == 0 && (err == nil || isHTTPStatus(err, http.StatusNotFound) || isHTTPStatus(err, http.StatusMethodNotAllowed)) {
		if repoOut, repoErr := c.GetContextRepositoriesRepositoryId(ctx, api.GetContextRepositoriesRepositoryIdInput{
			RepositoryID: r.RepositoryID,
		}); repoErr == nil && repoOut != nil {
			for _, p := range repoOut.Repository.Projects {
				pID := strings.TrimSpace(value(p.ID))
				if pID == "" {
					continue
				}
				res, resErr := c.ListContextRepositoriesRepositoryIdProjectsProjectIdExecutionRecipe(ctx, api.ListContextRepositoriesRepositoryIdProjectsProjectIdExecutionRecipeInput{
					RepositoryID: r.RepositoryID,
					ProjectID:    pID,
				})
				if resErr == nil && res != nil {
					if rec, ok := recipeFromResolution(strings.TrimSpace(value(p.Name)), pID, res.Resolution); ok {
						recipes = append(recipes, rec)
					}
				}
			}
			if len(recipes) > 0 {
				err = nil
			}
		}
	}
	if err != nil {
		return Result{}, fmt.Errorf("read execution recipe: %w", err)
	}
	if len(recipes) == 0 {
		return Result{Text: fmt.Sprintf("No execution recipe found for %s yet.", safeCell(repo, 120))}, nil
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Execution recipes for %s:\n", safeCell(repo, 120))
	for _, rec := range recipes[:min(len(recipes), 5)] {
		label := cmp.Or(rec.Name, rec.ProjectID, "default")
		state := rec.Status
		if state == "" {
			if rec.Verified {
				state = "verified"
			} else {
				state = "unverified"
			}
		}
		fmt.Fprintf(&b, "\n[%s · %s]\n", safeCell(label, 60), safeCell(state, 30))
		if rec.SetupCommand != "" {
			fmt.Fprintf(&b, "  setup: %s\n", safeCell(rec.SetupCommand, 160))
		}
		if rec.BuildCommand != "" {
			fmt.Fprintf(&b, "  build: %s\n", safeCell(rec.BuildCommand, 160))
		}
		if rec.TestCommand != "" {
			fmt.Fprintf(&b, "  test:  %s\n", safeCell(rec.TestCommand, 160))
		}
		if rec.RunCommand != "" {
			fmt.Fprintf(&b, "  run:   %s\n", safeCell(rec.RunCommand, 160))
		}
	}
	return Result{Text: strings.TrimRight(b.String(), "\n")}, nil
}

type aiLimitsMe struct {
	UserID                   string   `json:"userId"`
	DailySpentMicrocredits   int64    `json:"dailySpentMicrocredits"`
	DailyLimitMicrocredits   int64    `json:"dailyLimitMicrocredits"`
	MonthlySpentMicrocredits int64    `json:"monthlySpentMicrocredits"`
	MonthlyLimitMicrocredits int64    `json:"monthlyLimitMicrocredits"`
	SoftWarningPct           int      `json:"softWarningPct"`
	EnforcementMode          string   `json:"enforcementMode"`
	SoftWarningActive        bool     `json:"softWarningActive"`
	HardBlocked              bool     `json:"hardBlocked"`
	IsBlocked                bool     `json:"isBlocked"`
	AllowedModels            []string `json:"allowedModels"`
	HasOverride              bool     `json:"hasOverride"`
	OverrideUntil            string   `json:"overrideUntil"`
	DailyResetAt             string   `json:"dailyResetAt"`
	MonthlyResetAt           string   `json:"monthlyResetAt"`
	BySource                 []struct {
		Source              string `json:"source"`
		DailyMicrocredits   int64  `json:"dailyMicrocredits"`
		MonthlyMicrocredits int64  `json:"monthlyMicrocredits"`
	} `json:"bySource"`
	PersonalUsage struct {
		Measured bool `json:"measured"`
	} `json:"personalUsage"`
}

// Budget shows the personal AI usage and limits from GET /admin/ai-limits/me.
func (s *Service) Budget(ctx context.Context, line string) (Result, error) {
	if strings.TrimSpace(line) != "" {
		return Result{}, fmt.Errorf("%w: %s", ErrUsage, budgetUsage)
	}
	c, err := s.deps.Client(ctx)
	if err != nil {
		return Result{}, err
	}

	data, err := doAPIGet(ctx, c, "/admin/ai-limits/me", nil)
	if err != nil {
		return Result{}, fmt.Errorf("read AI budget status: %w", err)
	}

	var lim aiLimitsMe
	if err := json.Unmarshal(data, &lim); err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrUnreadableResponse, err)
	}

	if !lim.PersonalUsage.Measured {
		return Result{Text: output.PersonalUsageNotMeasured}, nil
	}

	var b strings.Builder
	b.WriteString("Personal AI Budget\n")
	fmt.Fprintf(&b, "  Daily:   %s  %s / %s\n", progressBar(lim.DailySpentMicrocredits, lim.DailyLimitMicrocredits, 20), output.Credits(lim.DailySpentMicrocredits), formatCap(lim.DailyLimitMicrocredits))
	fmt.Fprintf(&b, "  Monthly: %s  %s / %s\n", progressBar(lim.MonthlySpentMicrocredits, lim.MonthlyLimitMicrocredits, 20), output.Credits(lim.MonthlySpentMicrocredits), formatCap(lim.MonthlyLimitMicrocredits))

	status := "OK"
	switch {
	case lim.HardBlocked || lim.IsBlocked:
		status = "BLOCKED"
	case lim.SoftWarningActive:
		status = "SOFT WARNING"
	}
	fmt.Fprintf(&b, "  Status:  %s", status)
	if lim.EnforcementMode != "" {
		fmt.Fprintf(&b, " (mode: %s)", safeCell(lim.EnforcementMode, 30))
	}
	b.WriteByte('\n')

	if lim.HasOverride {
		fmt.Fprintf(&b, "  Override: active until %s\n", safeOrNone(lim.OverrideUntil))
	}
	if lim.DailyResetAt != "" || lim.MonthlyResetAt != "" {
		fmt.Fprintf(&b, "  Resets:  daily %s · monthly %s\n", safeOrNone(lim.DailyResetAt), safeOrNone(lim.MonthlyResetAt))
	}
	if len(lim.AllowedModels) > 0 {
		fmt.Fprintf(&b, "  Models:  %s\n", safeListOrNone(lim.AllowedModels))
	}
	if len(lim.BySource) > 0 {
		b.WriteString("  By source:\n")
		for _, src := range lim.BySource {
			fmt.Fprintf(&b, "    %-15s daily %s · monthly %s\n", safeCell(src.Source, 24), output.Credits(src.DailyMicrocredits), output.Credits(src.MonthlyMicrocredits))
		}
	}
	return Result{Text: strings.TrimRight(b.String(), "\n")}, nil
}

// Firewall shows active Package Firewall and Git Firewall policy status and recent overrides.
func (s *Service) Firewall(ctx context.Context, line string) (Result, error) {
	if strings.TrimSpace(line) != "" {
		return Result{}, fmt.Errorf("%w: %s", ErrUsage, firewallUsage)
	}
	c, err := s.deps.Client(ctx)
	if err != nil {
		return Result{}, err
	}

	gitPolicyData, gitErr := doAPIGet(ctx, c, "/admin/git-firewall/policy", nil)
	pkgPolicyData, pkgErr := doAPIGet(ctx, c, "/pkgfirewall/policy", nil)
	if gitErr != nil && pkgErr != nil {
		return Result{}, fmt.Errorf("read firewall policies: %w", gitErr)
	}

	gitOverridesData, _ := doAPIGet(ctx, c, "/admin/git-firewall/events", url.Values{"action": {"override"}, "limit": {"5"}})
	pkgOverridesData, _ := doAPIGet(ctx, c, "/pkgfirewall/overrides", url.Values{"limit": {"5"}})

	var b strings.Builder
	b.WriteString("Firewall Status\n\n")

	b.WriteString("Git Firewall:\n")
	if gitErr != nil {
		fmt.Fprintf(&b, "  Unavailable (%v)\n", gitErr)
	} else {
		type gitPolicyBody struct {
			Revision        int               `json:"revision"`
			Rules           map[string]string `json:"rules"`
			VulnMinSeverity string            `json:"vulnMinSeverity"`
			Destination     string            `json:"destination"`
			Signatures      string            `json:"signatures"`
			Author          string            `json:"author"`
			Committer       string            `json:"committer"`
			ProtectedRefs   string            `json:"protectedRefs"`
			Secrets         string            `json:"secrets"`
			CodeVulns       string            `json:"codeVulns"`
			Dependencies    string            `json:"dependencies"`
			Packages        string            `json:"packages"`
			Integrity       string            `json:"integrity"`
			Automation      string            `json:"automation"`
			Incomplete      string            `json:"incomplete"`
		}
		var gpEnv struct {
			gitPolicyBody
			Policy *gitPolicyBody `json:"policy"`
		}
		_ = json.Unmarshal(gitPolicyData, &gpEnv)
		gp := gpEnv.gitPolicyBody
		if gpEnv.Policy != nil {
			nested := *gpEnv.Policy
			if nested.Revision == 0 {
				nested.Revision = gp.Revision
			}
			if nested.VulnMinSeverity == "" {
				nested.VulnMinSeverity = gp.VulnMinSeverity
			}
			if len(nested.Rules) == 0 {
				nested.Rules = gp.Rules
			}
			gp = nested
		}
		rules := make(map[string]string, len(gp.Rules)+12)
		for k, v := range gp.Rules {
			if v != "" {
				rules[k] = v
			}
		}
		for k, v := range map[string]string{
			"destination":   gp.Destination,
			"signatures":    gp.Signatures,
			"author":        gp.Author,
			"committer":     gp.Committer,
			"protectedRefs": gp.ProtectedRefs,
			"secrets":       gp.Secrets,
			"codeVulns":     gp.CodeVulns,
			"dependencies":  gp.Dependencies,
			"packages":      gp.Packages,
			"integrity":     gp.Integrity,
			"automation":    gp.Automation,
			"incomplete":    gp.Incomplete,
		} {
			if v != "" {
				rules[k] = v
			}
		}
		fmt.Fprintf(&b, "  Revision: %d", gp.Revision)
		if gp.VulnMinSeverity != "" {
			fmt.Fprintf(&b, " · min vuln severity: %s", safeCell(gp.VulnMinSeverity, 20))
		}
		b.WriteByte('\n')
		if len(rules) > 0 {
			keys := make([]string, 0, len(rules))
			for k := range rules {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			var summary []string
			for _, k := range keys {
				summary = append(summary, safeCell(k, 24)+"="+safeCell(rules[k], 24))
			}
			fmt.Fprintf(&b, "  Rules:    %s\n", strings.Join(summary, ", "))
		}
	}

	b.WriteString("\nPackage Firewall:\n")
	if pkgErr != nil {
		fmt.Fprintf(&b, "  Unavailable (%v)\n", pkgErr)
	} else {
		type pkgEcosystemBody struct {
			Enabled         *bool  `json:"enabled"`
			EnforcementTier string `json:"enforcementTier"`
		}
		type pkgPolicyBody struct {
			EnforcementTier   string                      `json:"enforcementTier"`
			VulnBlockSeverity string                      `json:"vulnBlockSeverity"`
			Ecosystems        map[string]pkgEcosystemBody `json:"ecosystems"`
		}
		var ppEnv struct {
			pkgPolicyBody
			Policy *pkgPolicyBody `json:"policy"`
		}
		_ = json.Unmarshal(pkgPolicyData, &ppEnv)
		pp := ppEnv.pkgPolicyBody
		if ppEnv.Policy != nil {
			pp = *ppEnv.Policy
		}
		tier := cmp.Or(pp.EnforcementTier, "configured")
		fmt.Fprintf(&b, "  Enforcement: %s", safeCell(tier, 30))
		if pp.VulnBlockSeverity != "" {
			fmt.Fprintf(&b, " · vuln block >= %s", safeCell(pp.VulnBlockSeverity, 20))
		}
		b.WriteByte('\n')
		if len(pp.Ecosystems) > 0 {
			ecoNames := make([]string, 0, len(pp.Ecosystems))
			for name := range pp.Ecosystems {
				ecoNames = append(ecoNames, name)
			}
			sort.Strings(ecoNames)
			formatted := make([]string, 0, len(ecoNames))
			for _, name := range ecoNames {
				cfg := pp.Ecosystems[name]
				enabled := name != "go" && name != "cargo" && name != "gem" && name != "brew"
				if cfg.Enabled != nil {
					enabled = *cfg.Enabled
				}
				if !enabled {
					continue
				}
				label := name
				if cfg.EnforcementTier != "" {
					label += "(" + cfg.EnforcementTier + ")"
				}
				formatted = append(formatted, label)
			}
			if len(formatted) > 0 {
				fmt.Fprintf(&b, "  Ecosystems:  %s\n", safeListOrNone(formatted))
			}
		}
	}

	overrides := collectFirewallOverrides(gitOverridesData, pkgOverridesData)
	b.WriteString("\nRecent overrides:\n")
	if len(overrides) == 0 {
		b.WriteString("  none")
	} else {
		for _, o := range overrides[:min(len(overrides), 5)] {
			fmt.Fprintf(&b, "  - %s\n", o)
		}
	}
	return Result{Text: strings.TrimRight(b.String(), "\n")}, nil
}

// Overrides audits recent break-glass overrides across Git Firewall and Package Firewall.
func (s *Service) Overrides(ctx context.Context, line string) (Result, error) {
	words := strings.Fields(line)
	if len(words) > 1 {
		return Result{}, fmt.Errorf("%w: %s", ErrUsage, overridesUsage)
	}

	wantGit, wantPkg := true, true
	scopeLabel := "all"
	if len(words) == 1 {
		switch strings.ToLower(words[0]) {
		case "all":
		case "git":
			wantPkg = false
			scopeLabel = "git"
		case "packages", "package", "pkg":
			wantGit = false
			scopeLabel = "packages"
		default:
			return Result{}, fmt.Errorf("%w: %s", ErrUsage, overridesUsage)
		}
	}

	c, err := s.deps.Client(ctx)
	if err != nil {
		return Result{}, err
	}

	var (
		gitData []byte
		pkgData []byte
		gitErr  error
		pkgErr  error
	)
	if wantGit {
		gitData, gitErr = doAPIGet(ctx, c, "/admin/git-firewall/events", url.Values{"action": {"override"}, "limit": {"20"}})
	}
	if wantPkg {
		pkgData, pkgErr = doAPIGet(ctx, c, "/pkgfirewall/overrides", url.Values{"limit": {"20"}})
	}

	if (!wantGit || gitErr != nil) && (!wantPkg || pkgErr != nil) {
		firstErr := gitErr
		if firstErr == nil {
			firstErr = pkgErr
		}
		return Result{}, fmt.Errorf("read firewall overrides: %w", firstErr)
	}

	var rows []overrideAuditRow
	if wantGit && gitErr == nil {
		rows = append(rows, parseGitOverrideRows(gitData)...)
	}
	if wantPkg && pkgErr == nil {
		rows = append(rows, parsePackageOverrideRows(pkgData)...)
	}

	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].parsedAt.IsZero() != rows[j].parsedAt.IsZero() {
			return !rows[i].parsedAt.IsZero()
		}
		if !rows[i].parsedAt.Equal(rows[j].parsedAt) {
			return rows[i].parsedAt.After(rows[j].parsedAt)
		}
		return false
	})

	var b strings.Builder
	if len(rows) == 0 {
		if scopeLabel == "all" {
			b.WriteString("No break-glass firewall overrides recorded.")
		} else {
			fmt.Fprintf(&b, "No %s firewall overrides recorded.", scopeLabel)
		}
	} else {
		shown := rows[:min(len(rows), maxListRows)]
		fmt.Fprintf(&b, "Break-glass Firewall Overrides (%d):\n", len(rows))
		tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
		_, _ = fmt.Fprintln(tw, "  SOURCE\tTIME\tACTOR\tTARGET\tRULE\tREASON")
		for _, r := range shown {
			_, _ = fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\n",
				safeCell(r.source, 12),
				safeOrDash(r.timestamp, 24),
				safeOrDash(r.actor, 28),
				safeOrDash(r.target, 48),
				safeOrDash(r.rule, 28),
				safeOrDash(r.reason, 80),
			)
		}
		_ = tw.Flush()
	}

	if wantGit && gitErr != nil {
		fmt.Fprintf(&b, "\nNote: git firewall overrides unavailable (%v)", gitErr)
	}
	if wantPkg && pkgErr != nil {
		fmt.Fprintf(&b, "\nNote: package firewall overrides unavailable (%v)", pkgErr)
	}
	return Result{Text: strings.TrimRight(b.String(), "\n")}, nil
}

type overrideAuditRow struct {
	source    string
	timestamp string
	parsedAt  time.Time
	actor     string
	target    string
	rule      string
	reason    string
}

func parseGitOverrideRows(data []byte) []overrideAuditRow {
	if len(data) == 0 {
		return nil
	}
	type gitItem struct {
		Rule           string   `json:"rule"`
		Rules          []string `json:"rules"`
		Repository     string   `json:"repository"`
		Reason         string   `json:"reason"`
		OverrideReason string   `json:"overrideReason"`
		Actor          string   `json:"actor"`
		UserEmail      string   `json:"userEmail"`
		UserID         string   `json:"userId"`
		User           string   `json:"user"`
		CreatedAt      string   `json:"createdAt"`
		Timestamp      string   `json:"timestamp"`
	}
	var env struct {
		Events []gitItem `json:"events"`
		Items  []gitItem `json:"items"`
	}
	var items []gitItem
	if json.Unmarshal(data, &env) == nil {
		items = env.Events
		if len(items) == 0 {
			items = env.Items
		}
	}
	if len(items) == 0 {
		_ = json.Unmarshal(data, &items)
	}

	out := make([]overrideAuditRow, 0, len(items))
	for _, e := range items {
		rule := e.Rule
		if rule == "" && len(e.Rules) > 0 {
			rule = strings.Join(e.Rules, ",")
		}
		ts := cmp.Or(e.CreatedAt, e.Timestamp)
		out = append(out, overrideAuditRow{
			source:    "git",
			timestamp: formatOverrideTime(ts),
			parsedAt:  parseOverrideTime(ts),
			actor:     cmp.Or(e.Actor, e.UserEmail, e.User, e.UserID),
			target:    e.Repository,
			rule:      rule,
			reason:    cmp.Or(e.OverrideReason, e.Reason),
		})
	}
	return out
}

func parsePackageOverrideRows(data []byte) []overrideAuditRow {
	if len(data) == 0 {
		return nil
	}
	type pkgItem struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
		Version   string `json:"version"`
		Rule      string `json:"rule"`
		Reason    string `json:"reason"`
		UserID    string `json:"userId"`
		CreatedAt string `json:"createdAt"`
	}
	var env struct {
		Overrides []pkgItem `json:"overrides"`
	}
	var items []pkgItem
	if json.Unmarshal(data, &env) == nil {
		items = env.Overrides
	}
	if len(items) == 0 {
		_ = json.Unmarshal(data, &items)
	}

	out := make([]overrideAuditRow, 0, len(items))
	for _, o := range items {
		target := o.Name
		if o.Ecosystem != "" && o.Name != "" {
			target = o.Ecosystem + "/" + o.Name
		} else if o.Ecosystem != "" {
			target = o.Ecosystem
		}
		if o.Version != "" && target != "" {
			target += "@" + o.Version
		}
		ts := o.CreatedAt
		out = append(out, overrideAuditRow{
			source:    "pkg",
			timestamp: formatOverrideTime(ts),
			parsedAt:  parseOverrideTime(ts),
			actor:     o.UserID,
			target:    target,
			rule:      o.Rule,
			reason:    o.Reason,
		})
	}
	return out
}

func parseOverrideTime(raw string) time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func formatOverrideTime(raw string) string {
	if t := parseOverrideTime(raw); !t.IsZero() {
		return t.Format("2006-01-02 15:04Z")
	}
	return strings.TrimSpace(raw)
}

func safeOrDash(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "-"
	}
	return safeCell(s, maxLen)
}

func collectFirewallOverrides(gitData, pkgData []byte) []string {
	var out []string
	for _, row := range parseGitOverrideRows(gitData) {
		actor := ""
		if row.actor != "" {
			actor = " by " + safeCell(row.actor, 40)
		}
		out = append(out, fmt.Sprintf("[git] %s on %s%s: %s", safeOrNone(row.rule), safeOrNone(row.target), actor, safeOrNone(row.reason)))
	}
	for _, row := range parsePackageOverrideRows(pkgData) {
		actor := ""
		if row.actor != "" {
			actor = " by " + safeCell(row.actor, 40)
		}
		out = append(out, fmt.Sprintf("[pkg] %s%s: %s", safeOrNone(row.target), actor, safeOrNone(row.reason)))
	}
	return out
}

func safeOrNone(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "none"
	}
	return safeCell(s, 120)
}

func safeListOrNone(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			out = append(out, safeCell(trimmed, 80))
		}
	}
	return listOrNone(out)
}

func formatCap(microcredits int64) string {
	if microcredits <= 0 {
		return "unlimited"
	}
	return output.Credits(microcredits)
}

func progressBar(spent, limit int64, width int) string {
	if limit <= 0 {
		return "[" + strings.Repeat("-", width) + "]   n/a"
	}
	pct := float64(spent) / float64(limit)
	filled := int(pct*float64(width) + 0.5)
	if filled < 0 {
		filled = 0
	}
	if filled > width {
		filled = width
	}
	return fmt.Sprintf("[%s%s] %3.0f%%", strings.Repeat("#", filled), strings.Repeat("-", width-filled), pct*100)
}
