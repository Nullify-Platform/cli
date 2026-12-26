// Package seccmd holds the security slash commands of the Nullify chat: findings, triage reports, fixes, allowlists,
// tickets and the read-only views of vulnerabilities, threats, pentests, campaigns, posture, memories and cloud
// exposure. A command that changes something returns a Proposal, and the change runs only after the user approves it.
package seccmd

import (
	"context"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/lib"
	"github.com/nullify-platform/cli/internal/output"
)

// Result is the output of a command: text to show, a proposal that needs approval, or both. Text is safe to write
// to a terminal.
type Result struct {
	Work     *output.WorkPage
	Posture  string
	Text     string
	Proposal *Proposal
}

// Proposal is a change that the user must approve before it is applied.
type Proposal struct {
	// Title names the change, for example "Apply the fix for <finding title>".
	Title string
	// Summary says what will happen, in plain text.
	Summary string
	// Diff is the unified diff of the change. It is empty when the change is not a file change.
	Diff string
	// Apply makes the change. Call it only after the user approves. It returns the text to show.
	Apply func(ctx context.Context) (string, error)
}

// Command is one slash command.
type Command struct {
	Name        string
	Usage       string
	Description string
	Aliases     []string
	Run         func(ctx context.Context, args string) (Result, error)
}

// Deps are the dependencies of the commands.
type Deps struct {
	// Client returns the API client of the organisation of the session.
	Client func(ctx context.Context) (*api.Client, error)
	// Repo returns the owner/name of the repository of the working directory from its git remote, or "" when there
	// is none. Nil means the git remote of the working directory.
	Repo func() string
	// Dir is the directory where /fix runs git. Empty means the working directory.
	Dir string
}

// Service runs the commands.
type Service struct {
	deps Deps
}

// New returns a Service. A nil Deps.Repo reads the git remote of the working directory.
func New(deps Deps) *Service {
	if deps.Repo == nil {
		deps.Repo = lib.DetectRepoFullNameFromGit
	}
	return &Service{deps: deps}
}

// Commands returns the slash commands in the order that help shows them.
func (s *Service) Commands() []Command {
	return []Command{
		{Name: "findings", Usage: "/findings [--all] [--type T] [--severity S] [--status S] [--page N] [path]", Description: "List the open findings of this repository, a file or a folder", Run: s.Findings},
		{Name: "triage", Usage: "/triage <finding id>", Description: "Show the triage report of a finding", Run: s.Triage},
		{Name: "fix", Usage: "/fix <finding id>", Description: "Apply the autofix of a finding to your working tree, or request one", Run: s.Fix},
		{Name: "allowlist", Usage: "/allowlist <finding id> [--as fixed|accepted-risk|false-positive|other] <reason>", Description: "Allowlist a finding, after you approve", Run: s.Allowlist},
		{Name: "ticket", Usage: "/ticket <finding id>", Description: "Create a ticket for a finding, after you approve", Run: s.Ticket},
		{Name: "repo", Usage: "/repo [owner/name]", Description: "Explore repository context, projects and linked cloud accounts", Run: s.repositoryContext},
		{Name: "network", Usage: "/network <account id>", Description: "Review stored cloud network exposure counts and coverage", Run: s.network},
		{Name: "exposure", Usage: "/exposure <finding id>", Description: "Show whether the cloud resource of a finding is exposed", Run: s.Exposure},
		{Name: "vuln", Usage: "/vuln <CVE id>", Description: "Look up a vulnerability and where it affects your organisation", Aliases: []string{"cve"}, Run: s.Vuln},
		{Name: "sbom", Usage: "/sbom", Description: "Show the software bill of materials of this repository", Run: s.SBOM},
		{Name: "posture", Usage: "/posture [--all]", Description: "Summarise open findings for this repository or the organisation", Run: s.Posture},
		{Name: "threats", Usage: "/threats", Description: "List recent threat investigations", Run: s.Threats},
		{Name: "pentest", Usage: "/pentest [application id]", Description: "Show recent pentests, or the readiness and estimate of an application", Run: s.Pentest},
		{Name: "inbox", Aliases: []string{"actions", "action-items"}, Usage: "/inbox [reviews | id | --state waiting|active|snoozed --team ID --page N]", Description: "Review visible open action items by priority", Run: s.Inbox},
		{Name: "tickets", Usage: "/tickets [--source auto|linear|github]", Description: "Your urgent and high priority tickets", Run: s.tickets},
		{Name: "reviews", Usage: "/reviews [--page N --limit N]", Description: "Open GitHub PRs requesting your review via gh", Run: func(ctx context.Context, args string) (Result, error) { return s.queueView(ctx, "reviews", args) }},
		{Name: "activity", Usage: "/activity [--page N]", Description: "Show recent organisation events", Run: s.Activity},
		{Name: "campaigns", Usage: "/campaigns [id | --page N]", Description: "List remediation campaigns", Run: s.Campaigns},
		{Name: "search", Usage: "/search [--source all|memories|assets|findings|documents|tickets] <query>", Description: "Search memories, assets, findings and documents or look up tickets", Run: s.search},
		{Name: "integrations", Usage: "/integrations [slack|linear]", Description: "Check connections, browse Slack channels or list Linear teams", Run: s.integrations},
		{Name: "memories", Usage: "/memories [query]", Description: "List or search your organisation's memories", Run: s.Memories},
		{Name: "owners", Usage: ownersUsage, Description: "Show owning team, CODEOWNERS, Slack channel, ticket project and reviewers", Run: s.Owners},
		{Name: "logs", Usage: logsUsage, Description: "Query connected observability providers for recent matching logs", Run: s.Logs},
		{Name: "traces", Usage: tracesUsage, Description: "Query distributed traces from connected observability providers", Run: s.Traces},
		{Name: "docs", Usage: docsUsage, Description: "List, search or read Vault runbooks and architecture docs", Run: s.Docs},
		{Name: "blast-radius", Usage: blastRadiusUsage, Description: "Show asset graph internet reachability and attack paths", Run: s.BlastRadius},
		{Name: "rules", Usage: rulesUsage, Description: "Show company and team ways-of-working ground rules", Run: s.Rules},
		{Name: "remember", Usage: rememberUsage, Description: "Save a scoped cognitive memory, after you approve", Run: s.Remember},
		{Name: "recipe", Usage: recipeUsage, Description: "Display the verified build, test and run execution recipe for this repository", Run: s.Recipe},
		{Name: "budget", Usage: budgetUsage, Description: "Show your personal AI usage and limits in credits", Run: s.Budget},
		{Name: "firewall", Usage: firewallUsage, Description: "Show active Package Firewall and Git Firewall policy status and recent overrides", Run: s.Firewall},
		{Name: "overrides", Usage: overridesUsage, Description: "Show recent Git Firewall and Package Firewall break-glass overrides", Run: s.Overrides},
	}
}
