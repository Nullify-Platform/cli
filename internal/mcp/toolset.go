package mcp

// ToolSet controls which MCP tools are registered.
type ToolSet string

const (
	// ToolSetDefault is small and read-only. It has the tools that a coding agent
	// needs before it edits a file, adds a package or finishes a change, and the
	// tools that find and explain findings.
	ToolSetDefault  ToolSet = "default"
	ToolSetAll      ToolSet = "all"
	ToolSetMinimal  ToolSet = "minimal"
	ToolSetFindings ToolSet = "findings"
	ToolSetAdmin    ToolSet = "admin"
	// ToolSetDev exposes developer-focused read and local security check tools:
	// file and repository context, execution recipes, memories, ways of working, code
	// ownership, org chart, observability logs and traces, Vault docs, repo
	// findings, package firewall checks, local diff checks, and cloud sandboxes.
	ToolSetDev ToolSet = "dev"
	// ToolSetSec exposes security-engineer read tools across findings, triage,
	// posture, pentests, threats, CSPM, campaigns, attack paths, reachability,
	// ownership, telemetry, memories, sandboxes, and firewall checks.
	ToolSetSec ToolSet = "sec"
	// ToolSetFindingsWrite adds every tool that changes a finding to the findings
	// set: allowlist, fix, ticket, feedback, archive and false positive.
	ToolSetFindingsWrite ToolSet = "findings-write"
	// ToolSetDefaultWrite adds the tools that change state to the default set:
	// the finding tools of findings-write, start a cloud scan, record a threat
	// investigation, save or retract memories, and request an exception for a
	// refused package.
	ToolSetDefaultWrite ToolSet = "default-write"
	// ToolSetSelfhosted reads a self-hosted installation through the
	// kubeconfig: status, health, logs and the licence. It needs no Nullify
	// login. health, doctor, diagnose and migrate_plan create temporary
	// Pods and Jobs, so they have no read-only hint.
	ToolSetSelfhosted ToolSet = "selfhosted"
	// ToolSetSelfhostedWrite adds to the selfhosted set the tools that plan
	// and apply a change, such as an upgrade or a backup.
	ToolSetSelfhostedWrite ToolSet = "selfhosted-write"
)

// ValidToolSets returns all valid tool set names for flag validation.
func ValidToolSets() []string {
	return []string{
		string(ToolSetDefault),
		string(ToolSetAll),
		string(ToolSetMinimal),
		string(ToolSetFindings),
		string(ToolSetAdmin),
		string(ToolSetDev),
		string(ToolSetSec),
		string(ToolSetFindingsWrite),
		string(ToolSetDefaultWrite),
		string(ToolSetSelfhosted),
		string(ToolSetSelfhostedWrite),
	}
}
