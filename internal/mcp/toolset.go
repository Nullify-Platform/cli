package mcp

// ToolSet controls which MCP tools are registered.
type ToolSet string

const (
	ToolSetDefault  ToolSet = "default"
	ToolSetAll      ToolSet = "all"
	ToolSetMinimal  ToolSet = "minimal"
	ToolSetFindings ToolSet = "findings"
	ToolSetAdmin    ToolSet = "admin"
	// ToolSetFindingsWrite adds every tool that changes a finding to the findings
	// set: allowlist, fix, ticket, feedback, archive and false positive.
	ToolSetFindingsWrite ToolSet = "findings-write"
	// ToolSetDefaultWrite adds the tools that change state to the default set:
	// the finding tools of findings-write, start a cloud scan and record a threat
	// investigation.
	ToolSetDefaultWrite ToolSet = "default-write"
)

// ValidToolSets returns all valid tool set names for flag validation.
func ValidToolSets() []string {
	return []string{
		string(ToolSetDefault),
		string(ToolSetAll),
		string(ToolSetMinimal),
		string(ToolSetFindings),
		string(ToolSetAdmin),
		string(ToolSetFindingsWrite),
		string(ToolSetDefaultWrite),
	}
}
