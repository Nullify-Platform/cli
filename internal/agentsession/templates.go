package agentsession

import (
	"fmt"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/agentwire"
)

// Template defines an opinionated start of a sandbox session.
type Template struct {
	Name                      string `json:"name"`
	Mode                      string `json:"mode"`
	DefaultBudgetMicrocredits int64  `json:"defaultBudgetMicrocredits"`
	Description               string `json:"description"`
	PromptPrefix              string `json:"promptPrefix"`
	SelfContained             bool   `json:"selfContained,omitempty"`
}

var builtinTemplates = []Template{
	{
		Name:                      "bugfix",
		Mode:                      agentwire.ModeCoding,
		DefaultBudgetMicrocredits: 3_000_000,
		Description:               "Reproduce a bug, add a regression test, apply a minimal fix, and verify tests pass.",
		PromptPrefix:              "Investigate and fix the reported bug. First reproduce the issue with a focused regression test, implement the minimal root-cause fix following repository conventions, and run the affected test suite to confirm everything passes.",
		SelfContained:             false,
	},
	{
		Name:                      "feature",
		Mode:                      agentwire.ModeCoding,
		DefaultBudgetMicrocredits: 5_000_000,
		Description:               "Design and implement a feature with tests and build/lint verification.",
		PromptPrefix:              "Design and implement the requested feature following repository conventions and existing patterns. Keep changes scoped, add comprehensive unit tests covering edge cases, and run build, lint, and unit test checks.",
		SelfContained:             false,
	},
	{
		Name:                      "security-audit",
		Mode:                      agentwire.ModeSecurity,
		DefaultBudgetMicrocredits: 5_000_000,
		Description:               "Audit the repository for auth, injection, secrets, dependency, and configuration vulnerabilities.",
		PromptPrefix:              "Perform a thorough security audit of this repository focusing on authentication and authorization boundaries, injection flaws, hardcoded secrets, insecure defaults, and vulnerable dependencies. Report concrete, verified findings with file paths, exploit scenarios, and remediation guidance.",
		SelfContained:             true,
	},
	{
		Name:                      "pr-review",
		Mode:                      agentwire.ModeSecurity,
		DefaultBudgetMicrocredits: 3_000_000,
		Description:               "Review the current branch changes for correctness, security flaws, regressions, and test gaps.",
		PromptPrefix:              "Review the changes on the current branch against the base branch for correctness bugs, security vulnerabilities, race conditions, API contract mismatches, and missing tests. Summarize actionable findings with file references and concrete fixes.",
		SelfContained:             true,
	},
	{
		Name:                      "dep-upgrade",
		Mode:                      agentwire.ModeCoding,
		DefaultBudgetMicrocredits: 4_000_000,
		Description:               "Upgrade outdated or vulnerable dependencies, update lockfiles, and verify tests pass.",
		PromptPrefix:              "Identify outdated or vulnerable dependencies in this repository, upgrade them safely while minimizing breaking changes, regenerate lockfiles, and verify that the build and test suite pass.",
		SelfContained:             true,
	},
}

// Templates returns all built-in templates in canonical order.
func Templates() []Template {
	return slices.Clone(builtinTemplates)
}

// TemplateNames returns the names of all built-in templates.
func TemplateNames() []string {
	names := make([]string, len(builtinTemplates))
	for i, t := range builtinTemplates {
		names[i] = t.Name
	}
	return names
}

// LookupTemplate finds a built-in template by name (case-insensitive).
func LookupTemplate(name string) (Template, bool) {
	needle := strings.ToLower(strings.TrimSpace(name))
	for _, t := range builtinTemplates {
		if t.Name == needle {
			return t, true
		}
	}
	return Template{}, false
}

// BuildPrompt combines the template prefix with an optional user prompt.
// Templates that are not self-contained require a non-empty user prompt.
func (t Template) BuildPrompt(userPrompt string) (string, error) {
	trimmed := strings.TrimSpace(userPrompt)
	if trimmed == "" {
		if !t.SelfContained {
			return "", fmt.Errorf("%w: a prompt is required for template %q", ErrStart, t.Name)
		}
		return t.PromptPrefix, nil
	}
	if strings.TrimSpace(t.PromptPrefix) == "" {
		return trimmed, nil
	}
	return t.PromptPrefix + "\n\nTask:\n" + trimmed, nil
}
