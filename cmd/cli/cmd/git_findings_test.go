package cmd

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/nullify-platform/cli/internal/gitfirewall"
	"github.com/stretchr/testify/require"
)

func TestPrintGitFindingsPrioritizesIncomplete(t *testing.T) {
	var findings []gitfirewall.Finding
	for i := range 51 {
		findings = append(findings, gitfirewall.Finding{Rule: "policy", Message: fmt.Sprintf("issue %d", i)})
	}
	findings = append(findings,
		gitfirewall.Finding{Rule: "incomplete", Message: "check\ntimed\tout"},
		gitfirewall.Finding{Rule: "incomplete", Message: "check unavailable"},
	)
	original := slices.Clone(findings)
	var out strings.Builder
	printGitFindings(&out, findings)

	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	require.Len(t, lines, 51)
	require.Equal(t, "Developer firewall [incomplete] check timed out", lines[0])
	require.Equal(t, "Developer firewall [incomplete] check unavailable", lines[1])
	require.Equal(t, "Developer firewall [policy] issue 0", lines[2])
	require.Equal(t, "Developer firewall [policy] issue 47", lines[49])
	require.Equal(t, "Developer firewall ... and 3 more", lines[50])
	require.Equal(t, original, findings)
}

func TestFormatGitHookDecisionPrioritizesBlockedFindings(t *testing.T) {
	blocked := []gitfirewall.Finding{
		{Rule: "policy", Message: "a"}, {Rule: "policy", Message: "b"},
		{Rule: "policy", Message: "c"}, {Rule: "policy", Message: "d"},
		{Rule: "policy", Message: "e"}, {Rule: "incomplete", Message: "check\nunavailable"},
	}
	d := gitfirewall.Decision{
		BlockedFindings: blocked,
		Findings:        []gitfirewall.Finding{{Rule: "incomplete", Message: "other"}},
	}
	want := "Developer firewall blocked this commit: [incomplete] check unavailable; [policy] a; [policy] b; [policy] c; [policy] d; ... and 1 more"
	require.Equal(t, want, formatGitHookDecision("commit", d))
	require.Equal(t, want, formatGitHookDecision("commit", gitfirewall.Decision{Findings: blocked}))
}

func TestGitFindingDisplayAggregatesBatches(t *testing.T) {
	display := gitFindingDisplay{limit: 2}
	require.Empty(t, display.lines())
	display.add([]gitfirewall.Finding{{Rule: "policy", Message: "a"}, {Rule: "policy", Message: "b"}})
	display.add([]gitfirewall.Finding{{Rule: "incomplete", Message: "first"}, {Rule: "incomplete", Message: "second"}, {Rule: "incomplete", Message: "third"}})
	display.add([]gitfirewall.Finding{{Rule: "policy", Message: "c"}})

	require.Equal(t, []string{"[incomplete] first", "[incomplete] second", "... and 4 more"}, display.lines())
}

func TestGitFindingDisplayBoundsSafeLine(t *testing.T) {
	display := gitFindingDisplay{limit: 1}
	display.add([]gitfirewall.Finding{{Rule: "incomplete", Message: "\x1b[31mcheck\x1b[0m\n" + strings.Repeat("界", 300)}})
	lines := display.lines()
	require.Len(t, lines, 1)
	require.True(t, utf8.ValidString(lines[0]))
	require.LessOrEqual(t, len(lines[0]), 512)
	require.NotContains(t, lines[0], "\n")
	require.True(t, strings.HasPrefix(lines[0], "[incomplete] check 界"))
	require.True(t, strings.HasSuffix(lines[0], "...[truncated]"))
}

func TestRepeatedIncompleteWarningsKeepRoomForOtherFindings(t *testing.T) {
	display := gitFindingDisplay{limit: 2}
	warning := gitfirewall.Finding{Rule: "incomplete", Message: "timed out"}
	for range 300 {
		display.add([]gitfirewall.Finding{warning})
	}
	display.add([]gitfirewall.Finding{{Rule: "policy", Message: "review required"}})
	require.Equal(t, []string{"[incomplete] timed out", "[policy] review required", "... and 299 more"}, display.lines())
}
