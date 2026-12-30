package agentsession

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentwire"
)

func TestTemplatesRegistryAndBuildPrompt(t *testing.T) {
	templates := Templates()
	require.Len(t, templates, 5)
	require.Equal(t, []string{"bugfix", "feature", "security-audit", "pr-review", "dep-upgrade"}, TemplateNames())

	for _, tt := range []struct {
		name          string
		lookup        string
		userPrompt    string
		wantMode      string
		wantMinBudget int64
		wantErr       error
		wantContains  string
	}{
		{
			name:          "bugfix requires user prompt",
			lookup:        "bugfix",
			userPrompt:    "",
			wantMode:      agentwire.ModeCoding,
			wantMinBudget: 1_000_000,
			wantErr:       ErrStart,
		},
		{
			name:          "bugfix combines prefix and user prompt",
			lookup:        "BUGFIX",
			userPrompt:    "panic on nil token",
			wantMode:      agentwire.ModeCoding,
			wantMinBudget: 1_000_000,
			wantContains:  "panic on nil token",
		},
		{
			name:          "feature requires user prompt",
			lookup:        "feature",
			userPrompt:    "",
			wantMode:      agentwire.ModeCoding,
			wantMinBudget: 1_000_000,
			wantErr:       ErrStart,
		},
		{
			name:          "security-audit allows empty prompt",
			lookup:        "security-audit",
			userPrompt:    "",
			wantMode:      agentwire.ModeSecurity,
			wantMinBudget: 1_000_000,
			wantContains:  "security audit",
		},
		{
			name:          "pr-review allows empty prompt",
			lookup:        "pr-review",
			userPrompt:    "",
			wantMode:      agentwire.ModeSecurity,
			wantMinBudget: 1_000_000,
			wantContains:  "Review the changes",
		},
		{
			name:          "dep-upgrade allows empty prompt",
			lookup:        "dep-upgrade",
			userPrompt:    "",
			wantMode:      agentwire.ModeCoding,
			wantMinBudget: 1_000_000,
			wantContains:  "vulnerable dependencies",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tmpl, ok := LookupTemplate(tt.lookup)
			require.True(t, ok)
			require.Equal(t, tt.wantMode, tmpl.Mode)
			require.GreaterOrEqual(t, tmpl.DefaultBudgetMicrocredits, tt.wantMinBudget)
			require.NotEmpty(t, tmpl.Description)
			require.NotEmpty(t, tmpl.PromptPrefix)

			prompt, err := tmpl.BuildPrompt(tt.userPrompt)
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			require.Contains(t, prompt, tt.wantContains)
		})
	}

	_, ok := LookupTemplate("nonexistent")
	require.False(t, ok)
}
