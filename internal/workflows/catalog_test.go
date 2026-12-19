package workflows

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/statefile"
)

func writeDefinitions(t *testing.T, data string) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "workflows.json"), []byte(data), 0600))
	return dir
}

func TestBuiltinsAreIndependent(t *testing.T) {
	first, err := Load("")
	require.NoError(t, err)
	delete(first.Agents, "reviewer")
	first.Workflows["plan"][0] = "other"

	got, err := Load(t.TempDir())
	require.NoError(t, err)
	require.Len(t, got.Agents, 4)
	require.Equal(t, map[string][]string{
		"plan":   {"explorer", "planner"},
		"review": {"explorer", "reviewer", "tester"},
		"audit":  {"explorer", "reviewer", "tester"},
	}, got.Workflows)
	stages, ok := got.WorkflowStages("audit")
	require.True(t, ok)
	require.Equal(t, []Stage{{Roles: []string{"explorer", "reviewer", "tester"}, Parallel: true}}, stages)
	require.Equal(t, "explorer ∥ reviewer ∥ tester", got.WorkflowSummary("audit"))
	require.Equal(t, "explorer → planner", got.WorkflowSummary("plan"))
	for _, steps := range got.Workflows {
		for _, role := range steps {
			require.NotEmpty(t, got.Agents[role])
		}
	}
}

func TestLoadUserDefinitions(t *testing.T) {
	dir := writeDefinitions(t, `{
		"workflows":{
			"release-check":["reviewer","docs_2","tester","docs_2"],
			"fast-scan":{"parallel":true,"steps":["explorer","reviewer"]},
			"staged-verify":{"stages":[{"roles":["explorer"]},{"roles":["reviewer","tester"],"parallel":true}]},
			"mixed-flow":["explorer",{"roles":["reviewer","docs_2"],"parallel":true}]
		},
		"agents":{"docs_2":"Check release notes.\nList missing examples."}
	}`)
	got, err := Load(dir)
	require.NoError(t, err)
	require.Equal(t, "Check release notes.\nList missing examples.", got.Agents["docs_2"])
	require.Equal(t, []string{"reviewer", "docs_2", "tester", "docs_2"}, got.Workflows["release-check"])
	require.Equal(t, []Stage{{Roles: []string{"explorer", "reviewer"}, Parallel: true}}, got.Stages["fast-scan"])
	require.Equal(t, []Stage{
		{Roles: []string{"explorer"}},
		{Roles: []string{"reviewer", "tester"}, Parallel: true},
	}, got.Stages["staged-verify"])
	require.Equal(t, "explorer → [reviewer ∥ tester]", got.WorkflowSummary("staged-verify"))
	require.Equal(t, []Stage{
		{Roles: []string{"explorer"}},
		{Roles: []string{"reviewer", "docs_2"}, Parallel: true},
	}, got.Stages["mixed-flow"])
	require.NotEmpty(t, got.Workflows["review"])
	require.NotEmpty(t, got.Agents["planner"])
}

func TestInvalidDefinitionsRejectWholeFile(t *testing.T) {
	for _, tt := range []struct {
		name, data, want string
	}{
		{"empty file", "", "expected a JSON object"},
		{"trailing data", `{} {}`, "unexpected data"},
		{"invalid encoding", "{\"agents\":{\"new\":\"\xff\"}}", "UTF-8"},
		{"null", "null", "expected a JSON object"},
		{"unknown", `{"commands":{}}`, "unknown field"},
		{"wrong case", `{"Agents":{}}`, "unknown field"},
		{"duplicate section", `{"agents":{},"agents":{}}`, "duplicate key"},
		{"duplicate role", `{"agents":{"new":"A","n\u0065w":"B"}}`, "duplicate key"},
		{"duplicate workflow", `{"workflows":{"job":["tester"],"job":["planner"]}}`, "duplicate key"},
		{"wrong type", `{"agents":{"new":3}}`, "cannot unmarshal"},
		{"null section", `{"workflows":null}`, "expected a JSON object"},
		{"role name", `{"agents":{" bad":"brief"}}`, "invalid agent name"},
		{"workflow name", `{"workflows":{"bad/name":["tester"]}}`, "invalid workflow name"},
		{"role override", `{"agents":{"tester":"other"}}`, "cannot replace built-in agent"},
		{"workflow override", `{"workflows":{"plan":["tester"]}}`, "cannot replace built-in workflow"},
		{"audit override", `{"workflows":{"audit":["tester"]}}`, "cannot replace built-in workflow"},
		{"blank", `{"agents":{"new":" \t\n"}}`, "needs instructions"},
		{"control", `{"agents":{"new":"\u001b[1m"}}`, "control character"},
		{"long", `{"agents":{"new":"` + strings.Repeat("a", maxInstructionBytes+1) + `"}}`, "needs instructions"},
		{"no steps", `{"workflows":{"job":[]}}`, "needs 1 to"},
		{"too many steps", `{"workflows":{"job":[` + strings.Repeat(`"tester",`, maxSteps) + `"tester"]}}`, "needs 1 to"},
		{"unknown role", `{"agents":{"new":"ok"},"workflows":{"job":["other"]}}`, "unknown agent"},
		{"nested workflow", `{"workflows":{"job":["plan"]}}`, "unknown agent"},
		{"unknown stage field", `{"workflows":{"job":{"stages":[{"roles":["tester"],"bogus":true}]}}}`, "unknown field"},
		{"empty stage roles", `{"workflows":{"job":{"stages":[{"roles":[]}]}}}`, "empty stage"},
		{"both stages and steps", `{"workflows":{"job":{"stages":[{"roles":["tester"]}],"steps":["tester"]}}}`, "cannot combine"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Load(writeDefinitions(t, tt.data))
			require.ErrorContains(t, err, "workflows.json")
			require.ErrorContains(t, err, tt.want)
			require.Equal(t, Catalog{}, got)
		})
	}
}

func TestDefinitionLimits(t *testing.T) {
	agents := map[string]string{}
	for i := range maxDefinitions + 1 {
		agents[fmt.Sprintf("role%d", i)] = "Summarize."
	}
	data, err := json.Marshal(map[string]any{"agents": agents})
	require.NoError(t, err)
	_, err = Load(writeDefinitions(t, string(data)))
	require.ErrorContains(t, err, "definitions")

	_, err = Load(writeDefinitions(t, strings.Repeat(" ", maxFileBytes+1)))
	require.ErrorIs(t, err, statefile.ErrTooLarge)
}

func TestNoProjectImport(t *testing.T) {
	project := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(project, ".nullify"), 0700))
	for _, dir := range []string{project, filepath.Join(project, ".nullify")} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, "workflows.json"), []byte("invalid"), 0600))
	}
	t.Chdir(project)
	for _, dir := range []string{"", t.TempDir()} {
		got, err := Load(dir)
		require.NoError(t, err)
		require.Equal(t, builtins(), got)
	}
}
