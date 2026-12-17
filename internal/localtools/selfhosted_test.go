package localtools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/nullify-platform/cli/internal/permissions"
	"github.com/nullify-platform/cli/internal/selfhostedtools"
	"github.com/stretchr/testify/require"
)

// fakeSelfhosted is a SelfhostedRunner that records its calls.
type fakeSelfhosted struct {
	planErr error
	calls   []string
}

func (f *fakeSelfhosted) Read(_ context.Context, name string, _ selfhostedtools.Args) (selfhostedtools.Output, error) {
	f.calls = append(f.calls, "read "+name)
	return selfhostedtools.Output{Command: "nullify selfhosted status --output json", Result: json.RawMessage(`{"version":"1.41.0"}`)}, nil
}

func (f *fakeSelfhosted) Plan(_ context.Context, name string, args selfhostedtools.Args) (selfhostedtools.Plan, error) {
	f.calls = append(f.calls, "plan "+name+" "+args["version"].(string))
	if f.planErr != nil {
		return selfhostedtools.Plan{}, f.planErr
	}
	return selfhostedtools.Plan{ID: "p1", Action: name, Args: args, Apply: "nullify selfhosted upgrade --to=1.42.0 --apply --yes",
		Summary: "Runs nullify selfhosted upgrade --to=1.42.0 --apply --yes on the installation with revision 7.",
		Preview: selfhostedtools.Output{Result: json.RawMessage(`{"dryRun":true,"to":"1.42.0"}`)}}, nil
}

func (f *fakeSelfhosted) Apply(_ context.Context, req selfhostedtools.ApplyRequest) (selfhostedtools.Output, error) {
	f.calls = append(f.calls, "apply "+req.PlanID+" "+req.Action+" "+req.Args["version"].(string))
	if !req.Confirm {
		return selfhostedtools.Output{}, selfhostedtools.ErrNotConfirmed
	}
	return selfhostedtools.Output{Command: "nullify selfhosted upgrade --to=1.42.0 --apply --yes --output json",
		Result: json.RawMessage(`{"applied":"upgrade"}`)}, nil
}

const upgradeInput = `{"action":"upgrade","args":{"version":"1.42.0"}}`

var upgradePreview = Preview{Kind: PreviewShell, Title: "Change the self-hosted installation",
	Subject:     "nullify selfhosted upgrade --to=1.42.0 --apply --yes",
	Description: "Upgrade the installation to a version. Takes and verifies a backup first. When the upgrade or its checks fail, it rolls back to the backup by itself.",
	Body: "Runs nullify selfhosted upgrade --to=1.42.0 --apply --yes on the installation with revision 7.\n\n" +
		"{\n  \"dryRun\": true,\n  \"to\": \"1.42.0\"\n}", Label: "Selfhosted(upgrade)"}

var healthPreview = Preview{Kind: PreviewShell, Title: "Create temporary objects in the self-hosted cluster", Subject: "health",
	Body:  "Health of each component and dependency. Creates a temporary toolbox Pod that probes the database, the buckets and Temporal.",
	Label: "Selfhosted(health)"}

func TestSelfhostedTool(t *testing.T) {
	tests := []struct {
		name        string
		mode        permissions.Mode
		planErr     error
		input       string
		answer      Answer
		want        Result
		wantPrompts []Preview
		wantCalls   []string
	}{
		{
			name:      "read runs without approval",
			input:     `{"action":"status"}`,
			want:      Result{Output: `{"command":"nullify selfhosted status --output json","result":{"version":"1.41.0"}}`, Outcome: OutcomeOK, Summary: "Read status", Ran: true},
			wantCalls: []string{"read status"},
		},
		{
			name:      "read runs in plan mode",
			mode:      permissions.ModePlan,
			input:     `{"action":"status"}`,
			want:      Result{Output: `{"command":"nullify selfhosted status --output json","result":{"version":"1.41.0"}}`, Outcome: OutcomeOK, Summary: "Read status", Ran: true},
			wantCalls: []string{"read status"},
		},
		{
			name:        "approved change runs the plan",
			input:       upgradeInput,
			answer:      Answer{Allow: true},
			want:        Result{Output: `{"command":"nullify selfhosted upgrade --to=1.42.0 --apply --yes --output json","result":{"applied":"upgrade"}}`, Outcome: OutcomeOK, Summary: "Ran upgrade", Ran: true},
			wantPrompts: []Preview{upgradePreview},
			wantCalls:   []string{"plan upgrade 1.42.0", "apply p1 upgrade 1.42.0"},
		},
		{
			name:        "change asks in accept edits mode",
			mode:        permissions.ModeAcceptEdits,
			input:       upgradeInput,
			answer:      Answer{Allow: false},
			want:        Result{Output: "The user declined this action.", Outcome: OutcomeDenied, Summary: "Declined"},
			wantPrompts: []Preview{upgradePreview},
			wantCalls:   []string{"plan upgrade 1.42.0"},
		},
		{
			name:  "plan mode denies a change",
			mode:  permissions.ModePlan,
			input: upgradeInput,
			want: Result{Output: "Permission denied: The user is in plan mode. You can read and search files, but you cannot change files or run commands. Describe your plan instead; the user will switch modes to let you carry it out. Do not retry; ask the user if this is needed.",
				Outcome: OutcomeDenied, Summary: "Denied: The user is in plan mode. You can read and search files, but you cannot…"},
		},
		{
			name:        "probe asks before it creates objects",
			input:       `{"action":"health"}`,
			answer:      Answer{Allow: true},
			want:        Result{Output: `{"command":"nullify selfhosted status --output json","result":{"version":"1.41.0"}}`, Outcome: OutcomeOK, Summary: "Read health", Ran: true},
			wantPrompts: []Preview{healthPreview},
			wantCalls:   []string{"read health"},
		},
		{
			name:        "declined probe creates nothing",
			input:       `{"action":"doctor"}`,
			answer:      Answer{Allow: false},
			want:        Result{Output: "The user declined this action.", Outcome: OutcomeDenied, Summary: "Declined"},
			wantPrompts: []Preview{{Kind: PreviewShell, Title: "Create temporary objects in the self-hosted cluster", Subject: "doctor", Body: "Configuration and prerequisite checks, with the fix for each failure. Creates a temporary licence check Job and Secret, a toolbox Pod, and a Pod that tests the isolation of the sandboxes.", Label: "Selfhosted(doctor)"}},
		},
		{
			name:  "plan mode denies a probe",
			mode:  permissions.ModePlan,
			input: `{"action":"migrate_plan","args":{"version":"1.42.0"}}`,
			want: Result{Output: "Permission denied: The user is in plan mode. You can read and search files, but you cannot change files or run commands. Describe your plan instead; the user will switch modes to let you carry it out. Do not retry; ask the user if this is needed.",
				Outcome: OutcomeDenied, Summary: "Denied: The user is in plan mode. You can read and search files, but you cannot…"},
		},
		{
			name:      "failed dry run asks nothing",
			planErr:   errors.New("selfhosted command failed: release not found"),
			input:     upgradeInput,
			want:      Result{Output: "local_selfhosted: selfhosted command failed: release not found", Outcome: OutcomeError, Summary: "local_selfhosted: selfhosted command failed: release not found"},
			wantCalls: []string{"plan upgrade 1.42.0"},
		},
		{
			name:  "unknown action",
			input: `{"action":"uninstall"}`,
			want:  Result{Output: `local_selfhosted: invalid input: unknown action "uninstall"`, Outcome: OutcomeError, Summary: `local_selfhosted: invalid input: unknown action "uninstall"`},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runner := &fakeSelfhosted{planErr: tt.planErr}
			x, _ := newTestExecutor(t, fixture{mode: tt.mode, selfhosted: runner})
			asker := &scriptedAsker{answer: tt.answer}

			got := x.Handle(context.Background(), Call{ID: "call-1", Name: toolSelfhosted, Input: json.RawMessage(tt.input)}, asker, nil)

			var prompts []Preview
			for _, p := range asker.prompts {
				require.Empty(t, p.Decision.Suggestions)
				prompts = append(prompts, p.Preview)
			}
			require.Equal(t, tt.want, got)
			require.Equal(t, tt.wantPrompts, prompts)
			require.Equal(t, tt.wantCalls, runner.calls)
		})
	}
}

func TestSelfhostedToolIsDeclaredOnlyWithARunner(t *testing.T) {
	tests := []struct {
		name string
		env  Env
		want bool
	}{
		{name: "no runner", env: Env{OS: "linux"}, want: false},
		{name: "runner", env: Env{OS: "linux", Selfhosted: &fakeSelfhosted{}}, want: true},
		{name: "read-only executor", env: Env{OS: "linux", ReadOnly: true, Selfhosted: &fakeSelfhosted{}}, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			declared := false
			for _, d := range Definitions(tt.env) {
				declared = declared || d.Name == toolSelfhosted
			}
			require.Equal(t, tt.want, declared)
		})
	}
}

func TestSelfhostedToolWithoutARunnerIsUnknown(t *testing.T) {
	x, _ := newTestExecutor(t, fixture{})

	got := x.Handle(context.Background(), Call{ID: "call-1", Name: toolSelfhosted, Input: json.RawMessage(`{"action":"status"}`)}, nil, nil)
	require.Equal(t, OutcomeError, got.Outcome)
	require.False(t, got.Ran)
}

// serverSchema is the schema subset that the Nullify server accepts in a local tool declaration.
type serverSchema struct {
	Type                 string                  `json:"type"`
	Description          string                  `json:"description"`
	Enum                 []string                `json:"enum"`
	Properties           map[string]serverSchema `json:"properties"`
	Required             []string                `json:"required"`
	Items                *serverSchema           `json:"items"`
	AdditionalProperties *bool                   `json:"additionalProperties"`
}

func TestSelfhostedDeclarationFitsTheServerLimits(t *testing.T) {
	spec := selfhostedSpec()
	require.LessOrEqual(t, len(spec.description), 2048)
	require.LessOrEqual(t, len(spec.schema), 8*1024)

	dec := json.NewDecoder(bytes.NewReader([]byte(spec.schema)))
	dec.DisallowUnknownFields()
	var schema serverSchema
	require.ErrorIs(t, dec.Decode(&schema), nil)
	require.Equal(t, append(selfhostedtools.Names(false), selfhostedtools.Names(true)...), schema.Properties["action"].Enum)
}
