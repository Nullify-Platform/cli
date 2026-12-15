package permissions

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestManagedRules(t *testing.T) {
	tests := []struct {
		name            string
		fixture         fixture
		managed         Managed
		command         string
		want            Behavior
		wantSource      Source
		wantSuggestions int
	}{
		{name: "a managed deny rule wins over a user allow rule",
			fixture: fixture{user: map[string][]string{"allow": {"Bash(git push *)"}}},
			managed: Managed{Deny: []string{"Bash(git push *)"}},
			command: "git push origin main", want: Deny, wantSource: SourceManaged},
		{name: "a managed ask rule wins over a user allow rule",
			fixture: fixture{user: map[string][]string{"allow": {"Bash(git push *)"}}},
			managed: Managed{Ask: []string{"Bash(git push *)"}},
			command: "git push origin main", want: Ask, wantSource: SourceManaged},
		{name: "a managed allow rule allows",
			managed: Managed{Allow: []string{"Bash(npm test)"}},
			command: "npm test", want: Allow, wantSource: SourceManaged},
		{name: "managed rules only ignores a user allow rule",
			fixture: fixture{user: map[string][]string{"allow": {"Bash(make build)"}}},
			managed: Managed{RulesOnly: true},
			command: "make build", want: Ask, wantSource: SourceNullify},
		{name: "managed rules only ignores a project deny rule",
			fixture: fixture{project: map[string][]string{"deny": {"Bash(npm test)"}}},
			managed: Managed{RulesOnly: true, Allow: []string{"Bash(npm test)"}},
			command: "npm test", want: Allow, wantSource: SourceManaged},
		{name: "without managed rules a user allow rule allows",
			fixture: fixture{user: map[string][]string{"allow": {"Bash(make build)"}}},
			command: "make build", want: Allow, wantSource: SourceUser},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fx := newFixture(t, tt.fixture)
			e, err := Load(context.Background(), Options{Root: fx.root, Cwd: fx.root, Home: fx.home, Managed: tt.managed})
			require.NoError(t, err)

			d, _ := e.Decide(context.Background(), "c1", Request{Tool: ToolBash, Command: tt.command})

			require.Equal(t, tt.want, d.Behavior)
			require.Equal(t, tt.wantSource, d.Source)
			require.Len(t, d.Suggestions, tt.wantSuggestions)
		})
	}
}

func TestManagedRulesOnlyApprovesOnce(t *testing.T) {
	fx := newFixture(t, fixture{})
	e, err := Load(context.Background(), Options{Root: fx.root, Cwd: fx.root, Home: fx.home, Managed: Managed{RulesOnly: true}})
	require.NoError(t, err)
	req := Request{Tool: ToolBash, Command: "make build"}

	d, _ := e.Decide(context.Background(), "c1", req)

	require.Equal(t, Ask, d.Behavior)
	require.Empty(t, d.Suggestions)
	require.ErrorIs(t, e.AddRule(ScopeLocal, Allow, Rule{Tool: ToolBash, Specifier: "make build"}), ErrManaged)
}

func TestManagedModes(t *testing.T) {
	tests := []struct {
		name        string
		fixture     fixture
		mode        Mode
		managed     Managed
		wantErr     error
		wantMode    Mode
		wantNext    Mode
		wantNotices int
	}{
		{name: "bypass modes off: shift+tab skips acceptEdits",
			managed: Managed{NoBypass: true}, wantMode: ModeDefault, wantNext: ModePlan},
		{name: "bypass modes on: shift+tab selects acceptEdits",
			wantMode: ModeDefault, wantNext: ModeAcceptEdits},
		{name: "bypass modes off: the flag cannot select acceptEdits",
			managed: Managed{NoBypass: true}, mode: ModeAcceptEdits, wantErr: ErrManaged},
		{name: "bypass modes off: defaultMode acceptEdits in user settings starts in default with a notice",
			fixture: fixture{userRaw: `{"permissions":{"defaultMode":"acceptEdits"}}`},
			managed: Managed{NoBypass: true}, wantMode: ModeDefault, wantNext: ModePlan, wantNotices: 1},
		{name: "recommendation starts the chat", managed: Managed{RecommendedMode: ModePlan}, wantMode: ModePlan, wantNext: ModeDefault},
		{name: "user overrides recommendation", fixture: fixture{userRaw: `{"permissions":{"defaultMode":"default"}}`}, managed: Managed{RecommendedMode: ModePlan}, wantMode: ModeDefault, wantNext: ModeAcceptEdits},
		{name: "the managed default mode starts the chat",
			managed: Managed{DefaultMode: ModePlan}, wantMode: ModePlan, wantNext: ModeDefault},
		{name: "a user default mode that differs from the managed one is a notice",
			fixture: fixture{userRaw: `{"permissions":{"defaultMode":"default"}}`},
			managed: Managed{DefaultMode: ModePlan}, wantMode: ModePlan, wantNext: ModeDefault, wantNotices: 1},
		{name: "a flag that differs from the managed default mode is refused",
			managed: Managed{DefaultMode: ModePlan}, mode: ModeDefault, wantErr: ErrManaged},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fx := newFixture(t, tt.fixture)

			e, err := Load(context.Background(), Options{Root: fx.root, Cwd: fx.root, Home: fx.home, Mode: tt.mode, Managed: tt.managed})

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantMode, modeOf(e))
			require.Equal(t, tt.wantNext, nextOf(e))
			require.Len(t, noticesOf(e), tt.wantNotices)
		})
	}
}

func TestManagedSetModeRefusesAcceptEdits(t *testing.T) {
	fx := newFixture(t, fixture{})
	e, err := Load(context.Background(), Options{Root: fx.root, Cwd: fx.root, Home: fx.home, Managed: Managed{NoBypass: true}})
	require.NoError(t, err)

	e.SetMode(ModeAcceptEdits)

	require.Equal(t, ModeDefault, e.Mode())
}

func nextOf(e *Engine) Mode {
	if e == nil {
		return ""
	}
	return e.NextMode()
}

func noticesOf(e *Engine) []string {
	if e == nil {
		return nil
	}
	return e.Notices()
}
