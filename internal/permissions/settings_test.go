package permissions

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/statefile"
)

func TestLoadSettings(t *testing.T) {
	tests := []struct {
		name     string
		userRaw  string
		files    map[string]string // "project" or "local" -> content
		optMode  Mode
		wantErr  error
		wantMode Mode
	}{
		{name: "no settings files", wantMode: ModeDefault},
		{name: "user default mode", userRaw: `{"permissions":{"defaultMode":"acceptEdits"}}`, wantMode: ModeAcceptEdits},
		{name: "local default mode beats user", userRaw: `{"permissions":{"defaultMode":"acceptEdits"}}`,
			files: map[string]string{"local": `{"root":"x","permissions":{"defaultMode":"plan"}}`}, wantMode: ModePlan},
		{name: "flag beats settings", userRaw: `{"permissions":{"defaultMode":"acceptEdits"}}`, optMode: ModePlan,
			wantMode: ModePlan},
		{name: "project default mode is ignored", files: map[string]string{"project": `{"permissions":{"defaultMode":"acceptEdits"}}`},
			wantMode: ModeDefault},
		{name: "invalid json", userRaw: `{"permissions":`, wantErr: ErrInvalidSettings},
		{name: "trailing data", userRaw: `{} {}`, wantErr: ErrInvalidSettings},
		{name: "unknown key", userRaw: `{"permissions":{"additionalDirectories":["../x"]}}`, wantErr: ErrInvalidSettings},
		{name: "unknown top level key", userRaw: `{"theme":"dark"}`, wantErr: ErrInvalidSettings},
		{name: "hooks key is read by the hooks", userRaw: `{"hooks":{"PreToolUse":[]}}`, wantMode: ModeDefault},
		{name: "root key outside the local file", userRaw: `{"root":"/x"}`, wantErr: ErrInvalidSettings},
		{name: "bypass mode is not a mode", userRaw: `{"permissions":{"defaultMode":"bypassPermissions"}}`,
			wantErr: ErrInvalidSettings},
		{name: "unknown tool", userRaw: `{"permissions":{"allow":["WebFetch(x)"]}}`, wantErr: ErrInvalidSettings},
		{name: "empty specifier", userRaw: `{"permissions":{"allow":["Bash()"]}}`, wantErr: ErrInvalidSettings},
		{name: "unclosed specifier", userRaw: `{"permissions":{"deny":["Bash(rm *"]}}`, wantErr: ErrInvalidSettings},
		{name: "dynamic bash rule", userRaw: `{"permissions":{"allow":["Bash(echo $HOME)"]}}`, wantErr: ErrInvalidSettings},
		{name: "compound bash rule", userRaw: `{"permissions":{"allow":["Bash(a && b)"]}}`, wantErr: ErrInvalidSettings},
		{name: "bad glob", userRaw: `{"permissions":{"deny":["Read(src/[)"]}}`, wantErr: ErrInvalidSettings},
		{name: "invalid project file", files: map[string]string{"project": `{"permissions":{"deny":"Bash(rm *)"}}`}, wantErr: ErrInvalidSettings},
		{name: "oversized project file", files: map[string]string{"project": "{" + strings.Repeat(" ", maxSettingsBytes) + "}"},
			wantErr: ErrInvalidSettings},
		{name: "write alias", userRaw: `{"permissions":{"allow":["Write(/src/**)"]}}`, wantMode: ModeDefault},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fx := newFixture(t, fixture{userRaw: tt.userRaw})
			files := map[string]string{
				"project": projectSettingsPath(fx.root),
				"local":   filepath.Join(localSettingsDir(fx.home, fx.root), "settings.json"),
			}
			for name, content := range tt.files {
				writeTestFile(t, files[name], content)
			}

			e, err := Load(context.Background(), Options{Root: fx.root, Cwd: fx.root, Home: fx.home, GOOS: "linux", Mode: tt.optMode})

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantMode, modeOf(e))
		})
	}
}

func modeOf(e *Engine) Mode {
	if e == nil {
		return ""
	}
	return e.Mode()
}

func TestParseRule(t *testing.T) {
	tests := []struct {
		in      string
		want    Rule
		wantErr error
	}{
		{in: "Bash", want: Rule{Tool: ToolBash}},
		{in: "Bash(go test *)", want: Rule{Tool: ToolBash, Specifier: "go test *"}},
		{in: "Bash(ls:*)", want: Rule{Tool: ToolBash, Specifier: "ls *"}},
		{in: "Write(/src/**)", want: Rule{Tool: ToolEdit, Specifier: "/src/**"}},
		{in: "Read(~/.config/x/**)", want: Rule{Tool: ToolRead, Specifier: "~/.config/x/**"}},
		{in: "Grep(x)", wantErr: ErrInvalidRule},
		{in: "Bash(a; b)", wantErr: ErrInvalidRule},
		{in: "Bash(`id`)", wantErr: ErrInvalidRule},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := parseRule(tt.in)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestInvalidRuleErrorQuotesTheRule(t *testing.T) {
	tests := []struct {
		name string
		rule Rule
	}{
		{name: "two commands with a terminal escape", rule: Rule{Tool: ToolBash, Specifier: "x \x1b]52;c;aGk=\x07 ; y"}},
		{name: "a command substitution with a terminal escape", rule: Rule{Tool: ToolBash, Specifier: "echo $(printf \x1b]52;c;aGk=\x07)"}},
		{name: "a bad path glob with a terminal escape", rule: Rule{Tool: ToolRead, Specifier: "{\x1b]52;c;aGk=\x07"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateRule(tt.rule)

			require.ErrorIs(t, err, ErrInvalidRule)
			require.NotRegexp(t, "[\x00-\x1f\x7f]", err.Error())
		})
	}
}

func TestAddLocalRuleKeepsOtherRules(t *testing.T) {
	e, fx := loadFixture(t, fixture{local: map[string][]string{"deny": {"Bash(curl *)"}}})

	require.NoError(t, e.AddRule(ScopeLocal, Allow, Rule{Tool: ToolBash, Specifier: "make"}))
	require.NoError(t, e.AddRule(ScopeLocal, Allow, Rule{Tool: ToolBash, Specifier: "make"}))

	data, err := os.ReadFile(filepath.Join(localSettingsDir(fx.home, fx.root), "settings.json"))
	require.NoError(t, err)
	require.JSONEq(t, `{"root":"`+fx.root+`","permissions":{"allow":["Bash(make)"],"deny":["Bash(curl *)"]}}`, string(data))
	reloaded, err := Load(context.Background(), Options{Root: fx.root, Cwd: fx.root, Home: fx.home, GOOS: "linux"})
	require.NoError(t, err)
	d, _ := reloaded.Decide(context.Background(), "c", Request{Tool: ToolBash, Command: "make"})
	require.Equal(t, Allow, d.Behavior)
}

func TestAddRuleRefusesInvalidInput(t *testing.T) {
	tests := []struct {
		name    string
		scope   Scope
		b       Behavior
		rule    Rule
		wantErr error
	}{
		{name: "unknown scope", scope: Scope(9), b: Allow, rule: Rule{Tool: ToolBash, Specifier: "make"}, wantErr: ErrInvalidScope},
		{name: "unknown behavior", scope: ScopeSession, b: Behavior(9), rule: Rule{Tool: ToolBash, Specifier: "make"}, wantErr: ErrInvalidScope},
		{name: "invalid rule", scope: ScopeSession, b: Allow, rule: Rule{Tool: ToolBash, Specifier: "a | b"}, wantErr: ErrInvalidRule},
		{name: "valid rule", scope: ScopeSession, b: Deny, rule: Rule{Tool: ToolBash, Specifier: "curl *"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, _ := loadFixture(t, fixture{})

			err := e.AddRule(tt.scope, tt.b, tt.rule)

			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestLocalRuleRefusesOversizedUpdate(t *testing.T) {
	home, root := t.TempDir(), t.TempDir()
	path := filepath.Join(localSettingsDir(home, root), "settings.json")
	_, err := addLocalRule(home, root, Ask, Rule{Tool: ToolRead})
	require.NoError(t, err)
	before, err := os.ReadFile(path)
	require.NoError(t, err)
	_, err = addLocalRule(home, root, Ask, Rule{Tool: ToolRead, Specifier: strings.Repeat("x", maxSettingsBytes)})
	require.ErrorIs(t, err, statefile.ErrTooLarge)
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, before, after)
}
