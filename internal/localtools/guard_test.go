//go:build !windows

package localtools

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/checkpoint"
	"github.com/nullify-platform/cli/internal/hooks"
	"github.com/nullify-platform/cli/internal/permissions"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/stretchr/testify/require"
)

// newPolicy serves the package policy route: evil-pkg is blocked, lodash 4.17.21 is allowed, down-pkg gets HTTP 502
// and every other package gets 404, as for an organisation with no package firewall. It serves the npm registry too,
// which knows only tsc 5.4.5. It also puts a fake npm and npx first on PATH, so a command that the guard lets through
// installs nothing.
func newPolicy(t *testing.T, denyUnchecked bool) *pkgpolicy.Checker {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/tsc" {
			_, _ = w.Write([]byte(`{"dist-tags":{"latest":"5.4.5"},"versions":{"5.4.5":{}}}`))
			return
		}
		switch r.URL.Query().Get("name") + "@" + r.URL.Query().Get("version") {
		case "evil-pkg@1.0.0":
			_, _ = w.Write([]byte(`{"action":"block","rule":"malware","reason":"Known malware.","requestable":false}`))
		case "lodash@4.17.21", "nullify-pkgfirewall-canary@1.0.0":
			_, _ = w.Write([]byte(`{"action":"allow"}`))
		case "down-pkg@1.0.0":
			w.WriteHeader(http.StatusBadGateway)
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"status":"NOT_FOUND","error":"not found: pkgfirewall: package firewall is not enabled for this tenant","context":{"reason":"package_firewall_disabled"}}`))
		}
	}))
	t.Cleanup(srv.Close)
	bin := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(bin, "npm"), []byte("#!/bin/sh\necho fake npm \"$@\"\n"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(bin, "npx"), []byte("#!/bin/sh\necho fake npx \"$@\"\n"), 0o755))
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	explainer := pkgpolicy.APIExplainer{Client: func(context.Context) (*api.Client, error) {
		c := api.NewClient("acme.nullify.ai", "token", nil, api.WithHTTPClient(srv.Client()))
		c.BaseURL = srv.URL
		return c, nil
	}}
	return pkgpolicy.NewChecker(pkgpolicy.Config{Explainer: explainer, NPMRegistry: srv.URL, DenyUnchecked: denyUnchecked})
}

const evilDenial = "The organisation's package policy blocks this change, so it did not run.\n" +
	"- npm evil-pkg 1.0.0: blocked by your package policy (rule malware: Known malware). Malware blocks cannot be overridden. Remove this version or update the dependency that requires it.\n" +
	"Do not try to install it another way. Tell the user why the change stopped. Suggest an alternative that passes the policy check."

func TestPackagePolicyGuard(t *testing.T) {
	tests := []struct {
		name        string
		fixture     fixture
		tool        string
		input       string
		answer      Answer
		deny        bool
		want        Result
		wantReasons []string
		wantFiles   map[string]string
	}{
		{name: "blocked install is refused without asking",
			fixture: fixture{user: map[string][]string{"allow": {"Bash(npm install *)"}}},
			tool:    "shell", input: `{"command":"npm install evil-pkg@1.0.0"}`,
			want: deniedResult(evilDenial, "Blocked by your package policy")},
		{name: "unreachable policy asks even with an allow rule",
			fixture: fixture{user: map[string][]string{"allow": {"Bash(npm install *)"}}},
			tool:    "shell", input: `{"command":"npm install down-pkg@1.0.0"}`, answer: Answer{Allow: false},
			want: deniedResult("The user declined this action.", "Declined"),
			wantReasons: []string{"Package policy: npm down-pkg 1.0.0: could not check, the package policy could not be read: " +
				"Nullify answered HTTP 502."}},
		{name: "unreachable policy is refused when the organisation denies unchecked packages",
			fixture: fixture{user: map[string][]string{"allow": {"Bash(npm install *)"}}}, deny: true,
			tool: "shell", input: `{"command":"npm install down-pkg@1.0.0"}`,
			want: deniedResult("The organisation's package policy blocks this change, so it did not run.\n"+
				"- npm down-pkg 1.0.0: could not check, the package policy could not be read: Nullify answered HTTP 502. "+
				"Your organisation does not allow a package that cannot be checked.\n"+
				"Do not try to install it another way. Tell the user why the change stopped. Suggest an alternative that passes the policy check.",
				"Blocked by your package policy")},
		{name: "manifest write that adds a blocked dependency is refused",
			fixture: fixture{mode: permissions.ModeAcceptEdits},
			tool:    "write", input: `{"file_path":"package.json","content":"{\"dependencies\":{\"evil-pkg\":\"1.0.0\"}}"}`,
			want:      deniedResult(evilDenial, "Blocked by your package policy"),
			wantFiles: map[string]string{"package.json": ""}},
		{name: "manifest write with an allowed dependency runs",
			fixture: fixture{mode: permissions.ModeAcceptEdits},
			tool:    "write", input: `{"file_path":"package.json","content":"{\"dependencies\":{\"lodash\":\"4.17.21\"}}"}`,
			want:      okResult("Created package.json (1 line).", "Created package.json (1 line)"),
			wantFiles: map[string]string{"package.json": `{"dependencies":{"lodash":"4.17.21"}}`}},
		{name: "organisation without a policy is told once and the call runs",
			fixture: fixture{user: map[string][]string{"allow": {"Bash(npm install *)"}}},
			tool:    "shell", input: `{"command":"npm install a-pkg@1.0.0"}`,
			want: Result{Output: "fake npm install a-pkg@1.0.0\n", Outcome: OutcomeOK, Summary: "Exit 0 · 1 line", Ran: true,
				Notices: []string{"No package policy for this organisation, so packages are not checked."}}},
		{name: "npx of a command that the project has runs without a check",
			fixture: fixture{user: map[string][]string{"allow": {"Bash(npx *)"}}, files: map[string]string{"node_modules/.bin/tsc": "#!/bin/sh\n"}},
			tool:    "shell", input: `{"command":"npx tsc --noEmit"}`,
			want: Result{Output: "fake npx tsc --noEmit\n", Outcome: OutcomeOK, Summary: "Exit 0 · 1 line", Ran: true}},
		{name: "npx of a command that the project does not have is checked",
			fixture: fixture{user: map[string][]string{"allow": {"Bash(npx *)"}}},
			tool:    "shell", input: `{"command":"npx tsc --noEmit"}`,
			want: Result{Output: "fake npx tsc --noEmit\n", Outcome: OutcomeOK, Summary: "Exit 0 · 1 line", Ran: true,
				Notices: []string{"No package policy for this organisation, so packages are not checked."}}},
		{name: "allowed install asks as usual and shows the verdict",
			tool: "shell", input: `{"command":"npm install lodash@4.17.21"}`, answer: Answer{Allow: true},
			want:        Result{Output: "fake npm install lodash@4.17.21\n", Outcome: OutcomeOK, Summary: "Exit 0 · 1 line", Ran: true},
			wantReasons: []string{"Package policy: npm lodash 4.17.21: allowed by your package policy. This command needs your approval."}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x, env := newTestExecutor(t, tt.fixture)
			x.SetGuards(Guards{Packages: newPolicy(t, tt.deny)})
			asker := &scriptedAsker{answer: tt.answer}

			got := x.Handle(context.Background(), Call{ID: "c1", Name: tt.tool, Input: json.RawMessage(tt.input)}, asker, nil)

			require.Equal(t, tt.want, got)
			var reasons []string
			for _, p := range asker.prompts {
				reasons = append(reasons, p.Decision.Reason)
			}
			require.Equal(t, tt.wantReasons, reasons)
			for p, content := range tt.wantFiles {
				data, _ := os.ReadFile(env.path(p))
				require.Equal(t, content, string(data))
			}
		})
	}
}

func TestPackagePolicyRefusesUncheckedManifestUnderManagedDeny(t *testing.T) {
	tests := []struct {
		name    string
		content string
	}{
		{name: "invalid syntax", content: "{"},
		{name: "empty"},
		{name: "null", content: "null"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x, env := newTestExecutor(t, fixture{})
			x.SetGuards(Guards{Packages: newPolicy(t, true)})
			asker := &scriptedAsker{answer: Answer{Allow: true}}
			input, err := json.Marshal(map[string]string{"file_path": "package.json", "content": tt.content})
			require.NoError(t, err)

			res := x.Handle(context.Background(), Call{ID: "c1", Name: "write", Input: input}, asker, nil)
			require.Equal(t, OutcomeDenied, res.Outcome)
			require.Contains(t, res.Output, "Your organisation does not allow a package that cannot be checked.")
			require.Empty(t, asker.prompts)
			require.NoFileExists(t, env.path("package.json"))
		})
	}
}

func TestPackagePolicyChecksEditorChangesBeforeWriting(t *testing.T) {
	x, env := newTestExecutor(t, fixture{})
	x.SetGuards(Guards{Packages: newPolicy(t, false)})
	asker := &scriptedAsker{answer: Answer{Allow: true, Content: new(`{"dependencies":{"evil-pkg":"1.0.0"}}`)}}
	call := Call{ID: "c1", Name: "write", Input: json.RawMessage(`{"file_path":"package.json","content":"{}"}`)}

	res := x.Handle(context.Background(), call, asker, nil)
	require.Equal(t, deniedResult(evilDenial, "Blocked by your package policy"), res)
	require.Len(t, asker.prompts, 1)
	require.NoFileExists(t, env.path("package.json"))
}

func TestUncheckedEditorChangeRequiresNewApproval(t *testing.T) {
	x, env := newTestExecutor(t, fixture{})
	x.SetGuards(Guards{Packages: newPolicy(t, false)})
	edited := `{"dependencies":{"down-pkg":"1.0.0"}}`
	asker := &scriptedAsker{answer: Answer{Allow: true, Content: &edited}}
	call := Call{ID: "c1", Name: "write", Input: json.RawMessage(`{"file_path":"package.json","content":"{}"}`)}

	res := x.Handle(context.Background(), call, asker, nil)
	require.Equal(t, OutcomeOK, res.Outcome)
	require.Len(t, asker.prompts, 2)
	require.Nil(t, asker.prompts[1].Change)
	require.Contains(t, asker.prompts[1].Decision.Reason, "down-pkg 1.0.0: could not check")
	data, err := os.ReadFile(env.path("package.json"))
	require.NoError(t, err)
	require.Equal(t, edited, string(data))
}

func TestHookGuard(t *testing.T) {
	awsKey := "AKIA" + "Q7RZ4XBN2LMKP3WD"
	tests := []struct {
		name  string
		event hooks.Event
		hook  string
		want  Result
	}{
		{name: "pre hook blocks", event: hooks.PreToolUse, hook: `echo "no echo here" >&2; exit 2`,
			want: deniedResult("A hook of the user blocked this action: no echo here", "Blocked by a hook")},
		{name: "post hook output reaches the model with secrets withheld", event: hooks.PostToolUse,
			hook: `echo "lint ok key=` + awsKey + `"`,
			want: Result{Output: "hi\n[Output of the user's hooks:]\nlint ok key=[secret withheld: aws-access-key-id]\n" +
				"[Nullify withheld 1 secret from this output on the user's computer: aws-access-key-id at output line 3.]",
				Outcome: OutcomeOK, Summary: "Exit 0 · 1 line", Ran: true}},
		{name: "failing hook is a notice", event: hooks.PostToolUse, hook: `exit 7`,
			want: Result{Output: "hi\n", Outcome: OutcomeOK, Summary: "Exit 0 · 1 line", Ran: true,
				Notices: []string{"The PostToolUse hook exit 7 failed with exit code 7: "}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x, env := newTestExecutor(t, fixture{user: map[string][]string{"allow": {"Bash(echo hi)"}}})
			settings := map[string]any{"permissions": map[string]any{"allow": []string{"Bash(echo hi)"}},
				"hooks": map[string]any{string(tt.event): []any{map[string]any{"matcher": "Bash",
					"hooks": []any{map[string]any{"type": "command", "command": tt.hook}}}}}}
			data, err := json.Marshal(settings)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(filepath.Join(env.home, ".nullify", "settings.json"), data, 0o600))
			runner, err := hooks.Load(hooks.Config{Home: env.home, Root: env.root, SessionID: "s1", Trusted: true})
			require.NoError(t, err)
			x.SetGuards(Guards{Hooks: runner})

			got := x.Handle(context.Background(), Call{ID: "c1", Name: "shell", Input: json.RawMessage(`{"command":"echo hi"}`)}, nil, nil)

			require.Equal(t, tt.want, got)
		})
	}
}

func TestCheckpointGuard(t *testing.T) {
	x, env := newTestExecutor(t, fixture{mode: permissions.ModeAcceptEdits, files: map[string]string{"main.go": mainGo}})
	store, err := checkpoint.Open(env.home, "s1")
	require.NoError(t, err)
	x.SetGuards(Guards{Checkpoints: store})
	runSteps(t, x, env, nil, []step{
		{tool: "read", input: `{"file_path":"main.go"}`, want: okResult(mainGoRead, "Read 3 lines")},
		{tool: "edit", input: readEdit, want: okResult("Added 1 line, removed 1 line.", "Added 1 line, removed 1 line")},
		{tool: "write", input: `{"file_path":"new.go","content":"package main\n"}`, want: okResult("Created new.go (1 line).", "Created new.go (1 line)")},
	})

	list := store.List()
	require.Equal(t, []string{"new.go: Created new.go (1 line)", "main.go: Added 1 line, removed 1 line"},
		[]string{list[0].Label, list[1].Label})
	paths, err := store.Restore(context.Background(), list[len(list)-1].ID, false)

	require.NoError(t, err)
	require.Equal(t, []string{env.path("main.go"), env.path("new.go")}, paths)
	require.Equal(t, map[string]string{"main.go": mainGo}, readFiles(t, env, []string{"main.go"}))
	_, err = os.Stat(env.path("new.go"))
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestTypedCommandEnforcesPackagePolicy(t *testing.T) {
	x, _ := newTestExecutor(t, fixture{files: map[string]string{"package.json": `{"dependencies":{"evil-pkg":"1.0.0"}}`}})
	x.SetGuards(Guards{Packages: newPolicy(t, true)})
	for _, command := range []string{"npm install evil-pkg@1.0.0", "npm install", "npm install down-pkg@1.0.0"} {
		got := x.RunUserCommand(t.Context(), command)
		require.Equal(t, "Blocked by your package policy", got.Summary)
	}
	got := x.RunUserCommand(t.Context(), "npm install lodash@4.17.21")
	require.Contains(t, got.Output, "fake npm install lodash@4.17.21")
}

func TestGitHookBypassGuard(t *testing.T) {
	blocked := []struct {
		name    string
		command string
	}{
		{"git commit --no-verify", `git commit --no-verify -m "wip"`},
		{"git commit -n", `git commit -n -m "wip"`},
		{"git commit combined -nm", `git commit -nm "wip"`},
		{"git commit combined -anm", `git commit -anm "wip"`},
		{"git push --no-verify", `git push --no-verify origin main`},
		{"git -c core.hooksPath", `git -c core.hooksPath=/dev/null commit -m "wip"`},
		{"git -c=core.hooksPath", `git -c=core.hooksPath=/tmp/empty push`},
		{"git --config-env core.hooksPath", `git --config-env=core.hooksPath=EMPTY commit -m "wip"`},
		{"git config core.hooksPath", `git config core.hooksPath /dev/null`},
		{"HUSKY=0 git commit", `HUSKY=0 git commit -m "wip"`},
		{"HUSKY_SKIP_HOOKS=1", `HUSKY_SKIP_HOOKS=1 git push`},
		{"LEFTHOOK=0", `LEFTHOOK=0 git commit -m "wip"`},
		{"chained command bypass", `echo hi && git commit --no-verify -m "wip"`},
	}
	for _, tt := range blocked {
		t.Run("blocks "+tt.name, func(t *testing.T) {
			require.Error(t, CheckGitHookBypass(tt.command))

			x, _ := newTestExecutor(t, fixture{user: map[string][]string{"allow": {"Bash(*)"}}})
			input, err := json.Marshal(map[string]string{"command": tt.command})
			require.NoError(t, err)
			res := x.Handle(t.Context(), Call{ID: "git-1", Name: "shell", Input: input}, nil, nil)
			require.Equal(t, OutcomeDenied, res.Outcome)
			require.Equal(t, "Blocked: git hook bypass", res.Summary)
			require.False(t, res.Ran)
		})
	}

	allowed := []struct {
		name    string
		command string
	}{
		{"normal commit", `git commit -m "feat: add feature"`},
		{"commit message mentioning --no-verify", `git commit -m "block --no-verify in guard"`},
		{"commit message mentioning -n", `git commit -m "handle -n flag"`},
		{"git push dry-run -n", `git push -n origin main`},
		{"echo mentioning --no-verify", `echo "git commit --no-verify"`},
		{"grep for --no-verify", `grep --no-verify guard.go`},
		{"git -c user.name", `git -c user.name="Test" commit -m "ok"`},
	}
	for _, tt := range allowed {
		t.Run("allows "+tt.name, func(t *testing.T) {
			require.NoError(t, CheckGitHookBypass(tt.command))
		})
	}
}

func TestGitFirewallBlocksShellBeforeExecution(t *testing.T) {
	x, _ := newTestExecutor(t, fixture{user: map[string][]string{"allow": {"Bash(*)"}}})
	x.SetGuards(Guards{Git: func(_ context.Context, command, cwd string) (pkgpolicy.Gate, string) {
		require.Equal(t, "git push", command)
		require.NotEmpty(t, cwd)
		return pkgpolicy.GateDeny, "Developer firewall requires workspace access"
	}})
	res := x.Handle(t.Context(), Call{ID: "policy", Name: "shell", Input: json.RawMessage(`{"command":"git push"}`)}, nil, nil)
	require.Equal(t, OutcomeDenied, res.Outcome)
	require.False(t, res.Ran)
	require.Contains(t, res.Output, "workspace access")
}
