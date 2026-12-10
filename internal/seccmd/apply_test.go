package seccmd

import (
	"context"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/api/models"
)

// goMod returns a go.mod of n lines. Line i holds set[i], or "x" when set has no line i.
func goMod(n int, set map[int]string) string {
	lines := make([]string, n)
	for i := range lines {
		lines[i] = "x"
		if v, ok := set[i+1]; ok {
			lines[i] = v
		}
	}
	return strings.Join(lines, "\n") + "\n"
}

// cryptoPinBefore is the go.mod that the fixture diff_sca.json was made for, with filler on the lines it does not touch.
var cryptoPinBefore = goMod(80, map[int]string{
	3:  "go 1.24.6",
	23: "\tgolang.org/x/crypto v0.36.0",
	24: "\tgolang.org/x/net v0.38.0 // indirect",
	25: "\tgolang.org/x/sys v0.31.0 // indirect",
	26: "\tgolang.org/x/tools v0.21.1-0.20240508182429-e35e4ccd0d2d // indirect",
	62: "\tgolang.org/x/text v0.23.0 // indirect",
	75: "\tgolang.org/x/sync v0.12.0 // indirect",
})

var cryptoPinAfter = goMod(82, map[int]string{
	3:  "go 1.26.0",
	4:  "",
	5:  "toolchain go1.26.11",
	25: "\tgolang.org/x/crypto v0.58.1-0.20261009181718-2f1f834330b2",
	26: "\tgolang.org/x/net v0.62.0 // indirect",
	27: "\tgolang.org/x/sys v0.49.0 // indirect",
	28: "\tgolang.org/x/tools v0.51.0 // indirect",
	64: "\tgolang.org/x/text v0.43.0 // indirect",
	77: "\tgolang.org/x/sync v0.24.0 // indirect",
})

// gitRepo makes a git repository with go.mod committed as committed, then writes worktree to go.mod.
func gitRepo(t *testing.T, committed, worktree string) string {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))
	}
	run("init", "-q")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "go.mod"), []byte(committed), 0o600))
	run("add", "go.mod")
	run("-c", "user.name=test", "-c", "user.email=test@example.com", "commit", "-qm", "init")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "go.mod"), []byte(worktree), 0o600))
	return dir
}

func TestFixApply(t *testing.T) {
	stale := strings.Replace(cryptoPinBefore, "go 1.24.6", "go 1.25.0", 1)
	tests := []struct {
		name      string
		committed string
		worktree  string
		want      string
		wantText  string
		wantErr   error
	}{
		{
			name:      "clean checkout gets the fix",
			committed: cryptoPinBefore,
			worktree:  cryptoPinBefore,
			want:      cryptoPinAfter,
			wantText:  `Applied the fix for "Web app's crypto dependency pins vulnerable SSH code it never imports" (01M8DTXVR8XJFBG3EFP2QCJ92Q) to go.mod. Review the change with git diff, then commit it.`,
		},
		{
			name:      "uncommitted change in the file is kept",
			committed: cryptoPinBefore,
			worktree:  cryptoPinBefore + "local edit\n",
			want:      cryptoPinBefore + "local edit\n",
			wantErr:   ErrUncommittedChanges,
		},
		{
			name:      "file that changed since the fix is left alone",
			committed: stale,
			worktree:  stale,
			want:      stale,
			wantErr:   ErrPatchDoesNotApply,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := gitRepo(t, tt.committed, tt.worktree)
			f := &fakeAPI{routes: []route{
				ok("POST", "/admin/findings", cryptoPinRow),
				ok("GET", "/sca/dependencies/findings/"+cryptoPinID+"/autofix/cache/diff", fixture(t, "diff_sca.json")),
			}}
			result, err := f.service("nul-uat/go-webapp-sample", dir).Fix(context.Background(), cryptoPinID)
			require.NoError(t, err)

			text, err := result.Proposal.Apply(context.Background())

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantText, text)
			got, readErr := os.ReadFile(filepath.Join(dir, "go.mod"))
			require.NoError(t, readErr)
			require.Equal(t, tt.want, string(got))
		})
	}
}

func TestUnifiedPatchRefusesUnsafePaths(t *testing.T) {
	line := []models.ModelsDiffLine{{Mode: lineAdded, Number: 1, Content: "x"}}
	hunks := []models.ModelsDiffHunk{{WholeRange: models.ModelsDiffRange{Lines: line}}}
	tests := []struct {
		name     string
		mode     int
		origName string
		path     string
		wantErr  error
	}{
		{name: "file in the repository", mode: 1, origName: "src/app.py", path: "src/app.py"},
		{name: "new file without an old name", mode: fileNew, path: "src/new.py"},
		{name: "parent folder", mode: 1, origName: "../outside.txt", path: "../outside.txt", wantErr: ErrUnsafePatch},
		{name: "absolute path", mode: 1, origName: "/etc/passwd", path: "/etc/passwd", wantErr: ErrUnsafePatch},
		{name: "git folder", mode: 1, origName: ".git/hooks/pre-commit", path: ".git/hooks/pre-commit", wantErr: ErrUnsafePatch},
		{name: "not clean", mode: 1, origName: "src/../../x", path: "src/../../x", wantErr: ErrUnsafePatch},
		{name: "hidden character", mode: 1, origName: "src/app\u202e.py", path: "src/app\u202e.py", wantErr: ErrUnsafePatch},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := unifiedPatch([]models.ModelsDiffFile{{Mode: tt.mode, OrigName: tt.origName, NewName: tt.path, Hunks: hunks}})

			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestRequestFixStartsOnlyOnApprove(t *testing.T) {
	f := &fakeAPI{routes: []route{
		ok("POST", "/admin/findings", sessionKeyRow),
		ok("GET", "/sast/findings/"+sessionKeyID+"/autofix/cache/diff", `{"diffs":[]}`),
		ok("POST", "/sast/findings/"+sessionKeyID+"/autofix/fix", `{"autoFixState":"in_progress_requested","runId":"run-1"}`),
	}}
	result, err := f.service("nul-uat/go-webapp-sample", "").Fix(context.Background(), sessionKeyID)
	require.NoError(t, err)
	require.Equal(t, []string{"POST /admin/findings", "GET /sast/findings/" + sessionKeyID + "/autofix/cache/diff"}, f.calls)

	text, err := result.Proposal.Apply(context.Background())

	require.NoError(t, err)
	require.Equal(t, `Started an autofix for "Hardcoded session key lets anyone forge an admin cookie and take over the API" (01M8WXGS82B2EJ1585M6DY9Y76) (state in_progress_requested). Run /fix 01M8WXGS82B2EJ1585M6DY9Y76 again to see the change when it is ready.`, text)
	require.Equal(t, "POST /sast/findings/"+sessionKeyID+"/autofix/fix", f.calls[len(f.calls)-1])
}

func TestAllowlistAndTicket(t *testing.T) {
	search := ok("POST", "/admin/findings", sessionKeyRow)
	tests := []struct {
		name      string
		run       func(*Service) (Result, error)
		routes    []route
		wantTitle string
		wantText  string
		wantCall  string
		wantBody  string
		wantErr   error
	}{
		{
			name: "allowlist as false positive",
			run: func(s *Service) (Result, error) {
				return s.Allowlist(context.Background(), sessionKeyID+" --as false-positive Test fixture only")
			},
			routes:    []route{search, ok("POST", "/sast/findings/"+sessionKeyID+"/allowlist", `{"version":"sha-68f686af702e"}`)},
			wantTitle: "Allowlist Hardcoded session key lets anyone forge an admin cookie and take over the API",
			wantText:  `Allowlisted "Hardcoded session key lets anyone forge an admin cookie and take over the API" (01M8WXGS82B2EJ1585M6DY9Y76) as UserFalsePositive.`,
			wantCall:  "POST /sast/findings/" + sessionKeyID + "/allowlist",
			wantBody:  `{"allowlistReason":"Test fixture only","allowlistType":"UserFalsePositive"}`,
		},
		{
			name: "ticket names the provider and link",
			run:  func(s *Service) (Result, error) { return s.Ticket(context.Background(), sessionKeyID) },
			routes: []route{search, ok("POST", "/sast/findings/"+sessionKeyID+"/ticket",
				`{"ticket":{"providerId":"Jira","jira":{"issueId":"10042","issueKey":"SEC-42","url":"https://acme.atlassian.net/browse/SEC-42"}},"version":"sha-68f686af702e"}`)},
			wantTitle: "Create a ticket for Hardcoded session key lets anyone forge an admin cookie and take over the API",
			wantText:  `Created a ticket for "Hardcoded session key lets anyone forge an admin cookie and take over the API" (01M8WXGS82B2EJ1585M6DY9Y76): Jira https://acme.atlassian.net/browse/SEC-42`,
			wantCall:  "POST /sast/findings/" + sessionKeyID + "/ticket",
			wantBody:  "{}",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeAPI{routes: tt.routes}
			result, err := tt.run(f.service("", ""))
			require.NoError(t, err)
			require.Equal(t, []string{"POST /admin/findings"}, f.calls)

			text, err := result.Proposal.Apply(context.Background())

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantTitle, result.Proposal.Title)
			require.Equal(t, tt.wantText, text)
			require.Equal(t, tt.wantCall, f.calls[len(f.calls)-1])
			require.Equal(t, tt.wantBody, f.bodies[len(f.bodies)-1])
		})
	}
}

func TestAllowlistDeniedNamesThePermission(t *testing.T) {
	f := &fakeAPI{routes: []route{
		ok("POST", "/admin/findings", sessionKeyRow),
		{method: "POST", path: "/sast/findings/" + sessionKeyID + "/allowlist", status: http.StatusForbidden, body: `{"status":"PERMISSION_DENIED","error":"insufficient permissions"}`},
	}}
	result, err := f.service("", "").Allowlist(context.Background(), sessionKeyID+" not exploitable")
	require.NoError(t, err)

	_, err = result.Proposal.Apply(context.Background())

	require.EqualError(t, err, `allowlist "Hardcoded session key lets anyone forge an admin cookie and take over the API" (01M8WXGS82B2EJ1585M6DY9Y76): `+
		"You need the finding:write permission (role editor or admin) to allowlist findings. Ask an organisation admin. An API token also needs the permission in its scopes. "+
		"(API error 403 on POST /sast/findings/01M8WXGS82B2EJ1585M6DY9Y76/allowlist: insufficient permissions)")
}
