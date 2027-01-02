package cmd

import (
	"bytes"
	"cmp"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nullify-platform/cli/internal/managed"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestCommitHookScansForSecretsWhenSignedOut(t *testing.T) {
	const notice = "Nullify checked this commit for secrets only: "
	tests := []struct {
		name     string
		content  string
		config   string
		args     []string
		wantExit int
		want     string
	}{
		{name: "a clean change passes and says what was checked", content: "a = 1\n", args: []string{"--hook"}, wantExit: ExitSuccess, want: notice},
		{name: "a staged secret stops the commit", content: "key = \"AKIA" + "Z7QX5RTWPLM2VN4K\"\n", args: []string{"--hook"}, wantExit: ExitFindings, want: "a.py, line 1"},
		{name: "the message hook does not repeat the scan", content: "key = \"AKIA" + "Z7QX5RTWPLM2VN4K\"\n", args: []string{"--hook", "--commit-msg", "MSG"}, wantExit: ExitSuccess, want: "Nullify did not check the commit message: "},
		{name: "the launcher scans for secrets too", content: "key = \"AKIA" + "Z7QX5RTWPLM2VN4K\"\n", args: []string{"--launcher"}, wantExit: ExitFindings, want: "a.py, line 1"},
		{name: "the launcher lets a clean change pass", content: "a = 1\n", args: []string{"--launcher"}, wantExit: ExitSuccess, want: notice},
		{name: "a scan that cannot run lets the commit through and says so", content: "a = 1\n", config: "filter.x=y.clean", args: []string{"--hook"}, wantExit: ExitSuccess, want: "Nullify did not finish the check of this commit: "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetCommandFlags(t)
			t.Setenv("HOME", t.TempDir())
			for _, name := range []string{"NULLIFY_TOKEN", "NULLIFY_HOST", "NULLIFY_ORG", "NULLIFY_GITHUB_OWNER_ID", "GITHUB_ACTIONS"} {
				t.Setenv(name, "")
			}
			dir := t.TempDir()
			t.Chdir(dir)
			require.NoError(t, os.WriteFile(filepath.Join(dir, "a.py"), []byte(tt.content), 0o600))
			for _, args := range [][]string{{"init", "-q"}, {"add", "a.py"}, {"config", cmp.Or(tt.config, "nullify.test"), "cat"}} {
				require.NoError(t, exec.CommandContext(t.Context(), "git", args...).Run())
			}
			var stderr bytes.Buffer
			cmd := &cobra.Command{}
			cmd.SetContext(t.Context())
			cmd.SetErr(&stderr)

			err := checkGitCommit(t.Context(), cmd, tt.args)

			require.Equal(t, tt.wantExit, ExitCodeForError(err))
			require.Contains(t, stderr.String(), tt.want)
		})
	}
}

func TestAgentCommitWithoutPolicy(t *testing.T) {
	const secret = "key = \"AKIA" + "Z7QX5RTWPLM2VN4K\"\n"
	tests := []struct {
		name    string
		content string
		command string
		hook    bool
		managed *managed.Settings
		want    pkgpolicy.Gate
		wantMsg string
	}{
		{name: "a clean commit continues", content: "a = 1\n", command: "git commit -m x", want: pkgpolicy.GateWarn, wantMsg: "Nullify checked this commit for secrets only: "},
		{name: "a staged secret stops the commit", content: secret, command: "git commit -m x", want: pkgpolicy.GateDeny, wantMsg: "a.py, line 1"},
		{name: "a push continues, and the launcher checks it", content: "a = 1\n", command: "git push origin HEAD", want: pkgpolicy.GateWarn, wantMsg: "did not check the Git policy"},
		{name: "a commit with a push continues", content: "a = 1\n", command: "git commit -m x && git push", want: pkgpolicy.GateWarn, wantMsg: "for secrets only"},
		{name: "a secret with a push stops", content: secret, command: "git commit -m x && git push", want: pkgpolicy.GateDeny, wantMsg: "a.py, line 1"},
		{name: "a commit that skips the repository hooks is still checked", content: secret, command: "git commit --no-verify -m x", want: pkgpolicy.GateDeny, wantMsg: "a.py, line 1"},
		{name: "files that a commit without hooks stages cannot be checked", content: "a = 1\n", command: "git add . && git commit -n -m x", want: pkgpolicy.GateDeny, wantMsg: "Stage them first"},
		{name: "a commit of all changes without hooks cannot be checked", content: "a = 1\n", command: "git commit -anm x", want: pkgpolicy.GateDeny, wantMsg: "Stage them first"},
		{name: "a commit without hooks of staged files continues", content: "a = 1\n", command: "git commit -n -m all", want: pkgpolicy.GateWarn, wantMsg: "for secrets only"},
		{name: "a new branch keeps the staged files", content: "a = 1\n", command: "git checkout -b x && git commit -n -m x", want: pkgpolicy.GateWarn, wantMsg: "for secrets only"},
		{name: "a commit with Git options is checked", content: secret, command: "git -c commit.gpgsign=false -c core.hooksPath=/dev/null commit -m x", want: pkgpolicy.GateDeny, wantMsg: "a.py, line 1"},
		{name: "a clean commit with Git options continues", content: "a = 1\n", command: "git -c core.hooksPath=/dev/null commit -m x", want: pkgpolicy.GateWarn, wantMsg: "for secrets only"},
		{name: "a push that skips the installed hook stops", content: "a = 1\n", command: "git push --no-verify", hook: true, want: pkgpolicy.GateDeny, wantMsg: "can skip it"},
		{name: "a push with other hooks stops", content: "a = 1\n", command: "git -c core.hooksPath=/dev/null push", hook: true, want: pkgpolicy.GateDeny, wantMsg: "can skip it"},
		{name: "a push with no installed hook continues", content: "a = 1\n", command: "git push --no-verify", want: pkgpolicy.GateWarn, wantMsg: "did not check"},
		{name: "patches without hooks cannot be checked", content: "a = 1\n", command: "git am --no-verify x.patch", want: pkgpolicy.GateDeny, wantMsg: "Remove --no-verify"},
		{name: "an alias from the environment stops", content: "a = 1\n", command: "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.x GIT_CONFIG_VALUE_0=push git x", want: pkgpolicy.GateDeny, wantMsg: "overrides are prohibited"},
		{name: "a push on a managed device stops", content: "a = 1\n", command: "git push", managed: &managed.Settings{Files: []string{"policy"}}, want: pkgpolicy.GateDeny, wantMsg: "could not check this command"},
		{name: "a commit on a managed device stops", content: "a = 1\n", command: "git commit -m x", managed: &managed.Settings{Files: []string{"policy"}}, want: pkgpolicy.GateDeny, wantMsg: "could not check this command"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetCommandFlags(t)
			t.Setenv("HOME", t.TempDir())
			for _, name := range []string{"NULLIFY_TOKEN", "NULLIFY_HOST", "NULLIFY_ORG", "NULLIFY_GITHUB_OWNER_ID", "GITHUB_ACTIONS"} {
				t.Setenv(name, "")
			}
			previous := managedSettings
			t.Cleanup(func() { managedSettings = previous })
			managedSettings = tt.managed
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, "a.py"), []byte(tt.content), 0o600))
			for _, args := range [][]string{{"init", "-q"}, {"add", "a.py"}} {
				require.NoError(t, exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...).Run())
			}
			mode := map[bool]os.FileMode{false: 0o600, true: 0o700}[tt.hook]
			require.NoError(t, os.WriteFile(filepath.Join(dir, ".git", "hooks", "pre-push"), []byte("#!/bin/sh\n"+prePushHook.block()), mode))

			gate, msg := evaluateGitHookCommand(t.Context(), tt.command, dir)

			require.Equal(t, tt.want, gate)
			require.Contains(t, msg, tt.wantMsg)
		})
	}
}

func TestOfflineChecksFindSecretsWithoutThePolicy(t *testing.T) {
	const secret = "key = \"AKIA" + "Z7QX5RTWPLM2VN4K\"\n"
	setup := func(t *testing.T) (*cobra.Command, *bytes.Buffer, func(...string) string) {
		resetCommandFlags(t)
		t.Setenv("HOME", t.TempDir())
		for _, name := range []string{"NULLIFY_TOKEN", "NULLIFY_HOST", "NULLIFY_ORG", "NULLIFY_GITHUB_OWNER_ID", "GITHUB_ACTIONS"} {
			t.Setenv(name, "")
		}
		t.Chdir(t.TempDir())
		git := func(args ...string) string {
			out, err := exec.CommandContext(t.Context(), "git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.com"}, args...)...).CombinedOutput()
			require.NoError(t, err, string(out))
			return strings.TrimSpace(string(out))
		}
		git("init", "-q")
		var stderr bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetContext(t.Context())
		cmd.SetErr(&stderr)
		return cmd, &stderr, git
	}

	t.Run("a push hook stops a secret that a later commit removed", func(t *testing.T) {
		cmd, stderr, git := setup(t)
		require.NoError(t, os.WriteFile("a.py", []byte(secret), 0o600))
		git("add", "-A")
		git("commit", "-qm", "add")
		require.NoError(t, os.WriteFile("a.py", []byte("a = 1\n"), 0o600))
		git("commit", "-qam", "remove")
		tip := git("rev-parse", "HEAD")
		cmd.SetIn(strings.NewReader("https://github.com/acme/app\x00refs/heads/x " + tip + " refs/heads/x " + strings.Repeat("0", 40) + "\n\x00"))

		err := checkGitPush(t.Context(), cmd, "--hook")

		require.Equal(t, ExitFindings, ExitCodeForError(err))
		require.Contains(t, stderr.String(), "aws credential")
	})

	t.Run("a folder that has the commit does not hide it from a server without a readable address", func(t *testing.T) {
		cmd, stderr, git := setup(t)
		require.NoError(t, os.WriteFile("a.py", []byte(secret), 0o600))
		git("add", "-A")
		git("commit", "-qm", "add")
		tip := git("rev-parse", "HEAD")
		git("remote", "add", "disk", "/srv/app.git")
		git("update-ref", "refs/remotes/disk/main", tip)
		cmd.SetIn(strings.NewReader("https://git.example.com/app\x00refs/heads/x " + tip + " refs/heads/x " + strings.Repeat("0", 40) + "\n\x00"))

		err := checkGitPush(t.Context(), cmd, "--hook")

		require.Equal(t, ExitFindings, ExitCodeForError(err))
		require.Contains(t, stderr.String(), "aws credential")
	})

	t.Run("a commit message with a secret stops", func(t *testing.T) {
		cmd, stderr, _ := setup(t)
		require.NoError(t, os.WriteFile("MSG", []byte(secret), 0o600))

		err := checkGitCommit(t.Context(), cmd, []string{"--launcher", "--commit-msg", "MSG"})

		require.Equal(t, ExitFindings, ExitCodeForError(err))
		require.Contains(t, stderr.String(), "aws credential")
	})

	t.Run("a folder that cannot be read does not hide a secret in the next one", func(t *testing.T) {
		_, _, git := setup(t)
		require.NoError(t, os.WriteFile("a.py", []byte(secret), 0o600))
		git("add", "-A")

		gate, msg := evaluateGitHookCommand(t.Context(), "git -C "+t.TempDir()+" commit -m x; git commit -m x", ".")

		require.Equal(t, pkgpolicy.GateDeny, gate)
		require.Contains(t, msg, "a.py, line 1")
	})
}

func TestOutputFormatsOfReview(t *testing.T) {
	previous := outputFmt
	t.Cleanup(func() { outputFmt = previous })
	tests := []struct {
		name string
		args []string
		want int
	}{
		{name: "review writes text", args: []string{"review"}, want: ExitSuccess},
		{name: "findings does not", args: []string{"findings"}, want: ExitUsageError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetCommandFlags(t)
			cmd, _, err := rootCmd.Find(tt.args)
			require.NoError(t, err)
			cmd.SetContext(t.Context())
			require.NoError(t, cmd.ParseFlags([]string{"-o", "text"}))

			err = prepareCommand(cmd, nil)

			require.Equal(t, tt.want, ExitCodeForError(err))
		})
	}
}
