//go:build !windows

package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nullify-platform/cli/internal/gitfirewall"
	"github.com/nullify-platform/cli/internal/localfirewall"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestUserFirewallLifecycle(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("ZDOTDIR", "")
	native := filepath.Join(home, "native")
	require.NoError(t, os.Mkdir(native, 0700))
	t.Setenv("PATH", native)
	install := func(name string) {
		require.NoError(t, os.WriteFile(filepath.Join(native, name), []byte("#!/bin/sh\nexit 0\n"), 0700))
	}
	for _, name := range []string{"git", "npm", "pnpm", "go", "pip3"} {
		install(name)
	}
	cmd := &cobra.Command{}
	cmd.Flags().String("shell", "zsh", "")
	cmd.Flags().Bool("yes", true, "")
	cmd.Flags().Bool("dry-run", true, "")
	var out bytes.Buffer
	cmd.SetErr(&out)
	f, err := currentFirewall(cmd)
	require.NoError(t, err)
	const original = "export EXISTING=keep\n"
	require.NoError(t, os.WriteFile(f.profile, []byte(original), 0600))
	require.NoError(t, f.change(cmd, true))
	require.NoDirExists(t, f.bin)
	require.NoError(t, cmd.Flags().Set("dry-run", "false"))
	for range 2 {
		require.NoError(t, f.change(cmd, true))
	}
	// Verify both ~/.zshrc and ~/.zshenv were activated for zsh.
	zshenv := filepath.Join(filepath.Dir(f.profile), ".zshenv")
	zshenvActive, err := localfirewall.ProfileActive(zshenv, f.bin)
	require.NoError(t, err)
	require.True(t, zshenvActive)
	require.False(t, f.checks()[1].OK)
	t.Setenv("PATH", f.bin+":"+native)
	for _, check := range f.checks() {
		require.True(t, check.OK, check.Detail)
	}
	for _, name := range []string{"git", "npm", "pnpm", "go", "pip3"} {
		args, ok := userFirewallArgs([]string{name, "--version", "with space", "--managed=false"})
		require.True(t, ok, name)
		want := []string{"packages", "run", "--", name}
		if name == "git" {
			want = []string{"git", "--"}
		}
		require.Equal(t, append(want, "--version", "with space", "--managed=false"), args)
		bin, err := nativeFirewallPath(name)
		require.NoError(t, err)
		require.Equal(t, filepath.Join(native, name), bin)
	}
	_, ok := userFirewallArgs([]string{filepath.Join(native, "npm")})
	require.False(t, ok)
	install("uv")
	require.Error(t, localfirewall.Check(f.bin, f.self, "uv"))
	require.NoError(t, f.change(cmd, true))
	require.NoError(t, localfirewall.Check(f.bin, f.self, "uv"))
	for range 2 {
		require.NoError(t, f.change(cmd, false))
	}
	data, err := os.ReadFile(f.profile)
	require.NoError(t, err)
	require.Equal(t, original, string(data))
	require.NoFileExists(t, zshenv)
	require.NoFileExists(t, filepath.Join(f.bin, "git"))
	require.FileExists(t, filepath.Join(native, "git"))
}

func TestUserFirewallCollisionLeavesProfileIntact(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("ZDOTDIR", "")
	t.Setenv("PATH", home)
	cmd := &cobra.Command{}
	cmd.Flags().String("shell", "zsh", "")
	cmd.Flags().Bool("yes", false, "")
	cmd.Flags().Bool("dry-run", false, "")
	f, err := currentFirewall(cmd)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(home, "git"), []byte("test"), 0700))
	require.NoError(t, os.MkdirAll(f.bin, 0700))
	target := filepath.Join(f.bin, "git")
	require.NoError(t, os.WriteFile(target, []byte("owned"), 0600))
	cmd.SetIn(strings.NewReader("no\n"))
	require.ErrorContains(t, f.change(cmd, true), "cancelled")
	require.NoFileExists(t, f.profile)
	cmd.SetIn(strings.NewReader("yes\n"))
	require.Error(t, f.change(cmd, true))
	require.NoFileExists(t, f.profile)
	data, err := os.ReadFile(target)
	require.NoError(t, err)
	require.Equal(t, "owned", string(data))
}

func TestFirewallDoctorOutput(t *testing.T) {
	old := outputFmt
	t.Cleanup(func() { outputFmt = old })
	outputFmt = "json"
	cmd := &cobra.Command{}
	var out bytes.Buffer
	cmd.SetOut(&out)
	checks := []routingCheck{{"git", false, "shadowed"}}
	err := writeFirewallChecks(cmd, checks)
	require.Error(t, err)
	require.Equal(t, 1, ExitCodeForError(err))
	var result struct {
		Checks []routingCheck
		Scope  string
	}
	require.NoError(t, json.Unmarshal(out.Bytes(), &result))
	require.Equal(t, checks, result.Checks)
	require.Contains(t, result.Scope, "PATH")
}

func TestFirewallPackagePolicyDiagnostics(t *testing.T) {
	old := outputFmt
	t.Cleanup(func() { outputFmt = old })
	outputFmt = "table"
	for _, tt := range []struct {
		name string
		err  error
		want string
	}{
		{name: "disabled", err: pkgpolicy.ErrNoPolicy, want: "check the package firewall entitlement"},
		{name: "missing route", err: pkgpolicy.ErrNoFirewall, want: "verify the server version"},
		{name: "permission denied", err: pkgpolicy.ErrAccessRefused, want: "verify your permissions"},
		{name: "unknown", err: errors.New("arbitrary server response"), want: "Check workspace access and connectivity"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			detail := pkgpolicy.PackagePolicyProblem(fmt.Errorf("request failed: %w", tt.err))
			var doctor, status bytes.Buffer
			cmd := &cobra.Command{}
			cmd.SetOut(&doctor)
			err := writeFirewallChecks(cmd, []routingCheck{{Name: "Package policy", Detail: detail}})
			require.Equal(t, 1, ExitCodeForError(err))
			require.Contains(t, doctor.String(), tt.want)

			st := firewallStatusOutput{PackagePolicy: &firewallPackageStatus{Detail: detail}}
			require.NoError(t, writeFirewallStatus(&status, st, false))
			require.Contains(t, status.String(), tt.want)
			require.NotContains(t, status.String(), "arbitrary server response")
			require.NotContains(t, status.String(), "tier=")
		})
	}
}

func TestFirewallDoctorReportsStaleLaunchers(t *testing.T) {
	home := t.TempDir()
	native := filepath.Join(home, "native")
	require.NoError(t, os.Mkdir(native, 0o700))
	self, err := os.Executable()
	require.NoError(t, err)
	f := userFirewall{bin: localfirewall.BinDir(home), profile: filepath.Join(home, ".zshrc"), self: self}
	for _, p := range f.allProfiles() {
		require.NoError(t, localfirewall.SetProfile(p, f.bin, true))
	}
	require.NoError(t, localfirewall.Install(f.bin, self, []string{"git", "npm", "pip"}))
	for _, name := range []string{"git", "npm"} {
		require.NoError(t, os.WriteFile(filepath.Join(native, name), []byte("#!/bin/sh\nexit 0\n"), 0o700))
	}
	t.Setenv("PATH", f.bin+":"+native)
	var failed []string
	for _, check := range f.checks() {
		if !check.OK {
			failed = append(failed, check.Name)
			require.Contains(t, check.Detail, "without a native executable")
		}
	}
	require.Equal(t, []string{"pip"}, failed)
	t.Setenv("HOME", home)
	st := collectFirewallStatus(t.Context(), f)
	require.Equal(t, []string{"pip"}, st.MissingShims)
	require.Equal(t, []string{"git", "npm"}, st.ShimmedTools)
	require.Equal(t, "Git active · Package launchers 1/2 · nullify firewall doctor", localFirewallSummary())

	shadow := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(shadow, "npm"), []byte("#!/bin/sh\nexit 0\n"), 0o700))
	t.Setenv("PATH", shadow+":"+f.bin+":"+native)
	require.Equal(t, "Git active · Package launchers 0/2 · nullify firewall doctor", localFirewallSummary())
	failed = nil
	for _, check := range runFirewallCanaryChecks(t.Context(), f) {
		if !check.OK && (check.Name == "npm" || check.Name == "pip") {
			failed = append(failed, check.Name)
		}
	}
	require.Equal(t, []string{"npm", "pip"}, failed)
}

func TestFirewallUsesStableNullifyPathAcrossUpgrades(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	one, two := filepath.Join(home, "v1"), filepath.Join(home, "v2")
	for _, name := range []string{one, two} {
		require.NoError(t, os.WriteFile(name, []byte("test binary"), 0o700))
	}
	link := filepath.Join(home, "nullify")
	require.NoError(t, os.Symlink(one, link))
	t.Setenv("PATH", home)
	require.Equal(t, link, firewallLauncher(one, "nullify"))
	require.Equal(t, two, firewallLauncher(two, "nullify"))
	bin := localfirewall.BinDir(home)
	require.NoError(t, localfirewall.Install(bin, firewallLauncher(one, link), []string{"git"}))
	require.NoError(t, os.Remove(link))
	require.NoError(t, os.Symlink(two, link))
	require.NoError(t, os.Remove(one))
	t.Setenv("PATH", bin+":"+home)
	require.True(t, localfirewall.IsShim(bin, two, "git"))
	require.NoError(t, localfirewall.Install(bin, two, []string{"git"}))
	require.NoError(t, localfirewall.Remove(bin, two))
}

func TestFirewallIdentityMismatchPreservesProfileAndRejectsGitDispatch(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	bin := localfirewall.BinDir(home)
	t.Setenv("PATH", bin)
	self, err := os.Executable()
	require.NoError(t, err)
	other := filepath.Join(home, "unrelated")
	require.NoError(t, os.WriteFile(other, []byte("test"), 0o700))
	f := userFirewall{bin: bin, profile: filepath.Join(home, ".zshrc"), self: self}
	require.NoError(t, localfirewall.Install(bin, other, []string{"git", "npm"}))
	require.NoError(t, localfirewall.SetProfile(f.profile, bin, true))
	cmd := &cobra.Command{}
	cmd.Flags().Bool("yes", true, "")
	cmd.Flags().Bool("dry-run", false, "")
	require.ErrorContains(t, f.change(cmd, false), "another executable")
	active, err := localfirewall.ProfileActive(f.profile, bin)
	require.NoError(t, err)
	require.True(t, active)
	args, err := firewallArgs([]string{"git", "auth", "logout"})
	require.ErrorContains(t, err, "cannot verify")
	require.Nil(t, args)
	args, err = firewallArgs([]string{"nullify", "auth", "logout"})
	require.NoError(t, err)
	require.Nil(t, args)
	args, err = firewallArgs([]string{"npm", "--version"})
	require.NoError(t, err)
	require.Equal(t, []string{"packages", "run", "--managed", "--", "npm", "--version"}, args)
}

func TestFirewallDoctorCoverageChecksGitCommitAndPush(t *testing.T) {
	home := t.TempDir()
	native := filepath.Join(home, "native")
	require.NoError(t, os.Mkdir(native, 0o700))
	self, err := os.Executable()
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(native, "git"), []byte("#!/bin/sh\nexit 0\n"), 0o700))
	f := userFirewall{bin: localfirewall.BinDir(home), profile: filepath.Join(home, ".zshrc"), self: self}
	require.NoError(t, localfirewall.Install(f.bin, self, []string{"git"}))
	t.Setenv("PATH", f.bin+":"+native)

	checks := firewallCoverageChecks(t.Context(), f)
	require.GreaterOrEqual(t, len(checks), 2)
	require.Equal(t, "Git interception", checks[0].Name)
	require.True(t, checks[0].OK)
	require.Contains(t, checks[0].Detail, "git commit")
	require.Contains(t, checks[0].Detail, "git push")
	require.Equal(t, "Managed settings", checks[1].Name)
	require.True(t, checks[1].OK)
}

func TestFirewallStatusAndCanaryTestCommands(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	native := filepath.Join(home, "native")
	require.NoError(t, os.Mkdir(native, 0o700))
	self, err := os.Executable()
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(native, "git"), []byte("#!/bin/sh\nexit 0\n"), 0o700))
	f := userFirewall{bin: localfirewall.BinDir(home), profile: filepath.Join(home, ".zshrc"), self: self}
	for _, p := range f.allProfiles() {
		require.NoError(t, localfirewall.SetProfile(p, f.bin, true))
	}
	require.NoError(t, localfirewall.Install(f.bin, self, []string{"git"}))
	t.Setenv("PATH", f.bin+":"+native)

	// Status text and JSON output.
	st := firewallStatusOutput{
		BinDir:        f.bin,
		ShellProfile:  f.profile,
		ProfileActive: true,
		ShimmedTools:  []string{"git"},
		PackagePolicy: &firewallPackageStatus{Available: true, Detail: "Package checks available."},
	}
	var textOut, jsonOut bytes.Buffer
	require.NoError(t, writeFirewallStatus(&textOut, st, false))
	require.Contains(t, textOut.String(), "Shell Profile:")
	require.Contains(t, textOut.String(), "Active Shims:    1 (git)")
	require.Contains(t, textOut.String(), "Package checks available.")
	require.NotContains(t, textOut.String(), "overrideNotify=false")
	require.NoError(t, writeFirewallStatus(&jsonOut, st, true))
	var decoded firewallStatusOutput
	require.NoError(t, json.Unmarshal(jsonOut.Bytes(), &decoded))
	require.True(t, decoded.ProfileActive)
	require.Equal(t, []string{"git"}, decoded.ShimmedTools)

	// Offline secret & SAST canary checks pass.
	checks := runFirewallCanaryChecks(t.Context(), f)
	byName := make(map[string]routingCheck)
	for _, c := range checks {
		byName[c.Name] = c
	}
	require.True(t, byName["Shims"].OK, byName["Shims"].Detail)
	require.True(t, byName["Secret canary"].OK, byName["Secret canary"].Detail)
	require.True(t, byName["Code vuln canary"].OK, byName["Code vuln canary"].Detail)
}

func TestFirewallDoctorOutputTableVsJSONAndCompanionProfile(t *testing.T) {
	// Explicit -o table must output human-readable text even when outputFmt defaults to json.
	old := outputFmt
	t.Cleanup(func() { outputFmt = old })
	outputFmt = "json"

	tableCmd := &cobra.Command{}
	tableCmd.Flags().StringP("output", "o", "json", "")
	tableCmd.Flags().Bool("json", false, "")
	require.NoError(t, tableCmd.Flags().Set("output", "table"))
	var tableOut bytes.Buffer
	tableCmd.SetOut(&tableOut)
	require.NoError(t, writeFirewallChecks(tableCmd, []routingCheck{{"Shims", true, "active"}}))
	require.Contains(t, tableOut.String(), "OK    Shims")
	require.NotContains(t, tableOut.String(), `"checks"`)

	// Companion ~/.zshenv missing fails Shell profile check and is reported in status.
	home := t.TempDir()
	self, err := os.Executable()
	require.NoError(t, err)
	f := userFirewall{bin: localfirewall.BinDir(home), profile: filepath.Join(home, ".zshrc"), self: self}
	require.NoError(t, localfirewall.SetProfile(f.profile, f.bin, true))
	checks := f.checks()
	require.Equal(t, "Shell profile", checks[0].Name)
	require.False(t, checks[0].OK)
	require.Contains(t, checks[0].Detail, ".zshenv")

	st := collectFirewallStatus(t.Context(), f)
	zshenv := filepath.Join(home, ".zshenv")
	require.True(t, st.ProfileActive)
	require.Contains(t, st.CompanionProfiles, zshenv)
	require.False(t, st.CompanionProfiles[zshenv])

	var statusText bytes.Buffer
	require.NoError(t, writeFirewallStatus(&statusText, st, false))
	require.Contains(t, statusText.String(), "Shell Companion:")
	require.Contains(t, statusText.String(), ".zshenv (inactive)")
}

func TestFirewallLauncherStartup(t *testing.T) {
	if os.Getenv("NULLIFY_TEST_LAUNCHER") == "child" {
		args, ok := userFirewallArgs(os.Args)
		require.True(t, ok)
		require.Empty(t, apiCmd.Commands())
		for _, path := range [][]string{{"git"}, {"packages", "run"}, {"secrets", "scan-file"}} {
			command, rest, err := rootCmd.Find(path)
			require.NoError(t, err)
			require.Empty(t, rest)
			require.True(t, command.Runnable())
		}
		require.Contains(t, []string{"git", "packages"}, args[0])
		return
	}
	require.NotEmpty(t, apiCmd.Commands())
	t.Setenv("NULLIFY_TEST_LAUNCHER", "child")
	home := t.TempDir()
	t.Setenv("HOME", home)
	bin := localfirewall.BinDir(home)
	self, err := os.Executable()
	require.NoError(t, err)
	tools := []string{"git", "npm"}
	require.NoError(t, localfirewall.Install(bin, self, tools))
	for _, childHome := range []string{home, t.TempDir()} {
		for _, tool := range tools {
			child := exec.CommandContext(t.Context(), filepath.Join(bin, tool), "-test.run=^TestFirewallLauncherStartup$")
			child.Env = append(os.Environ(), "HOME="+childHome)
			out, err := child.CombinedOutput()
			require.NoError(t, err, string(out))
		}
	}
}

func TestFirewallStatusDisabled(t *testing.T) {
	st := firewallStatusOutput{
		GitPolicy:     &firewallGitStatus{},
		PackagePolicy: &firewallPackageStatus{},
	}
	st.GitPolicy.setProblem(gitfirewall.ErrPlanDisabled)
	st.PackagePolicy.setProblem(fmt.Errorf("settings: %w", pkgpolicy.ErrNoPolicy))
	var out bytes.Buffer
	require.NoError(t, writeFirewallStatus(&out, st, false))
	require.Contains(t, out.String(), "Git firewall is disabled")
	require.Contains(t, out.String(), "Package firewall is disabled")
	require.NotContains(t, out.String(), "unavailable")
	out.Reset()
	require.NoError(t, writeFirewallStatus(&out, st, true))
	var decoded firewallStatusOutput
	require.NoError(t, json.Unmarshal(out.Bytes(), &decoded))
	require.True(t, decoded.GitPolicy.Disabled)
	require.True(t, decoded.PackagePolicy.Disabled)
	require.False(t, decoded.GitPolicy.Available)
	require.False(t, decoded.PackagePolicy.Available)

	st.GitPolicy.setProblem(gitfirewall.ErrUnavailable)
	require.False(t, st.GitPolicy.Disabled)
	for _, err := range []error{pkgpolicy.ErrAccessRefused, pkgpolicy.ErrNoFirewall, errors.New("offline")} {
		st.PackagePolicy.setProblem(err)
		require.False(t, st.PackagePolicy.Disabled)
		out.Reset()
		require.NoError(t, writeFirewallStatus(&out, st, false))
		require.Contains(t, out.String(), "Git Policy:      unavailable")
		require.Contains(t, out.String(), "Package Policy:  unavailable")
	}
}

func TestFirewallStatusPartialRouting(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	native := filepath.Join(home, "native")
	require.NoError(t, os.Mkdir(native, 0o700))
	for _, tool := range []string{"git", "npm"} {
		require.NoError(t, os.WriteFile(filepath.Join(native, tool), []byte("#!/bin/sh\necho \"$HOME/hooks\"\n"), 0o700))
	}
	self, err := os.Executable()
	require.NoError(t, err)
	f := userFirewall{bin: localfirewall.BinDir(home), profile: filepath.Join(home, ".zshrc"), self: self}
	require.NoError(t, localfirewall.Install(f.bin, self, []string{"git", "npm"}))
	require.NoError(t, os.Rename(filepath.Join(f.bin, "git"), filepath.Join(f.bin, "git.disabled")))
	t.Setenv("PATH", f.bin+":"+native)
	st := collectFirewallStatus(t.Context(), f)
	require.Equal(t, []string{"npm"}, st.ShimmedTools)
	require.Contains(t, st.MissingShims, "git")
	st.GitPolicy = &firewallGitStatus{Available: true, Revision: 3}
	var out bytes.Buffer
	require.NoError(t, writeFirewallStatus(&out, st, false))
	require.Contains(t, out.String(), "Git commits and pushes may go unchecked")
	require.Contains(t, out.String(), "Git Policy:      rev 3")

	st.GitHooks["pre-push"] = "installed"
	out.Reset()
	require.NoError(t, writeFirewallStatus(&out, st, false))
	require.NotContains(t, out.String(), "may go unchecked")
	st.GitHooks = nil
	out.Reset()
	require.NoError(t, writeFirewallStatus(&out, st, false))
	require.NotContains(t, out.String(), "may go unchecked")
}
