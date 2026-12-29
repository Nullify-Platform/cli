package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/providerhome"
	"github.com/stretchr/testify/require"
)

func subscriptionTestHome(t *testing.T) agentlink.Store {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	store, err := agentlink.DefaultStore()
	require.NoError(t, err)
	return store
}

func TestDaemonSubscriptions(t *testing.T) {
	store := subscriptionTestHome(t)
	const key = "example.nullify.ai"
	cfg := agentlink.Config{SubscriptionPools: map[string]map[string][]string{key: {"codex": {"first", "second"}, "claude-code": {"team"}}}}
	require.NoError(t, store.SaveConfig(cfg))
	run := func(args ...string) (string, error) {
		cmd := newDaemonCmd()
		cmd.PersistentFlags().String("output", "", "output format")
		cmd.SetArgs(append([]string{"subscriptions", "--output=table"}, args...))
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		err := cmd.ExecuteContext(t.Context())
		return out.String(), err
	}
	for _, args := range [][]string{{"pin", key, "codex", "team"}, {"pin", "elsewhere", "codex", "first"}, {"pin", key, "codex", ""}, {"pin", key, "invalid", "first"}} {
		_, err := run(args...)
		require.Error(t, err)
	}
	out, err := run("pin", key, "codex", "second")
	require.NoError(t, err)
	require.Contains(t, out, "Pinned: second")
	out, err = run("list", key, "codex", "--json")
	require.NoError(t, err)
	var selection agentlink.SubscriptionSelection
	require.NoError(t, json.Unmarshal([]byte(out), &selection))
	require.Equal(t, []string{"first", "second"}, selection.Profiles)
	require.Equal(t, "second", selection.Selected)
	require.False(t, selection.Stale)
	require.NoFileExists(t, filepath.Join(store.Dir, "host.json"))
	file, err := os.Stat(filepath.Join(store.Dir, "subscription-pins.json"))
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		require.Zero(t, file.Mode().Perm()&0077)
	}
	cfg.SubscriptionPools = nil
	require.NoError(t, store.SaveConfig(cfg))
	out, err = run("list", key, "codex")
	require.NoError(t, err)
	require.Contains(t, out, "no longer in this pool")
	out, err = run("auto", key, "codex")
	require.NoError(t, err)
	require.Contains(t, out, "Selection: automatic")
}

func TestDaemonLoginProfiles(t *testing.T) {
	store := subscriptionTestHome(t)
	t.Setenv("ANTHROPIC_API_KEY", "inherited")
	t.Setenv("CODEX_HOME", "inherited")
	t.Setenv("OPENAI_BASE_URL", "inherited")
	for _, agent := range []string{"claude-code", "codex"} {
		home, err := providerhome.LoginHome(agent, "work", true)
		require.NoError(t, err)
		login := subscriptionLoginCommand(t.Context(), agent, home, false)
		require.NotContains(t, strings.Join(login.Env, "\n"), "inherited")
		require.Contains(t, login.Env, home.Key+"="+home.Dir)
		require.Equal(t, home.Dir, login.Dir)
		if agent == "claude-code" {
			require.Equal(t, []string{"claude", "auth", "login", "--claudeai"}, login.Args)
		} else {
			require.Equal(t, []string{"codex", "login", "--device-auth"}, login.Args)
		}
		require.NoFileExists(t, filepath.Join(filepath.Dir(home.Dir), ".active"))
	}
	for _, bad := range []string{"default", "", "../other", "unsafe name"} {
		_, err := providerhome.LoginHome("codex", bad, true)
		require.Error(t, err)
	}
	if runtime.GOOS != "windows" {
		alias := filepath.Join(filepath.Dir(store.Dir), "subscriptions", "codex", "alias")
		require.NoError(t, os.Symlink(t.TempDir(), alias))
		_, err := providerhome.LoginHome("codex", "alias", true)
		require.Error(t, err)
	}
}

func TestDaemonLoginStatusDoesNotPrintProviderOutput(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture")
	}
	subscriptionTestHome(t)
	bin := t.TempDir()
	t.Setenv("PATH", bin)
	_, err := providerhome.LoginHome("codex", "work", true)
	require.NoError(t, err)
	for _, code := range []string{"0", "1"} {
		script := "#!/bin/sh\n[ \"$*\" = 'login status' ] || exit 2\necho account-details >&2\necho account-details\nexit " + code + "\n"
		require.NoError(t, os.WriteFile(filepath.Join(bin, "codex"), []byte(script), 0700))
		cmd := newDaemonCmd()
		cmd.SetArgs([]string{"login", "codex", "work", "--status"})
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		err := cmd.ExecuteContext(t.Context())
		if code == "0" {
			require.NoError(t, err)
			require.JSONEq(t, `{"backend":"codex","profile":"work","signedIn":true}`, out.String())
		} else {
			require.Error(t, err)
		}
		require.NotContains(t, out.String(), "account-details")
	}
}
