package gitfirewall

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGitDestinationPreflight(t *testing.T) {
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	dir := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...).CombinedOutput()
		require.NoError(t, err, string(out))
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	head := git("symbolic-ref", "--short", "HEAD")
	p := offPolicy()
	p.Destination, p.Owners = Block, "github.com/acme"
	check := func(name string, blocked bool) {
		t.Helper()
		got := p.CheckDestinations(t.Context(), dir, name, false)
		require.Equal(t, blocked, got.Blocked, got.Findings)
	}
	const safe = "https://github.com/acme/project.git"
	const other = "ssh://git@github.com/other/project.git"
	git("remote", "add", "origin", safe)
	check("", false)
	check("origin", false)
	check(safe, false)
	check(other, true)
	unread := p.CheckDestinations(t.Context(), dir, "https://jane:secret@github.com/acme/project.git", false)
	require.True(t, unread.Blocked)
	require.Equal(t, []Finding{{"destination", "The push address has a form that Nullify does not read: github.com"}}, unread.Findings)
	git("remote", "add", "external", other)
	git("config", "branch."+head+".remote", "external")
	check("", true)
	git("config", "remote.pushDefault", "origin")
	check("", false)
	git("config", "branch."+head+".pushRemote", "external")
	check("", true)
	git("config", "url.ssh://git@github.com/other/.pushInsteadOf", "https://github.com/acme/")
	check("origin", true)
	check(safe, true)
	git("config", "url.ssh://git@github.com/acme/.insteadOf", "company:")
	check("company:project.git", false)
	git("remote", "set-url", "--add", "--push", "origin", "git@github.com:acme/one.git")
	check("origin", false)
	git("remote", "set-url", "--add", "--push", "origin", "git@github.com:acme/two.git")
	check("origin", false)
	require.True(t, p.CheckDestinations(t.Context(), dir, "origin", true).Blocked)
	git("remote", "set-url", "--add", "--push", "origin", other)
	check("origin", true)
	p.Destination = Audit
	audit := p.CheckDestinations(t.Context(), dir, "origin", false)
	require.False(t, audit.Blocked)
	require.Empty(t, audit.Findings)
	require.Len(t, audit.AuditFindings, 1)

	p.Destination = Warn
	warned := p.CheckDestinations(t.Context(), dir, "origin", false)
	require.False(t, warned.Blocked)
	require.Len(t, warned.Findings, 1)

	p.Destination = BlockWithOverride
	overridable := p.CheckDestinations(t.Context(), dir, "origin", false)
	require.True(t, overridable.Blocked)
	require.True(t, overridable.OverridableOnly)
}

func TestLocalDestination(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) {
		out, err := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...).CombinedOutput()
		require.NoError(t, err, string(out))
	}
	run("init", "-q")
	run("remote", "add", "disk", "/srv/app.git")
	run("remote", "add", "host", "https://git.example.com/acme/app.git")
	run("remote", "add", "both", "/srv/app.git")
	run("remote", "set-url", "--add", "--push", "both", "/srv/app.git")
	run("remote", "set-url", "--add", "--push", "both", "https://git.example.com/acme/app.git")
	run("config", "url.https://git.example.com/.pushInsteadOf", "/mirror/")
	run("config", "remote.../scripted.git.receivepack", "/tmp/script")
	run("config", "remote.../named.git.url", "https://git.example.com/acme/app.git")
	tests := []struct {
		target string
		want   bool
	}{
		{target: "../scripted.git"},
		{target: "../named.git"},
		{target: "disk", want: true},
		{target: "/srv/app.git", want: true},
		{target: "../app.git", want: true},
		{target: "file:///srv/app.git", want: true},
		{target: "host"},
		{target: "both"},
		{target: "/mirror/app.git"},
		{target: "//server/share/app.git"},
		{target: "file://server/share/app.git"},
		{target: "git@git.example.com:acme/app.git"},
		{target: "missing"},
	}
	for _, tt := range tests {
		t.Run(tt.target, func(t *testing.T) {
			require.Equal(t, tt.want, LocalDestination(t.Context(), dir, tt.target))
		})
	}
}
