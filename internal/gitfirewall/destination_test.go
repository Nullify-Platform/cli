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
