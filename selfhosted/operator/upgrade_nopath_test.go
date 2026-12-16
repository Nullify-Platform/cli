package operator

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/release"
)

// TestUpgradeCheckWithNoUpgradePath checks the release of a licence whose only
// newer release upgrades from itself: upgrade --check must not call the
// installed release up to date, and must name minUpgradeFrom.
func TestUpgradeCheckWithNoUpgradePath(t *testing.T) {
	index := &release.Index{Releases: []release.IndexEntry{
		{Version: "0.0.0-dev.4"},
		{Version: "0.0.0-dev.10", MinUpgradeFrom: "0.0.0-dev.10"},
	}}

	check := compareIndex(index, "0.0.0-dev.4")

	require.Equal(t, UpgradeCheck{Installed: "0.0.0-dev.4", Latest: "0.0.0-dev.10", NoPath: true, MinUpgradeFrom: "0.0.0-dev.10"}, check)
	var out strings.Builder
	check.print(&out)
	require.Equal(t, "No upgrade path from release 0.0.0-dev.4: release 0.0.0-dev.10, the newest release of the licence, upgrades only from "+
		"0.0.0-dev.10 or later, and no release of the licence upgrades from 0.0.0-dev.4. Ask Nullify for a release that upgrades from 0.0.0-dev.4.\n", out.String())
	err := check.noPathError()
	require.ErrorIs(t, err, release.ErrUpgradePath)
	require.False(t, isOutcome(err), "no upgrade path is a failure, not an outcome with exit code 0 or 10")

	require.True(t, compareIndex(index, "0.0.0-dev.10").UpToDate)
	require.Equal(t, "0.0.0-dev.10", compareIndex(&release.Index{Releases: []release.IndexEntry{
		{Version: "0.0.0-dev.4"}, {Version: "0.0.0-dev.10", MinUpgradeFrom: "0.0.0-dev.4"},
	}}, "0.0.0-dev.4").Next)
}
