package operator

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/release"
)

const withdrawalReason = "it loses scans"

// withdraw marks a release of the fixture index as withdrawn.
func (f *releaseFixture) withdraw(t *testing.T, version string) {
	t.Helper()
	var index release.Index
	require.NoError(t, json.Unmarshal(f.index, &index))
	for i := range index.Releases {
		if index.Releases[i].Version == version {
			index.Releases[i].Withdrawn = withdrawalReason
		}
	}
	f.index = mustJSON(t, index)
	f.indexSig = f.signer.sign(t, f.index)
}

func TestUpgradeCheckSkipsAWithdrawnRelease(t *testing.T) {
	index := &release.Index{Releases: []release.IndexEntry{{Version: "1.2.0"}, {Version: "1.3.0"}, {Version: "1.4.0", Withdrawn: withdrawalReason}}}

	check := compareIndex(index, "1.2.0")
	require.Equal(t, "1.3.0", check.Next)
	require.Equal(t, "1.3.0", check.Latest)
	require.Empty(t, check.Withdrawn)

	check = compareIndex(index, "1.4.0")
	require.Equal(t, withdrawalReason, check.Withdrawn)
	var out strings.Builder
	check.print(&out)
	require.Contains(t, out.String(), "WARNING: Nullify withdrew the installed release 1.4.0: "+withdrawalReason)
}

func TestUpgradeRefusesAWithdrawnTarget(t *testing.T) {
	chart := chartArchive(t, nil)
	src := testSource(chart, release.IndexEntry{Version: "1.2.0"}, release.IndexEntry{Version: "1.3.0", Withdrawn: withdrawalReason})
	fakeToolsWithInput(t, []response{{match: "kubectl*get configmap nullify-operator*", out: factsVersion("1.2.0")}})

	_, err := resolveTarget(t.Context(), testKube(), src, "1.3.0", "0.44.0")

	require.ErrorIs(t, err, release.ErrWithdrawn)
	require.ErrorContains(t, err, withdrawalReason)
}

func TestUpgradeAwayFromAWithdrawnRelease(t *testing.T) {
	chart := chartArchive(t, nil)
	src := testSource(chart, release.IndexEntry{Version: "1.2.0", Withdrawn: withdrawalReason}, release.IndexEntry{Version: "1.3.0", MinUpgradeFrom: "1.2.0"})
	fakeToolsWithInput(t, []response{{match: "kubectl*get configmap nullify-operator*", out: factsVersion("1.2.0")}})

	target, err := resolveTarget(t.Context(), testKube(), src, "1.3.0", "0.44.0")

	require.NoError(t, err)
	require.Equal(t, "1.3.0", target.manifest.Version)
}

// TestResumeOfAWithdrawnUpgradeContinues checks that an upgrade which changed
// the database before the withdrawal can still end.
func TestResumeOfAWithdrawnUpgradeContinues(t *testing.T) {
	chart := chartArchive(t, nil)
	src := testSource(chart, release.IndexEntry{Version: "1.2.0"}, release.IndexEntry{Version: "1.3.0", Withdrawn: withdrawalReason})
	j := journal{Operation: operationUpgrade, State: journalInterrupted, Holder: "me@host/run-1", To: "1.3.0", Chart: chart,
		ChartSHA256: sha256Hex(mustRead(t, chart)), ChartVerified: true}
	fakeToolsWithInput(t, []response{{match: "kubectl*get configmap nullify-operator*", out: factsVersion("1.2.0")}})
	k := testKube()
	var stderr bytes.Buffer
	k.stderr = &stderr

	resumed, err := resumeChart(t.Context(), k, &j, src, "0.44.0", "", false)

	require.NoError(t, err)
	defer resumed.remove()
	require.Contains(t, stderr.String(), withdrawalReason)
	require.Contains(t, stderr.String(), "The resume continues")
}

func TestUpdateCheckWarnsAboutAWithdrawnInstall(t *testing.T) {
	testHome(t)
	f := newReleaseFixture(t)
	f.withdraw(t, "1.2.0")
	f.cacheIndex(t)

	out, _, err := runSelfhosted(t, f.options(), "update", "check", "--offline", "--installed", "1.2.0")
	require.NoError(t, err)
	require.Contains(t, out, "WARNING: Nullify withdrew the installed release 1.2.0: "+withdrawalReason)

	out, _, err = runSelfhosted(t, f.options(), "update", "check", "--offline", "--installed", "1.0.0", "--output", "json")
	require.Equal(t, ExitUpdateAvailable, exitCode(err))
	var check UpdateCheck
	dataOf(t, decodeEnvelope(t, out), &check)
	require.Equal(t, "1.1.0", check.Latest)
	require.Len(t, check.Available, 1)
	require.Empty(t, check.Withdrawn)
}

func TestNewInstallRefusesAWithdrawnRelease(t *testing.T) {
	testHome(t)
	f := newReleaseFixture(t)
	f.cacheRelease(t, "1.2.0")
	f.withdraw(t, "1.2.0")
	f.cacheIndex(t)
	lic := parsedLicense{claims: LicenseClaims{ID: "lic-1", Region: "eu", Deployment: &LicenseDeployment{Connectivity: "airgapped"}}}
	cmd := &cobra.Command{}
	cmd.SetErr(new(bytes.Buffer))
	cmd.SetContext(t.Context())

	s := &settings{g: globalOptions{}, opts: f.options(), version: "1.2.0"}
	_, _, err := s.newInstallChart(cmd, lic)
	require.ErrorIs(t, err, release.ErrWithdrawn)

	installed := &settings{g: globalOptions{}, opts: f.options(), version: "1.2.0"}
	_, cleanup, err := installed.licensedChart(cmd, lic)
	require.NoError(t, err, "an install that runs the release still gets its chart")
	cleanup()
}

func TestDoctorWarnsAboutAWithdrawnInstall(t *testing.T) {
	testHome(t)
	f := newReleaseFixture(t)
	f.withdraw(t, "1.2.0")
	f.cacheIndex(t)
	s := &settings{g: globalOptions{}, opts: f.options()}

	for _, tt := range []struct {
		installed string
		want      int
	}{{installed: "1.2.0", want: 1}, {installed: "1.1.0"}} {
		fakeTools(t, []response{{match: "kubectl*get configmap nullify-operator*", out: factsVersion(tt.installed)}})
		var out bytes.Buffer
		r := &report{out: &out}

		s.checkWithdrawn(t.Context(), testKube(), r)

		require.Len(t, r.results, tt.want, tt.installed)
		require.Zero(t, r.failed, "a withdrawal is a warning")
	}
}

// TestVulnerabilityDataOfAWithdrawnRelease checks that an install which runs
// a withdrawn release still reads its vulnerability data.
func TestVulnerabilityDataOfAWithdrawnRelease(t *testing.T) {
	testHome(t)
	f := newReleaseFixture(t)
	f.cacheRelease(t, "1.2.0")
	f.withdraw(t, "1.2.0")
	f.cacheIndex(t)
	s := &settings{g: globalOptions{}, opts: f.options()}

	m, _, err := s.cachedRelease("1.2.0")

	require.NoError(t, err)
	require.Equal(t, "1.2.0", m.Version)
}
