package operator

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/release"
)

// factsOfNewerCLI are the facts of a release that needs a newer CLI than the
// one of releaseFixture.
const factsOfNewerCLI = `{"metadata":{"name":"nullify-operator"},"data":{"facts.json":"{\"version\":\"1.2.0\",\"factsSchema\":3,\"cliMinVersion\":\"99.0.0\"}"}}`

func TestNoCommandChangesAReleaseThatNeedsANewerCLI(t *testing.T) {
	for _, args := range [][]string{
		{"config", "set", "domain=a.example", "--chart", "/chart"},
		{"maintenance", "on"},
		{"maintenance", "off"},
		{"rollback", "--backup", "/backup"},
		{"secrets", "init"},
		{"upgrade", "--no-backup"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			testHome(t)
			calls := fakeTools(t, []response{{match: "kubectl*get configmap nullify-operator -o json", out: factsOfNewerCLI}})

			_, _, err := runSelfhosted(t, newReleaseFixture(t).options(), append(args, "--kube-context", "prod", "--apply")...)

			require.ErrorIs(t, err, release.ErrCLITooOld)
			require.ErrorContains(t, err, "Nothing changed")
			requireNoWrites(t, calls)
		})
	}
}

func TestVersionReadsTheCLIThatTheReleaseNeedsFromItsFacts(t *testing.T) {
	testHome(t)
	fakeTools(t, []response{{match: "kubectl*get configmap nullify-operator -o json", out: factsOfNewerCLI}})

	out, _, err := runSelfhosted(t, newReleaseFixture(t).options(), "version", "--kube-context", "prod", "--output", "json")

	require.NoError(t, err)
	var report VersionReport
	dataOf(t, decodeEnvelope(t, out), &report)
	require.Equal(t, VerdictCLIUpdateRequired, report.Verdict)
	require.Contains(t, report.Problems[0], "needs CLI 99.0.0")
	require.Contains(t, report.Problems[0], "nullify update")
}

func TestVersionTellsACLIThatIsTooNewWhichVersionToInstall(t *testing.T) {
	for _, tt := range []struct {
		name     string
		facts    string
		wantText string
	}{
		{name: "the facts name the CLI", facts: `{\"version\":\"1.0.0\",\"factsSchema\":1,\"cliMinVersion\":\"0.40.0\"}`, wantText: "nullify update --version v0.40.0"},
		{name: "the facts do not name the CLI", facts: `{\"version\":\"1.0.0\",\"factsSchema\":1}`, wantText: "install the CLI version that cli.minVersion in its release.json names. To get release.json, run nullify selfhosted release download 1.0.0 --no-chart --no-infra. Then"},
		{name: "the facts do not name the release", facts: `{\"factsSchema\":1}`, wantText: "nullify update --version <version>"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			fakeTools(t, []response{{match: "kubectl*get configmap nullify-operator -o json", out: `{"data":{"facts.json":"` + tt.facts + `"}}`}})

			out, _, err := runSelfhosted(t, newReleaseFixture(t).options(), "version", "--kube-context", "prod", "--output", "json")

			require.NoError(t, err)
			var report VersionReport
			dataOf(t, decodeEnvelope(t, out), &report)
			require.Equal(t, VerdictUnsupportedFacts, report.Verdict)
			require.Contains(t, report.Problems[0], "this CLI is too new")
			require.Contains(t, report.Problems[0], tt.wantText)
			require.Contains(t, report.Problems[0], "NULLIFY_DISABLE_AUTOUPDATE=1")
		})
	}
}

func TestChangeWithACLIThatIsTooNewGivesTheCommandToRun(t *testing.T) {
	testHome(t)
	calls := fakeTools(t, []response{{match: "kubectl*get configmap nullify-operator -o json", out: `{"data":{"facts.json":"{\"version\":\"1.0.0\",\"factsSchema\":1,\"cliMinVersion\":\"0.40.0\"}"}}`}})

	_, _, err := runSelfhosted(t, newReleaseFixture(t).options(), "maintenance", "on", "--kube-context", "prod", "--apply")

	require.ErrorIs(t, err, release.ErrUnsupportedSchema)
	require.ErrorContains(t, err, "Nothing changed")
	require.ErrorContains(t, err, "NULLIFY_DISABLE_AUTOUPDATE=1")
	require.ErrorContains(t, err, "\nNext: nullify update --version v0.40.0")
	requireNoWrites(t, calls)
}

func TestReleaseOfAnOlderFactsSchemaNamesItsCLI(t *testing.T) {
	testHome(t)
	f := newReleaseFixture(t)
	f.editManifest(t, "1.1.0", func(m *release.Manifest) { m.FactsSchema = 1 })
	server, _ := installStateServer(t, http.StatusOK, installStateJSON)
	opts := f.options()
	opts.API = apiOptions(server).API
	licence := writeLicenseFile(t, LicenseClaims{ID: "lic-1", Region: "us"})

	_, stderr, err := runSelfhosted(t, opts, "release", "download", "1.1.0", "--no-chart", "--no-infra", "--dist-url", f.server.URL, "--license", licence)
	require.NoError(t, err)
	require.Contains(t, stderr, "install CLI 0.40.0")

	out, _, err := runSelfhosted(t, opts, "version", "--host", "x", "--output", "json")
	require.NoError(t, err)
	var report VersionReport
	dataOf(t, decodeEnvelope(t, out), &report)
	require.Equal(t, planeAPI, report.Source)
	require.Equal(t, VerdictUnsupportedFacts, report.Verdict)
	require.Contains(t, report.Problems[0], "nullify update --version v0.40.0")
}

func TestCLIUpdateNamesAWayThatWorks(t *testing.T) {
	testHome(t)
	airgapped := writeLicenseFile(t, LicenseClaims{ID: "lic-1", Region: "eu", Deployment: &LicenseDeployment{Connectivity: "airgapped"}})
	imported := t.TempDir()
	folder := filepath.Join(imported, "1.2.0", "public-cli")
	require.NoError(t, os.MkdirAll(folder, 0o700))
	for _, tt := range []struct {
		name     string
		cache    string
		license  string
		facts    chartFacts
		wantText string
		wantNext string
	}{
		{name: "a connected install", cache: t.TempDir(), wantNext: "nullify update"},
		{name: "the imported bundle of the release", cache: imported, wantText: folder},
		{name: "an air-gapped licence", cache: t.TempDir(), license: airgapped, wantText: "offline bundle of release 1.2.0"},
		{name: "an air-gapped release", cache: t.TempDir(), facts: chartFacts{BillingMode: "offline"}, wantText: "offline bundle of release 1.2.0"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := &settings{opts: Options{Distribution: &DistributionOptions{CacheDir: tt.cache}}, g: globalOptions{license: tt.license}, facts: tt.facts}

			next, err := s.cliUpdate(release.ErrCLITooOld, "1.2.0")

			require.Equal(t, tt.wantNext, next)
			require.ErrorIs(t, err, release.ErrCLITooOld)
			require.ErrorContains(t, err, tt.wantText)
		})
	}
}

func TestVersionAndChangesAcceptFactsSchema2(t *testing.T) {
	testHome(t)
	const schema2 = `{"data":{"facts.json":"{\"version\":\"1.2.0\",\"factsSchema\":2,\"cliMinVersion\":\"0.40.0\"}"}}`
	fakeTools(t, []response{{match: "kubectl*get configmap nullify-operator -o json", out: schema2}})

	out, _, err := runSelfhosted(t, newReleaseFixture(t).options(), "version", "--kube-context", "prod", "--output", "json")
	require.NoError(t, err)
	var report VersionReport
	dataOf(t, decodeEnvelope(t, out), &report)
	require.Equal(t, VerdictOK, report.Verdict)
	require.Equal(t, 2, report.FactsSchema)

	k := testKube()
	s := &settings{opts: Options{CLIVersion: "0.50.0"}}
	require.NoError(t, s.checkInstalledRelease(t.Context(), k))
}
