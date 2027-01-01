package operator

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/profile"
	"github.com/nullify-platform/cli/selfhosted/registrycred"
	"github.com/nullify-platform/cli/selfhosted/release"
	"github.com/nullify-platform/cli/selfhosted/trust"
)

func TestOutputJSONEnvelope(t *testing.T) {
	testHome(t)

	out, _, err := runSelfhosted(t, Options{}, "install", "list", "--output", "json")
	require.NoError(t, err)
	e := decodeEnvelope(t, out)
	require.Equal(t, "selfhosted install list", e.Command)
	require.True(t, e.OK)
	var list profileList
	dataOf(t, e, &list)
	require.Empty(t, list.Installs)

	_, _, err = runSelfhosted(t, Options{}, "install", "list", "--output", "yaml")
	require.ErrorIs(t, err, ErrInvalidOption)
}

func TestOutputJSONEnvelopeOfAFailure(t *testing.T) {
	testHome(t)
	out, _, err := runSelfhosted(t, Options{}, "install", "use", "missing", "--output", "json")
	require.ErrorIs(t, err, profile.ErrNotFound)
	e := decodeEnvelope(t, out)
	require.False(t, e.OK)
	require.Contains(t, e.Error, "missing")
}

func TestJSONSinkKeepsTextChecksAndJSON(t *testing.T) {
	sink := &jsonSink{}
	r := &report{out: sink, table: true}
	r.pass("release", "deployed")
	r.add(checkResult{check: "pods", status: statusFail, detail: "1 crash loop", fix: "nullify selfhosted diagnose"})
	r.flush()
	_, _ = sink.Write([]byte("line one\nline two\n"))
	e := sink.envelope("selfhosted health", r.result())
	require.False(t, e.OK)
	require.Equal(t, []Check{{Check: "release", Status: statusPass, Detail: "deployed"}, {Check: "pods", Status: statusFail, Detail: "1 crash loop", Fix: "nullify selfhosted diagnose"}}, e.Checks)
	require.Equal(t, []string{"line one", "line two"}, e.Output)

	raw := &jsonSink{}
	_, _ = raw.Write([]byte(`{"products":["code"]}`))
	require.JSONEq(t, `{"products":["code"]}`, string(raw.envelope("selfhosted info", nil).Data.(json.RawMessage)))

	big := &jsonSink{}
	_, _ = big.Write(make([]byte, maxCapturedOutput+10))
	require.True(t, big.envelope("x", nil).Truncated)
}

func TestInstallProfiles(t *testing.T) {
	home := testHome(t)
	licence := writeLicenseFile(t, LicenseClaims{ID: "lic-1", Region: "eu", Deployment: &LicenseDeployment{Connectivity: "airgapped"}})
	t.Chdir(filepath.Dir(licence))

	_, _, err := runSelfhosted(t, Options{}, "install", "add", "lab", "--kube-context", "lab-ctx", "--namespace", "team",
		"--host", "https://nullify.example.com/api", "--license", filepath.Base(licence))
	require.NoError(t, err)
	_, _, err = runSelfhosted(t, Options{}, "install", "add", "prod", "--kube-context", "prod-ctx", "--use")
	require.NoError(t, err)
	_, _, err = runSelfhosted(t, Options{}, "install", "add", "bad", "--license", licence, "--region", "us")
	require.ErrorIs(t, err, ErrLicenseConflict)

	out, _, err := runSelfhosted(t, Options{}, "install", "list", "--output", "json")
	require.NoError(t, err)
	var list profileList
	dataOf(t, decodeEnvelope(t, out), &list)
	require.Equal(t, "prod", list.Current)
	require.Len(t, list.Installs, 2)
	require.Equal(t, profile.Install{Name: "lab", Host: "https://nullify.example.com/api", KubeContext: "lab-ctx", Namespace: "team", License: licence, Region: "eu", Connectivity: "airgapped"}, list.Installs[0])

	info, err := os.Stat(filepath.Join(home, ".nullify", "selfhosted", "installs.yaml"))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	text, _, err := runSelfhosted(t, Options{}, "install", "list")
	require.NoError(t, err)
	require.Contains(t, text, "*        prod")

	_, _, err = runSelfhosted(t, Options{}, "install", "use", "lab")
	require.NoError(t, err)
	t.Setenv(profile.EnvInstall, "")
	require.True(t, profile.SelectedAirgapped(""))

	_, _, err = runSelfhosted(t, Options{}, "install", "remove", "lab")
	require.NoError(t, err)
	require.False(t, profile.SelectedAirgapped(""))
}

func TestProfileFillsTheClusterSettings(t *testing.T) {
	testHome(t)
	_, _, err := runSelfhosted(t, Options{}, "install", "add", "prod", "--kube-context", "prod-ctx", "--namespace", "team", "--release", "acme")
	require.NoError(t, err)

	calls := fakeTools(t, []response{
		{match: "kubectl --context prod-ctx --namespace team get deployment,statefulset,daemonset *", out: "deployment.apps/acme-api\n"},
		{match: "kubectl --context prod-ctx --namespace team-jobs get deployment,statefulset,daemonset *", out: ""},
	})
	out, _, err := runSelfhosted(t, Options{}, "rollout", "status", "--output", "json")
	require.NoError(t, err)
	e := decodeEnvelope(t, out)
	require.Equal(t, []Check{{Check: "deployment.apps/acme-api", Status: statusPass, Detail: "rolled out"}}, e.Checks)
	require.Equal(t, []string{
		"helm --kube-context prod-ctx --namespace team get values acme --all --output json",
		"kubectl --context prod-ctx --namespace team get deployment,statefulset,daemonset --selector app.kubernetes.io/instance=acme --output=name",
		"kubectl --context prod-ctx --namespace team-jobs get deployment,statefulset,daemonset --selector app.kubernetes.io/instance=acme --output=name",
		"kubectl --context prod-ctx --namespace team rollout status deployment.apps/acme-api --timeout=10m0s",
	}, loggedCalls(t, calls))

	t.Setenv("K8S_NAMESPACE", "from-env")
	calls = fakeTools(t, nil)
	_, _, err = runSelfhosted(t, Options{}, "rollout", "status", "--kube-context", "flag-ctx")
	require.ErrorIs(t, err, ErrChecksFailed)
	require.Equal(t, []string{
		"helm --kube-context flag-ctx --namespace from-env get values nullify --all --output json",
		"kubectl --context flag-ctx --namespace from-env get deployment,statefulset,daemonset --selector app.kubernetes.io/instance=nullify --output=name",
		"kubectl --context flag-ctx --namespace from-env-jobs get deployment,statefulset,daemonset --selector app.kubernetes.io/instance=nullify --output=name",
	}, loggedCalls(t, calls))
}

func TestApplyProfile(t *testing.T) {
	tests := []struct {
		name      string
		context   string
		install   string
		explicit  bool
		wantUsed  bool
		namespace string
	}{
		{name: "the current profile", wantUsed: true, namespace: "lab"},
		{name: "the context of the current profile", context: "lab-ctx", wantUsed: true, namespace: "lab"},
		{name: "another context", context: "prod-ctx"},
		{name: "another context with a selected profile", context: "prod-ctx", install: "lab", wantUsed: true, namespace: "lab"},
		{name: "setup with the current profile", explicit: true},
		{name: "setup with a selected profile", explicit: true, install: "lab", wantUsed: true, namespace: "lab"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			_, _, err := runSelfhosted(t, Options{}, "install", "add", "lab", "--kube-context", "lab-ctx", "--namespace", "lab", "--connectivity", "airgapped", "--use")
			require.NoError(t, err)
			s := &settings{kubeContext: tt.context, g: globalOptions{install: tt.install}}

			require.NoError(t, s.applyProfile(tt.explicit))

			require.Equal(t, tt.wantUsed, s.g.hasProfile)
			require.Equal(t, tt.namespace, s.namespace)
			require.Equal(t, tt.wantUsed, s.installProfileFor(LicenseClaims{Region: "eu"}).IsAirgapped())
		})
	}
}

func installStateServer(t *testing.T, status int, body string) (*httptest.Server, *[]string) {
	t.Helper()
	var auth []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/api/admin/install", r.URL.Path)
		auth = append(auth, r.Header.Get("Authorization"))
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	return server, &auth
}

const installStateJSON = `{"release":{"version":"1.1.0"},"license":{"state":"active","id":"lic-1","customer":"acme","plan":"enterprise",` +
	`"expiresAt":"2027-06-30T00:00:00Z","products":["code"],"region":"eu","connectivity":"connected","billingModes":["remote"],"aiModes":["byo"]},` +
	`"limits":[{"name":"seats","limit":50,"used":12}],"modes":{"billing":"remote","ai":"byo"},"usageReport":{"pendingDays":0},` +
	`"update":{"latestVersion":"1.2.0","available":true,"unsupported":false},"vulnData":{"status":"ok","sources":[{"name":"osv","healthy":true,"dataAge":"2h"}]},` +
	`"migrations":{"key":"k1","applied":true},"maintenance":{"held":false}}`

func apiOptions(server *httptest.Server) Options {
	return Options{API: func(_ context.Context, host string) (string, string, error) {
		return server.URL + "/api", "token-for-" + host, nil
	}}
}

func TestStatusReadsTheAPI(t *testing.T) {
	testHome(t)
	server, auth := installStateServer(t, http.StatusOK, installStateJSON)

	out, _, err := runSelfhosted(t, apiOptions(server), "status", "--host", "nullify.example.com", "--output", "json")
	require.NoError(t, err)
	var result StatusResult
	dataOf(t, decodeEnvelope(t, out), &result)
	require.Equal(t, planeAPI, result.Plane)
	require.Equal(t, "1.1.0", result.Install.Release.Version)
	held := false
	require.Equal(t, StatusResult{Release: "nullify", Namespace: "nullify", Version: "1.1.0", LicenseID: "lic-1", MigrationVersion: "k1", Maintenance: &held},
		StatusResult{Release: result.Release, Namespace: result.Namespace, Version: result.Version, LicenseID: result.LicenseID, MigrationVersion: result.MigrationVersion, Maintenance: result.Maintenance})
	require.Equal(t, "eu", result.Install.License.Region)
	require.Equal(t, []string{"Bearer token-for-nullify.example.com"}, *auth)

	text, _, err := runSelfhosted(t, apiOptions(server), "status", "--host", "nullify.example.com")
	require.NoError(t, err)
	require.Contains(t, text, "Release:      1.1.0")
	require.Contains(t, text, "Limit:        seats 12 of 50")
	require.Contains(t, text, "update available: 1.2.0")
}

func TestStatusClusterFacts(t *testing.T) {
	testHome(t)
	licence := writeLicenseFile(t, LicenseClaims{ID: "lic-7", Region: "eu"})
	raw, err := os.ReadFile(licence)
	require.NoError(t, err)
	secret := mustJSON(t, map[string]any{"data": map[string]string{licenseSecretKey: base64.StdEncoding.EncodeToString(raw)}})
	k := &kube{namespace: "team", release: "acme", stdout: new(strings.Builder), stderr: new(strings.Builder)}
	fakeTools(t, []response{
		{match: "helm * get metadata acme --output json", out: `{"version":"1.2.0","revision":4}`},
		{match: "helm*list*", out: "[]"},
		{match: "kubectl * get configmap acme-operator -o json", out: `{"data":{"facts.json":"{\"version\":\"1.2.0\",\"migrationKey\":\"m-0042\"}"}}`},
		{match: "kubectl * get secret acme-license -o json", out: string(secret)},
		{match: "kubectl * get lease acme-maintenance *", out: "", next: leaseJSON(t, "other@laptop", time.Now())},
	})
	free, held := false, true

	result := StatusResult{Release: "acme", Namespace: "team"}
	clusterFacts(t.Context(), k, &result)
	require.Equal(t, StatusResult{Release: "acme", Namespace: "team", Revision: 4, Version: "1.2.0", ChartVersion: "1.2.0", LicenseID: "lic-7",
		MigrationVersion: "m-0042", Maintenance: &free}, result)

	result = StatusResult{Release: "acme", Namespace: "team"}
	clusterFacts(t.Context(), k, &result)
	require.Equal(t, &held, result.Maintenance)
}

func TestStatusAPIErrors(t *testing.T) {
	testHome(t)
	missing, _ := installStateServer(t, http.StatusNotFound, `{}`)
	_, _, err := runSelfhosted(t, apiOptions(missing), "status", "--host", "x", "--plane", "api")
	require.ErrorIs(t, err, ErrNoAPIRoute)

	denied, _ := installStateServer(t, http.StatusForbidden, `{}`)
	_, _, err = runSelfhosted(t, apiOptions(denied), "status", "--host", "x")
	require.ErrorIs(t, err, ErrAPIAuth)

	calls := fakeTools(t, []response{{match: "helm *status*", exit: 1, stderr: "Error: release: not found"}})
	_, stderr, err := runSelfhosted(t, apiOptions(missing), "status", "--host", "x", "--kube-context", "c")
	require.Error(t, err)
	require.Contains(t, stderr, "reading the cluster")
	require.NotEmpty(t, loggedCalls(t, calls))
}

func TestCheckHost(t *testing.T) {
	s := &settings{g: globalOptions{host: "nullify.example.com/api"}}
	require.NoError(t, s.checkHost("https://nullify.example.com/api/"))
	require.ErrorIs(t, s.checkHost("https://other.example.com/api"), ErrInvalidOption)
	require.NoError(t, (&settings{}).checkHost("https://other.example.com/api"))
}

func TestVersionVerdicts(t *testing.T) {
	testHome(t)
	f := newReleaseFixture(t)
	f.cacheIndex(t)
	server, _ := installStateServer(t, http.StatusOK, installStateJSON)
	opts := f.options()
	opts.API = apiOptions(server).API

	out, _, err := runSelfhosted(t, opts, "version", "--host", "x", "--output", "json")
	require.NoError(t, err)
	var report VersionReport
	dataOf(t, decodeEnvelope(t, out), &report)
	require.Equal(t, VersionReport{CLI: "0.50.0", Installed: "1.1.0", Source: planeAPI, Latest: "1.2.0", ReleaseKeys: []string{f.signer.key.Fingerprint}, VulnDataKeys: []string{f.signer.key.Fingerprint}, Verdict: VerdictUpdateAvailable}, report)

	f.cacheRelease(t, "1.1.0")
	opts.CLIVersion = "0.39.0"
	out, _, err = runSelfhosted(t, opts, "version", "--host", "x", "--output", "json")
	require.NoError(t, err)
	dataOf(t, decodeEnvelope(t, out), &report)
	require.Equal(t, VerdictCLIUpdateRequired, report.Verdict)
	require.Contains(t, report.Problems[0], "needs CLI 0.40.0")
}

func TestVersionFromTheClusterFacts(t *testing.T) {
	testHome(t)
	fakeTools(t, []response{{match: "kubectl * get configmap nullify-operator -o json", out: `{"data":{"facts.json":"{\"version\":\"1.2.0\",\"factsSchema\":9}"}}`}})
	out, _, err := runSelfhosted(t, Options{}, "version", "--kube-context", "c", "--output", "json")
	require.NoError(t, err)
	var report VersionReport
	dataOf(t, decodeEnvelope(t, out), &report)
	require.Equal(t, "1.2.0", report.Installed)
	require.Equal(t, planeCluster, report.Source)
	require.Equal(t, VerdictUnsupportedFacts, report.Verdict)
}

func TestUpdateCheckOffline(t *testing.T) {
	testHome(t)
	f := newReleaseFixture(t)
	f.cacheIndex(t)

	out, _, err := runSelfhosted(t, f.options(), "update", "check", "--offline", "--installed", "1.0.0", "--output", "json")
	require.Equal(t, ExitUpdateAvailable, exitCode(err))
	var check UpdateCheck
	dataOf(t, decodeEnvelope(t, out), &check)
	require.Equal(t, "cache", check.Source)
	require.Equal(t, "1.2.0", check.Latest)
	require.True(t, check.SecurityFix)
	require.Len(t, check.Available, 2)
	require.Zero(t, f.requests["releases"], "offline makes no call")
}

func TestUpdateCheckOnline(t *testing.T) {
	testHome(t)
	f := newReleaseFixture(t)
	f.entitled = []string{"1.0.0", "1.1.0"}
	licence := writeLicenseFile(t, LicenseClaims{ID: "lic-1", Region: "eu"})

	out, _, err := runSelfhosted(t, f.options(), "update", "check", "--license", licence, "--dist-url", f.server.URL, "--installed", "1.0.0", "--output", "json")
	require.Equal(t, ExitUpdateAvailable, exitCode(err))
	var check UpdateCheck
	dataOf(t, decodeEnvelope(t, out), &check)
	require.Equal(t, "distribution", check.Source)
	require.Equal(t, "1.1.0", check.Latest, "the entitlement narrows the index")
	require.Equal(t, f.registry, check.Registry)
	require.Equal(t, 1, f.requests["releases"])

	wrong, _ := licenseBundleFile(t, LicenseClaims{ID: "lic-1"}, "other")
	_, _, err = runSelfhosted(t, f.options(), "update", "check", "--license", wrong, "--dist-url", f.server.URL, "--installed", "1.0.0")
	require.ErrorIs(t, err, release.ErrUnauthorized)
}

func TestAirgappedProfileNeverCallsNullify(t *testing.T) {
	testHome(t)
	f := newReleaseFixture(t)
	licence := writeLicenseFile(t, LicenseClaims{ID: "lic-1", Region: "eu"})
	_, _, err := runSelfhosted(t, Options{}, "install", "add", "lab", "--license", licence, "--connectivity", "airgapped", "--dist-url", f.server.URL)
	require.NoError(t, err)

	_, _, err = runSelfhosted(t, f.options(), "release", "download", "1.2.0")
	require.ErrorIs(t, err, errAirgapped)
	_, _, err = runSelfhosted(t, f.options(), "registry", "login", "--tool", "none")
	require.ErrorIs(t, err, errAirgapped)
	_, _, err = runSelfhosted(t, f.options(), "update", "check", "--installed", "1.0.0")
	require.ErrorIs(t, err, release.ErrNotCached, "an air-gapped profile reads the cache")
	require.Empty(t, f.requests)
}

// TestAirgappedLicenceNeverCallsNullify proves that an air-gapped licence
// counts as air-gapped with no air-gapped profile, except in release download
// and update check on a connected machine, which gets the offline bundle.
func TestAirgappedLicenceNeverCallsNullify(t *testing.T) {
	testHome(t)
	f := newReleaseFixture(t)
	licence := writeLicenseFile(t, LicenseClaims{ID: "lic-1", Region: "eu", Deployment: &LicenseDeployment{Connectivity: "airgapped"}})
	base := []string{"--license", licence, "--dist-url", f.server.URL}

	_, _, err := runSelfhosted(t, f.options(), append([]string{"registry", "login", "--tool", "none"}, base...)...)
	require.ErrorIs(t, err, errAirgapped)
	require.Empty(t, f.requests)

	_, _, err = runSelfhosted(t, f.options(), append([]string{"release", "download", "1.2.0"}, base...)...)
	require.NoError(t, err, "a connected machine downloads the release of an air-gapped licence")
	require.NotEmpty(t, f.requests)
}

func TestUpdateNotes(t *testing.T) {
	testHome(t)
	f := newReleaseFixture(t)
	licence := writeLicenseFile(t, LicenseClaims{ID: "lic-1", Region: "eu"})

	out, _, err := runSelfhosted(t, f.options(), "update", "notes", "--license", licence, "--dist-url", f.server.URL, "--from", "1.0.0", "--output", "json")
	require.NoError(t, err)
	var notes UpdateNotes
	dataOf(t, decodeEnvelope(t, out), &notes)
	require.Equal(t, "1.2.0", notes.To)
	require.Len(t, notes.Releases, 2)
	require.Equal(t, "1.1.0", notes.Releases[0].Version)
	require.True(t, notes.Releases[0].SecurityFix)
	require.Equal(t, []string{"rotate the 1.1.0 key"}, notes.Releases[0].RequiredActions)
	require.Contains(t, notes.Releases[1].Notes, "change of 1.2.0")

	text, _, err := runSelfhosted(t, f.options(), "update", "notes", "--offline", "--from", "1.1.0")
	require.NoError(t, err, "the first run cached the notes")
	require.Contains(t, text, "## 1.2.0")
	require.Contains(t, text, "  - rotate the 1.2.0 key")
}

func TestReleaseDownloadAndVerify(t *testing.T) {
	testHome(t)
	f := newReleaseFixture(t)
	licence := writeLicenseFile(t, LicenseClaims{ID: "lic-1", Region: "eu"})

	out, _, err := runSelfhosted(t, f.options(), "release", "download", "1.2.0", "--license", licence, "--dist-url", f.server.URL, "--output", "json")
	require.NoError(t, err)
	var files ReleaseFiles
	dataOf(t, decodeEnvelope(t, out), &files)
	require.Equal(t, "1.2.0", files.Version)
	require.Equal(t, f.signer.key.Fingerprint, files.KeyFingerprint)
	archive, err := os.ReadFile(files.Chart)
	require.NoError(t, err)
	require.Equal(t, f.archive, archive)
	require.Equal(t, 1, f.requests["token"], "the chart pull logs in with the licence credential")

	_, _, err = runSelfhosted(t, f.options(), "release", "verify", "1.2.0")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(files.Chart, []byte("tampered"), 0o600))
	_, _, err = runSelfhosted(t, f.options(), "release", "verify", "1.2.0")
	require.ErrorIs(t, err, release.ErrDigestMismatch)

	dir := t.TempDir()
	file := writeFile(t, dir, "release.json", string(f.files["1.2.0/release.json"]))
	writeFile(t, dir, "release.json.sig", string(f.signer.sign(t, []byte("other"))))
	_, _, err = runSelfhosted(t, f.options(), "release", "verify", "--file", file)
	require.ErrorIs(t, err, trust.ErrBadSignature)
	for _, flag := range []string{"--chart", "--signature"} {
		_, _, err = runSelfhosted(t, f.options(), "release", "verify", "1.2.0", flag, file)
		require.ErrorIs(t, err, ErrInvalidOption)
		require.ErrorContains(t, err, "go with --file")
	}
}

func TestImagesListAndMirrorPreview(t *testing.T) {
	testHome(t)
	f := newReleaseFixture(t)
	f.cacheIndex(t)
	f.cacheRelease(t, "1.2.0")

	out, _, err := runSelfhosted(t, f.options(), "images", "list", "--output", "json")
	require.NoError(t, err)
	var list ImageList
	dataOf(t, decodeEnvelope(t, out), &list)
	require.Equal(t, "1.2.0", list.Version)
	require.Equal(t, []string{"nullify/api", "nullify/charts/nullify"}, []string{list.Images[0].Path, list.Images[1].Path})

	text, _, err := runSelfhosted(t, f.options(), "images", "mirror", "--release", "1.2.0", "--to", "registry.example.com/mirror")
	require.NoError(t, err)
	require.Contains(t, text, "Preview: add --apply to copy 2 artifacts to registry.example.com/mirror.")
	_, _, err = runSelfhosted(t, f.options(), "images", "mirror", "--release", "1.2.0")
	require.ErrorIs(t, err, ErrInvalidOption)
}

func TestRegistryLoginAndPullSecret(t *testing.T) {
	testHome(t)
	f := newReleaseFixture(t)
	licence := writeLicenseFile(t, LicenseClaims{ID: "lic-1", Region: "eu"})
	base := []string{"--license", licence, "--dist-url", f.server.URL}

	out, _, err := runSelfhosted(t, f.options(), append([]string{"registry", "login", "--tool", "none", "--output", "json"}, base...)...)
	require.NoError(t, err)
	var login RegistryLogin
	dataOf(t, decodeEnvelope(t, out), &login)
	require.Equal(t, f.registry, login.Registry)
	require.NotContains(t, out, "pass")

	calls := fakeTools(t, nil)
	text, _, err := runSelfhosted(t, f.options(), append([]string{"registry", "pull-secret", "refresh", "--kube-context", "c", "--jobs-namespace", "nullify-jobs"}, base...)...)
	require.NoError(t, err)
	require.Contains(t, text, "Preview: add --apply to write nullify/nullify-registry and nullify-jobs/nullify-registry.")
	require.Contains(t, text, "comes from "+f.server.URL+" (from --dist-url)")
	require.NotContains(t, strings.Join(loggedCalls(t, calls), "\n"), "create -f -")

	fakeTools(t, []response{{match: "helm*list*", out: installed}, {match: "helm*get values*", out: `{"advanced":{"images":{"pullCredentials":{"secretName":"my-registry"}}}}`}})
	text, _, err = runSelfhosted(t, f.options(), append([]string{"registry", "pull-secret", "refresh", "--kube-context", "c", "--jobs-namespace", "scan-jobs"}, base...)...)
	require.NoError(t, err)
	require.Contains(t, text, "write nullify/my-registry and scan-jobs/my-registry.")

	calls = fakeTools(t, []response{{match: "kubectl * get namespace nullify-jobs *", out: "namespace/nullify-jobs\n"}})
	_, _, err = runSelfhosted(t, f.options(), append([]string{"registry", "pull-secret", "refresh", "--kube-context", "c", "--jobs-namespace", "nullify-jobs", "--apply"}, base...)...)
	require.NoError(t, err)
	logged := loggedCalls(t, calls)
	require.Contains(t, logged, "kubectl --context c --namespace nullify create -f -")
	require.Contains(t, logged, "kubectl --context c --namespace nullify-jobs create -f -")
	stdin, err := os.ReadFile(filepath.Join(os.Getenv("FAKE_DIR"), "stdin.last"))
	require.NoError(t, err)
	require.Contains(t, string(stdin), `"type":"kubernetes.io/dockerconfigjson"`)
}

func TestImagesMirrorFindsTheLicence(t *testing.T) {
	licence := func(t *testing.T) string { return writeLicenseFile(t, LicenseClaims{ID: "lic-1", Region: "eu"}) }
	secret := func(raw []byte) string {
		return `{"data":{"` + licenseSecretKey + `":"` + base64.StdEncoding.EncodeToString(raw) + `"}}`
	}
	tests := []struct {
		name       string
		file       string
		secret     string
		refused    bool
		wantLogins int
	}{
		{name: "the licence Secret of the release", secret: secret(mustRead(t, licence(t))), wantLogins: 1},
		{name: "the licence file", file: licence(t), wantLogins: 1},
		{name: "no licence", refused: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			f := newReleaseFixture(t)
			f.cacheIndex(t)
			f.cacheRelease(t, "1.2.0")
			fakeTools(t, []response{
				{match: "helm*list*", out: "[]"},
				{match: "helm * get values nullify --all --output json", out: "{}"},
				{match: "kubectl * get secret nullify-license * -o json", out: tt.secret},
			})

			_, _, err := runSelfhosted(t, f.options(), "images", "mirror", "--release", "1.2.0", "--to", f.registry+"/mirror", "--insecure", "--apply",
				"--license", tt.file, "--kube-context", "fixture", "--dist-url", f.server.URL)

			require.Equal(t, tt.refused, errors.Is(err, ErrInvalidOption))
			require.Equal(t, tt.wantLogins, f.requests["token"], "the fixture registry has no images, so the copy itself fails after the login")
		})
	}
}

func TestLicensedChartPullsTheSignedChart(t *testing.T) {
	testHome(t)
	f := newReleaseFixture(t)
	licence := writeLicenseFile(t, LicenseClaims{ID: "lic-1", Region: "eu"})
	lic, err := readInstallLicense(licence)
	require.NoError(t, err)

	s := &settings{opts: f.options(), g: globalOptions{distURL: f.server.URL, license: licence}}
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	cmd.SetErr(new(strings.Builder))
	chart, cleanup, err := s.licensedChart(cmd, lic.parsedLicense)
	require.NoError(t, err)
	require.Equal(t, "nullify-1.2.0.tgz", filepath.Base(chart.ref))
	require.NotContains(t, chart.ref, f.cacheDir, "helm reads a private copy, not the cache")
	require.Equal(t, f.archive, mustRead(t, chart.ref))
	require.Empty(t, chart.version)
	cleanup()
	require.NoFileExists(t, chart.ref)

	downloads := f.requests["downloads"]
	_, cleanup, err = s.licensedChart(cmd, lic.parsedLicense)
	require.NoError(t, err)
	require.Equal(t, downloads, f.requests["downloads"], "a cached release does not count against the download limit again")
	cleanup()

	s = &settings{opts: f.options(), version: "1.1.0", g: globalOptions{distURL: f.server.URL}}
	chart, cleanup, err = s.licensedChart(cmd, lic.parsedLicense)
	require.NoError(t, err, "the licence of the cluster is enough, without --license")
	require.Contains(t, chart.ref, "nullify-1.1.0.tgz")
	cleanup()

	old := f.options()
	old.CLIVersion = "0.30.0"
	s = &settings{opts: old, g: globalOptions{distURL: f.server.URL, license: licence}}
	_, _, err = s.licensedChart(cmd, lic.parsedLicense)
	require.ErrorIs(t, err, release.ErrCLITooOld)

	s = &settings{opts: f.options(), chart: "./mine.tgz"}
	chart, _, err = s.licensedChart(cmd, lic.parsedLicense)
	require.NoError(t, err)
	require.Equal(t, "./mine.tgz", chart.ref)
}

func TestLicensedChartOfAnAirgappedLicenceUsesTheCache(t *testing.T) {
	testHome(t)
	f := newReleaseFixture(t)
	licence := writeLicenseFile(t, LicenseClaims{ID: "lic-1", Region: "us", Deployment: &LicenseDeployment{Connectivity: "airgapped"}})
	lic, err := readInstallLicense(licence)
	require.NoError(t, err)
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	cmd.SetErr(new(strings.Builder))

	s := &settings{opts: f.options(), g: globalOptions{license: licence}}
	_, _, err = s.licensedChart(cmd, lic.parsedLicense)
	require.ErrorIs(t, err, release.ErrNotCached)

	f.cacheIndex(t)
	f.cacheRelease(t, "1.2.0")
	old := f.options()
	old.CLIVersion = "0.30.0"
	tooOld := &settings{opts: old, g: globalOptions{license: licence}}
	_, _, err = tooOld.licensedChart(cmd, lic.parsedLicense)
	require.ErrorIs(t, err, release.ErrCLITooOld, "an air-gapped install checks the CLI version too")

	chart, cleanup, err := s.licensedChart(cmd, lic.parsedLicense)
	require.NoError(t, err)
	require.Contains(t, chart.ref, "nullify-1.2.0.tgz")
	cleanup()
	require.Empty(t, f.requests, "an air-gapped licence never calls Nullify on install")
}

func TestPullSecretRefreshChecksTheLogin(t *testing.T) {
	tests := []struct {
		name   string
		config func(registry string) string
	}{
		{name: "login of another registry", config: func(string) string { return `{"auths":{"other.example.test":{"auth":"dXNlcjpwYXNz"}}}` }},
		{name: "two logins", config: func(registry string) string {
			return `{"auths":{"` + registry + `":{"auth":"dXNlcjpwYXNz"},"other.example.test":{"auth":"dXNlcjpwYXNz"}}}`
		}},
		{name: "no password", config: func(registry string) string { return `{"auths":{"` + registry + `":{"username":"user"}}}` }},
		{name: "no docker config", config: func(string) string { return `null` }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			f := newReleaseFixture(t)
			f.dockerConfig = tt.config(f.registry)
			licence := writeLicenseFile(t, LicenseClaims{ID: "lic-1", Region: "eu"})
			calls := fakeTools(t, []response{{match: "kubectl * get namespace nullify-jobs *", out: "namespace/nullify-jobs\n"}})

			_, _, err := runSelfhosted(t, f.options(), "registry", "pull-secret", "refresh", "--kube-context", "c", "--jobs-namespace", "nullify-jobs",
				"--apply", "--license", licence, "--dist-url", f.server.URL)
			require.ErrorIs(t, err, registrycred.ErrTokenService)
			require.NotContains(t, strings.Join(loggedCalls(t, calls), "\n"), "create -f -")
		})
	}
}

func TestDistributionFor(t *testing.T) {
	const flag, saved, release = "--dist-url", "the install profile", "advanced.images.pullCredentials.tokenServiceURL of the release"
	const table = "the region of the licence or of the install profile"
	testStack := &LicenseDeployment{ServiceURLs: &struct {
		Billing      string `json:"billing,omitempty"`
		Distribution string `json:"distribution,omitempty"`
		AIGateway    string `json:"ai_gateway,omitempty"`
	}{Distribution: "https://dist.test.example"}}
	installed := func(url string) *chartValues {
		values := &chartValues{}
		values.Advanced.Images.PullCredentials.TokenServiceURL = url
		return values
	}
	profileWith := func(url string) globalOptions {
		return globalOptions{hasProfile: true, profile: profile.Install{DistURL: url}}
	}
	tests := []struct {
		name    string
		g       globalOptions
		claims  LicenseClaims
		values  *chartValues
		want    distributionAddress
		wantErr error
	}{
		{name: "licence region", claims: LicenseClaims{Region: "eu"}, want: distributionAddress{url: "https://distribution.eu.nullify.ai", source: table, region: true}},
		{name: "licence service_urls are ignored", claims: LicenseClaims{Region: "us", Deployment: testStack}, want: distributionAddress{url: "https://distribution.us.nullify.ai", source: table, region: true}},
		{name: "licence cloud_url is ignored", claims: LicenseClaims{Region: "au", CloudURL: "https://billing.test.example"}, want: distributionAddress{url: "https://distribution.au.nullify.ai", source: table, region: true}},
		{name: "service_urls without a region", claims: LicenseClaims{Deployment: testStack}, wantErr: ErrInvalidOption},
		{name: "unknown licence region", claims: LicenseClaims{Region: "mars"}, wantErr: ErrLicenseInvalid},
		{name: "no region", wantErr: ErrInvalidOption},
		{name: "profile region", g: globalOptions{hasProfile: true, profile: profile.Install{Region: "au"}}, want: distributionAddress{url: "https://distribution.au.nullify.ai", source: table, region: true}},
		{name: "the release wins over the region", claims: LicenseClaims{Region: "eu"}, values: installed("https://release.example/base"), want: distributionAddress{url: "https://release.example/base", source: release}},
		{name: "a release without an address uses the region", claims: LicenseClaims{Region: "eu"}, values: installed(""), want: distributionAddress{url: "https://distribution.eu.nullify.ai", source: table, region: true}},
		{name: "the profile wins over the release", g: profileWith("https://profile.example"), claims: LicenseClaims{Region: "eu"}, values: installed("https://release.example"), want: distributionAddress{url: "https://profile.example", source: saved}},
		{name: "the profile wins over an unknown region", g: profileWith("https://profile.example"), claims: LicenseClaims{Region: "mars"}, want: distributionAddress{url: "https://profile.example", source: saved}},
		{name: "the flag wins over all", g: globalOptions{distURL: "https://flag.example", hasProfile: true, profile: profile.Install{DistURL: "https://profile.example"}}, claims: LicenseClaims{Region: "eu"}, values: installed("https://release.example"), want: distributionAddress{url: "https://flag.example", source: flag}},
		{name: "a release address without TLS", claims: LicenseClaims{Region: "eu"}, values: installed("http://release.example"), wantErr: ErrInvalidOption},
		{name: "a release address with a user", claims: LicenseClaims{Region: "eu"}, values: installed("https://user:example-password@release.example"), wantErr: ErrInvalidOption},
		{name: "a release address with a query", claims: LicenseClaims{Region: "eu"}, values: installed("https://release.example?to=other"), wantErr: ErrInvalidOption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &settings{g: tt.g}
			got, err := s.distributionFor(tt.claims, tt.values)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
			require.NotContains(t, fmt.Sprint(err), "example-password")
		})
	}
}

// TestPullSecretRefreshUsesTheAddressOfTheRelease checks that the preview and the
// error name the address that the cluster uses, and never the credential.
func TestPullSecretRefreshUsesTheAddressOfTheRelease(t *testing.T) {
	const address = "https://127.0.0.1:1/dist (from advanced.images.pullCredentials.tokenServiceURL of the release)"
	tests := []struct {
		name    string
		apply   string
		want    string
		wantErr string
	}{
		{name: "the preview", apply: "--apply=false", want: "The registry login comes from " + address, wantErr: "<nil>"},
		{name: "the error", apply: "--apply", want: "", wantErr: "get a registry login from " + address},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			f := newReleaseFixture(t)
			licence := writeLicenseFile(t, LicenseClaims{ID: "lic-1", Region: "eu"})
			fakeTools(t, []response{{match: "helm*get values*", out: `{"advanced":{"images":{"pullCredentials":{"enabled":true,"tokenServiceURL":"https://127.0.0.1:1/dist"}}}}`}})

			out, errOut, err := runSelfhosted(t, f.options(), "registry", "pull-secret", "refresh", "--kube-context", "c", "--license", licence, tt.apply)

			require.Contains(t, out, tt.want)
			require.Contains(t, fmt.Sprint(err), tt.wantErr)
			require.NotContains(t, out+errOut+fmt.Sprint(err), testCredential)
		})
	}
}

func TestLicenseRequestToken(t *testing.T) {
	_, key, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	request, err := newLicenseRequest("install-a", "acme", key, testNow)
	require.NoError(t, err)

	body, ok := strings.CutPrefix(request.Token, licenseRequestPrefix)
	require.True(t, ok)
	raw, err := base64.RawURLEncoding.DecodeString(body)
	require.NoError(t, err)
	doc, err := parseSignedLicense(raw)
	require.NoError(t, err)
	require.Equal(t, licenseRequestFormat, doc.Format)
	require.Equal(t, licenseRequestKeyID, doc.KeyID)
	payload, err := base64.RawURLEncoding.DecodeString(doc.Payload)
	require.NoError(t, err)
	signature, err := base64.RawURLEncoding.DecodeString(doc.Signature)
	require.NoError(t, err)
	require.True(t, ed25519.Verify(key.Public().(ed25519.PublicKey), append([]byte(licenseRequestFormat+"\x00"), payload...), signature))

	var claims licenseRequestPayload
	require.NoError(t, json.Unmarshal(payload, &claims))
	require.Equal(t, "install-a", claims.InstallID)
	require.Equal(t, "acme", claims.Customer)
	require.Equal(t, request.InstallPublicKey, claims.InstallPublicKey)
	require.Equal(t, testNow, claims.CreatedAt)
	require.Len(t, claims.Nonce, 32)
	require.LessOrEqual(t, len(request.Token), 4096)

	_, err = newLicenseRequest("", "", key, testNow)
	require.ErrorIs(t, err, ErrInvalidOption)
}

func TestLicenseRequestCommand(t *testing.T) {
	testHome(t)
	_, private, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	pemKey, err := encodePrivateKeyPEM(private)
	require.NoError(t, err)
	secret := mustJSON(t, map[string]any{"data": map[string]string{
		"install-id":        base64.StdEncoding.EncodeToString([]byte("install-a\n")),
		usageSigningKeyName: base64.StdEncoding.EncodeToString(pemKey),
	}})
	fakeTools(t, []response{{match: "helm*list*", out: "[]"}, {match: "kubectl * get secret nullify-generated *-o json", out: string(secret)}})

	out, _, err := runSelfhosted(t, Options{}, "license", "request", "--kube-context", "c", "--output", "json")
	require.NoError(t, err)
	var request LicenseRequestToken
	dataOf(t, decodeEnvelope(t, out), &request)
	require.Equal(t, "install-a", request.InstallID)
	require.Equal(t, encodePublicKey(private.Public().(ed25519.PublicKey)), request.InstallPublicKey)
	require.True(t, strings.HasPrefix(request.Token, licenseRequestPrefix))
}

func TestLicenseRequestPreviewDoesNotReplaceALostIdentity(t *testing.T) {
	testHome(t)
	secret := generatedSecret(t, secretLabels("nullify"))
	calls := fakeTools(t, []response{
		{match: "helm*list*", out: "[]"},
		{match: "kubectl * get secret nullify-generated *-o json", out: secret, next: "{}"},
	})

	_, _, err := runSelfhosted(t, Options{}, "license", "request", "--kube-context", "c")

	require.ErrorIs(t, err, ErrReleaseMissing)
	reads := loggedCalls(t, calls)
	require.Len(t, reads, 4)
	require.Contains(t, reads[0], " list ")
	require.Contains(t, reads[1], " get configmaps ")
	require.Contains(t, reads[2], " get secret ")
	require.Contains(t, reads[3], " get secret ")
}

func TestLicenseRequestCommandMakesTheInstallIdentityOfANewCluster(t *testing.T) {
	testHome(t)
	calls := fakeTools(t, []response{{match: "helm*list*", out: "[]"}, {match: "kubectl * get secret nullify-generated *-o json"}})

	out, stderr, err := runSelfhosted(t, Options{}, "license", "request", "--kube-context", "c", "--apply", "--output", "json")

	require.NoError(t, err)
	var request LicenseRequestToken
	dataOf(t, decodeEnvelope(t, out), &request)
	require.NotEmpty(t, request.InstallID)
	require.Contains(t, stderr, "made install "+request.InstallID)
	require.Contains(t, loggedCalls(t, calls), "kubectl --context c --namespace nullify create -f -")
}

func TestLicenseRequestWithoutApplyMakesNothing(t *testing.T) {
	testHome(t)
	calls := fakeTools(t, []response{{match: "helm*list*", out: "[]"}, {match: "kubectl * get secret nullify-generated *-o json"}})

	out, _, err := runSelfhosted(t, Options{}, "license", "request", "--kube-context", "c", "--output", "json")

	require.NoError(t, err)
	var preview LicenseRequestPreview
	dataOf(t, decodeEnvelope(t, out), &preview)
	require.Equal(t, LicenseRequestPreview{Namespace: "nullify", SecretName: "nullify-generated", WouldMake: []string{"install-id", usageSigningKeyName}}, preview)
	require.NotContains(t, out, licenseRequestPrefix)
	for _, call := range loggedCalls(t, calls) {
		require.Regexp(t, " get |^helm .* list ", call)
	}

	out, _, err = runSelfhosted(t, Options{}, "license", "request", "--kube-context", "c")
	require.NoError(t, err)
	require.Contains(t, out, "dry run")
	require.Contains(t, out, "Add --apply")
}

func TestConfigValidate(t *testing.T) {
	testHome(t)
	dir := t.TempDir()
	licence := writeLicenseFile(t, LicenseClaims{ID: "lic-1", Region: "eu"})
	values := writeFile(t, dir, "values.yaml", "billing:\n  cloud:\n    region: us\n")
	calls := fakeTools(t, []response{{match: "helm template *", out: "kind: ConfigMap\n"}})

	out, _, err := runSelfhosted(t, Options{}, "config", "validate", "--chart", "./chart", "-f", values, "--license", licence, "--output", "json")
	require.ErrorIs(t, err, ErrChecksFailed)
	e := decodeEnvelope(t, out)
	require.Equal(t, statusFail, e.Checks[0].Status)
	require.Contains(t, e.Checks[0].Detail, `sets billing.cloud.region to "us"`)
	require.Equal(t, Check{Check: "chart render", Status: statusPass, Detail: "the chart accepts the values"}, e.Checks[1])
	logged := loggedCalls(t, calls)
	require.Len(t, logged, 1)
	require.Regexp(t, `^helm template nullify \./chart --skip-tests --namespace nullify --values `+regexp.QuoteMeta(values)+` --values \S+/license-values\.yaml$`, logged[0])

	fakeTools(t, []response{{match: "helm template *", exit: 1, stderr: "values don't meet the specifications of the schema"}})
	_, _, err = runSelfhosted(t, Options{}, "config", "validate", "--chart", "./chart")
	require.ErrorIs(t, err, ErrChecksFailed)
}

func TestConfigValidateAndRenderApplyTheLicence(t *testing.T) {
	testHome(t)
	dir := t.TempDir()
	licence := writeLicenseFile(t, LicenseClaims{ID: "lic-1", Region: "eu"})
	values := writeFile(t, dir, "values.yaml", "admin:\n  email: a@example.com\n")
	calls := fakeTools(t, []response{{match: "helm template *", out: "kind: ConfigMap\n"}})

	out, _, err := runSelfhosted(t, Options{}, "config", "validate", "--chart", "./chart", "-f", values, "--license", licence, "--output", "json")
	require.NoError(t, err)
	e := decodeEnvelope(t, out)
	require.Equal(t, statusPass, e.Checks[0].Status)
	require.Equal(t, statusPass, e.Checks[1].Status)

	_, _, err = runSelfhosted(t, Options{}, "config", "render", "--chart", "./chart", "-f", values, "--license", licence)
	require.NoError(t, err)

	logged := loggedCalls(t, calls)
	require.Len(t, logged, 2)
	for _, call := range logged {
		require.Regexp(t, `--values `+regexp.QuoteMeta(values)+` --values \S+/license-values\.yaml$`, call)
	}

	calls = fakeTools(t, []response{{match: "helm template *", out: "kind: ConfigMap\n"}})
	_, _, err = runSelfhosted(t, Options{}, "config", "render", "--chart", "./chart", "-f", values)
	require.NoError(t, err)
	require.Equal(t, []string{"helm template nullify ./chart --skip-tests --namespace nullify --values " + values}, loggedCalls(t, calls))
}

func TestConfigRenderRefusesValuesThatConflictWithTheLicence(t *testing.T) {
	testHome(t)
	dir := t.TempDir()
	licence := writeLicenseFile(t, LicenseClaims{ID: "lic-1", Region: "eu"})
	values := writeFile(t, dir, "values.yaml", "billing:\n  cloud:\n    region: us\n")
	calls := fakeTools(t, []response{{match: "helm template *", out: "kind: ConfigMap\n"}})

	_, _, err := runSelfhosted(t, Options{}, "config", "render", "--chart", "./chart", "-f", values, "--license", licence)
	require.ErrorContains(t, err, `sets billing.cloud.region to "us"`)
	require.Empty(t, loggedCalls(t, calls))
}

func TestLicenseValuesFile(t *testing.T) {
	file, cleanup, err := writeLicenseValues([]licenseSetting{
		{path: []string{"billing", "mode"}, value: "remote"},
		{path: []string{"license", "existingSecret"}, value: "nullify-license"},
	})
	require.NoError(t, err)
	raw, err := os.ReadFile(file)
	require.NoError(t, err)
	require.YAMLEq(t, "billing: {mode: remote}\nlicense: {existingSecret: nullify-license}\n", string(raw))

	cleanup()
	_, err = os.Stat(file)
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestConfigDiffHelpers(t *testing.T) {
	before, err := manifestObjects([]byte("kind: ConfigMap\nmetadata: {name: a}\ndata: {x: '1'}\n---\nkind: Service\nmetadata: {name: gone}\n"), "nullify")
	require.NoError(t, err)
	after, err := manifestObjects([]byte("kind: ConfigMap\nmetadata: {name: a}\ndata: {x: '2'}\n---\nkind: Secret\nmetadata: {name: new}\n---\nkind: ClusterRole\nmetadata: {name: reader}\n"), "nullify")
	require.NoError(t, err)
	diff := diffObjects(before, after)
	require.Equal(t, ConfigDiff{Added: []string{"ClusterRole/reader", "Secret/nullify/new"}, Removed: []string{"Service/nullify/gone"}, Changed: []string{"ConfigMap/nullify/a"}}, diff)
	require.Equal(t, []string{"- x: \"1\"", "+ x: \"2\""}, lineDiff("x: \"1\"", "x: \"2\""))

	require.Equal(t, []string{"a.b", "c"}, diffValues("", map[string]any{"a": map[string]any{"b": 1, "same": "x"}, "c": true}, map[string]any{"a": map[string]any{"b": 2.0, "same": "x"}}))
	require.Empty(t, diffValues("", map[string]any{"n": 1}, map[string]any{"n": 1.0}))
}

func TestUninstallPreviewAndConfirmation(t *testing.T) {
	testHome(t)
	calls := fakeTools(t, []response{{match: "helm * list *", out: `[{"name":"nullify"}]`}, {match: "kubectl*get priorityclasses*", out: `{"items":[]}`},
		{match: "helm * get values *", out: `{"postgresql":{"mode":"cloudnativepg","cloudnativepg":{"backup":{"destinationPath":"s3://wal/nullify"}}},"objectStore":{"mode":"internal"}}`},
		{match: "kubectl * get configmap nullify-operator -o json", out: `{"data":{"facts.json":"{\"factsSchema\":3}"}}`},
		{match: "kubectl * get namespace nullify-recipe-sandbox *", out: "nullify/nullify/nullify"}})

	out, _, err := runSelfhosted(t, Options{}, "uninstall", "--kube-context", "c", "--purge", "--output", "json")
	require.NoError(t, err)
	var plan UninstallPlan
	dataOf(t, decodeEnvelope(t, out), &plan)
	require.True(t, plan.Purge)
	require.Equal(t, "c", plan.Context)
	require.Equal(t, testConfirmation, plan.ConfirmRelease)
	require.Contains(t, plan.Deletes[len(plan.Deletes)-1], "recipe-sandbox")
	require.Contains(t, plan.Deletes, "the volumes of the release in this cluster (database, object store)")
	require.Contains(t, plan.Deletes, "the task Jobs that release nullify still runs in namespace nullify-recipe-sandbox: running scans end")
	require.Contains(t, plan.Keeps, "the PostgreSQL archive s3://wal/nullify, from which the databases can be made again")
	for _, call := range loggedCalls(t, calls) {
		require.NotContains(t, call, " uninstall ")
		require.NotContains(t, call, "delete")
	}

	_, _, err = runSelfhosted(t, Options{}, "uninstall", "--kube-context", "c", "--purge", "--keep-data")
	require.ErrorIs(t, err, ErrInvalidOption)
	_, _, err = runSelfhosted(t, Options{}, "uninstall", "--kube-context", "c", "--purge", "--confirm-release", "other", "--apply")
	require.ErrorIs(t, err, ErrInvalidOption)
	_, _, err = runSelfhosted(t, Options{}, "uninstall", "--kube-context", "c", "--purge", "--yes", "--apply", "--chart", "./chart")
	require.ErrorIs(t, err, ErrNotConfirmable)
}

func TestUninstallSaysWhatHappensToACloudNativePGDatabase(t *testing.T) {
	const (
		service  = "---\n# Source: nullify/templates/api.yaml\napiVersion: v1\nkind: Service\nmetadata:\n  name: nullify-api\n"
		cluster  = "---\n# Source: nullify/templates/cloudnativepg.yaml\napiVersion: postgresql.cnpg.io/v1\nkind: Cluster\nmetadata:\n  name: nullify-pg\n"
		list     = "---\n# Source: nullify/templates/list.yaml\napiVersion: v1\nkind: List\nmetadata:\n  name: databases\n"
		items    = "items:\n- apiVersion: postgresql.cnpg.io/v1\n  kind: Cluster\n  metadata:\n    name: nullify-pg\n    annotations:\n      helm.sh/resource-policy: keep\n"
		policy   = "  annotations:\n    helm.sh/resource-policy: %s\n"
		liveKept = `{"items":[{"metadata":{"name":"nullify-pg","annotations":{"helm.sh/resource-policy":"keep"}}}]}`
	)
	writeCall := regexp.MustCompile(writeCalls)
	for _, tt := range []struct {
		name         string
		manifest     response
		args         []string
		wantErr      error
		wantWrites   bool
		wantOut      string
		wantStderr   string
		previewKeeps bool
		previewStops bool
	}{
		{name: "kept", manifest: response{out: service + cluster + fmt.Sprintf(policy, "keep")},
			wantWrites: true, wantOut: "The database nullify-pg is also kept", previewKeeps: true},
		{name: "kept with the value written as helm accepts it", manifest: response{out: service + cluster + fmt.Sprintf(policy, `" Keep"`)},
			wantWrites: true, wantOut: "The database nullify-pg is also kept", previewKeeps: true},
		{name: "kept by another policy value, which helm does not delete", manifest: response{out: cluster + fmt.Sprintf(policy, "retain")},
			wantWrites: true, wantOut: "The database nullify-pg is also kept", previewKeeps: true},
		{name: "not kept by the chart, with a keep annotation only on the live object", manifest: response{out: service + cluster},
			wantErr: ErrDatabaseNotKept, wantStderr: "deletes the CloudNativePG database nullify-pg and its volumes", previewStops: true},
		{name: "in a List without the policy, whose item policy helm ignores", manifest: response{out: service + list + items},
			wantErr: ErrDatabaseNotKept, wantStderr: "deletes the CloudNativePG database nullify-pg and its volumes", previewStops: true},
		{name: "in a ClusterList without the policy", manifest: response{out: strings.Replace(list, "kind: List", "kind: ClusterList", 1) + items},
			wantErr: ErrDatabaseNotKept, wantStderr: "deletes the CloudNativePG database nullify-pg and its volumes", previewStops: true},
		{name: "in a List with the policy", manifest: response{out: list + fmt.Sprintf(policy, "keep") + items},
			wantWrites: true, wantOut: "The database nullify-pg is also kept", previewKeeps: true},
		{name: "not kept by the chart, with --delete-database", manifest: response{out: service + cluster}, args: []string{"--delete-database"},
			wantWrites: true, wantOut: "Not kept: the database nullify-pg", wantStderr: "deletes the CloudNativePG database nullify-pg and its volumes", previewStops: true},
		{name: "not readable", manifest: response{exit: 1, stderr: "Forbidden"},
			wantErr: ErrDatabaseNotKept, wantStderr: "not known whether the uninstall keeps the database"},
		{name: "--delete-database with --purge", manifest: response{out: cluster}, args: []string{"--delete-database", "--purge"},
			wantErr: ErrInvalidOption, previewStops: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			tt.manifest.match = "helm*get manifest nullify"
			calls := fakeTools(t, append([]response{{match: "helm*list*", out: `[{"name":"nullify"}]`}, {match: "helm*get values*", out: `{"postgresql":{"mode":"cloudnativepg"}}`},
				{match: "kubectl*get priorityclasses*", out: `{"items":[]}`}, {match: "kubectl*get clusters.postgresql.cnpg.io*", out: liveKept}, tt.manifest}, stoppedRelease...))

			preview, previewStderr, err := runSelfhosted(t, Options{}, "uninstall", "--kube-context", "c")
			require.NoError(t, err)
			require.Contains(t, previewStderr, tt.wantStderr)
			require.Equal(t, tt.previewKeeps, strings.Contains(preview, "database nullify-pg, whose Pods still run"))
			require.Equal(t, tt.previewStops, strings.Contains(preview, "uninstall --apply stops before any change unless you add --delete-database"))
			require.False(t, strings.Contains(preview, "database nullify-pg and its volumes, which this chart version does not keep"))
			require.False(t, slices.ContainsFunc(loggedCalls(t, calls), writeCall.MatchString))

			out, stderr, err := runSelfhosted(t, Options{}, append([]string{"uninstall", "--kube-context", "c", "--confirm-release", testConfirmation, "--apply"}, tt.args...)...)
			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, out+stderr+fmt.Sprint(err), tt.wantStderr)
			require.Contains(t, out, tt.wantOut)
			require.Equal(t, tt.wantWrites, slices.ContainsFunc(loggedCalls(t, calls), writeCall.MatchString))
		})
	}
}

// TestUninstallPreviewWithDeleteDatabase checks that the preview with
// --delete-database lists the database that the uninstall deletes.
func TestUninstallPreviewWithDeleteDatabase(t *testing.T) {
	testHome(t)
	fakeTools(t, []response{{match: "helm*list*", out: `[{"name":"nullify"}]`}, {match: "kubectl*get priorityclasses*", out: `{"items":[]}`},
		{match: "helm*get values*", out: `{"postgresql":{"mode":"cloudnativepg"}}`},
		{match: "helm*get manifest nullify", out: "apiVersion: postgresql.cnpg.io/v1\nkind: Cluster\nmetadata:\n  name: nullify-pg\n"}})

	preview, _, err := runSelfhosted(t, Options{}, "uninstall", "--kube-context", "c", "--delete-database")

	require.NoError(t, err)
	require.Contains(t, preview, "database nullify-pg and its volumes, which this chart version does not keep")
}

func TestSupportBundleFlags(t *testing.T) {
	testHome(t)
	_, _, err := runSelfhosted(t, Options{}, "support-bundle", "--since", "1h")
	require.ErrorIs(t, err, ErrInvalidOption)
	_, _, err = runSelfhosted(t, Options{}, "support-bundle", "--full", "--summary-only")
	require.ErrorContains(t, err, "unknown flag: --summary-only")
}

// vulnDataTar writes a tar with files and returns its path.
func vulnDataTar(t *testing.T, dir, name string, files map[string]string) string {
	t.Helper()
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		require.NoError(t, w.WriteHeader(&tar.Header{Name: n, Mode: 0o600, Size: int64(len(files[n])), Typeflag: tar.TypeReg}))
		_, err := w.Write([]byte(files[n]))
		require.NoError(t, err)
	}
	require.NoError(t, w.Close())
	return writeFile(t, dir, name, buf.String())
}

func TestVulnDataVerify(t *testing.T) {
	f := newReleaseFixture(t)
	dir := t.TempDir()
	bundlePath := vulnDataTar(t, dir, "vdb.tar", map[string]string{"./vdb/manifest.json": "{}", "vdb/feeds/osv.db": "osv"})
	content, err := os.ReadFile(bundlePath)
	require.NoError(t, err)
	writeFile(t, dir, "vdb.tar.sig", string(f.signer.sign(t, content)))
	descriptorRaw := mustJSON(t, VulnDataDescriptor{Format: VulnDataFormat, ID: "vdb-0123456789abcdef", BuiltAt: "2026-12-14T00:00:00Z", SHA256: sha256Text(content)})
	descriptor := writeFile(t, dir, "vdb.json", string(descriptorRaw))
	writeFile(t, dir, "vdb.json.sig", string(f.signer.sign(t, descriptorRaw)))
	forged := writeFile(t, dir, "forged.json", string(mustJSON(t, VulnDataDescriptor{Format: VulnDataFormat, ID: "vdb-other", SHA256: sha256Text(content)})))
	tampered := writeFile(t, dir, "tampered.tar", string(content)+"x")
	wrongFormatRaw := []byte(`{"format":"other","id":"x","sha256":"00"}`)
	wrongFormat := writeFile(t, dir, "wrong.json", string(wrongFormatRaw))
	writeFile(t, dir, "wrong.json.sig", string(f.signer.sign(t, wrongFormatRaw)))
	badSig := writeFile(t, dir, "bad.sig", string(f.signer.sign(t, []byte("other"))))

	m := testReleaseManifest(f.signer, "1.2.0", f.archive, nil)
	m.VulnData = release.VulnData{ID: "vdb-fromrelease", BuiltAt: "2026-12-14T00:00:00Z", SHA256: sha256Text(content)}
	raw := mustJSON(t, m)
	index := mustJSON(t, release.Index{SchemaVersion: release.IndexSchemaV1, GeneratedAt: testNow.Add(-time.Hour),
		Releases: []release.IndexEntry{{Version: "1.2.0", PublishedAt: testNow.Add(-time.Hour), ReleaseJSONSHA256: sha256Text(raw)}}})
	opts := f.options()
	opts.Distribution.CacheDir = t.TempDir()
	cache := release.NewCache(opts.Distribution.CacheDir)
	_, err = cache.StoreIndex(trust.KeySet{f.signer.key}, testNow, index, f.signer.sign(t, index))
	require.NoError(t, err)
	_, err = cache.WriteFile("1.2.0", release.ManifestFile, raw)
	require.NoError(t, err)
	_, err = cache.WriteFile("1.2.0", release.ManifestSignatureFile, f.signer.sign(t, raw))
	require.NoError(t, err)

	tests := []struct {
		name       string
		src        vulnDataSources
		wantID     string
		wantSource string
		wantErr    error
	}{
		{name: "signed descriptor", src: vulnDataSources{bundle: bundlePath, signature: bundlePath + ".sig", descriptor: descriptor, descriptorSignature: descriptor + ".sig"},
			wantID: "vdb-0123456789abcdef", wantSource: "the descriptor"},
		{name: "release.json", src: vulnDataSources{bundle: bundlePath, signature: bundlePath + ".sig", releaseVersion: "1.2.0"},
			wantID: "vdb-fromrelease", wantSource: "release.json of 1.2.0"},
		{name: "descriptor without its signature", src: vulnDataSources{bundle: bundlePath, signature: bundlePath + ".sig", descriptor: forged, descriptorSignature: descriptor + ".sig"},
			wantErr: trust.ErrBadSignature},
		{name: "tampered bundle", src: vulnDataSources{bundle: tampered, signature: bundlePath + ".sig", descriptor: descriptor, descriptorSignature: descriptor + ".sig"},
			wantErr: release.ErrDigestMismatch},
		{name: "bundle signature of other content", src: vulnDataSources{bundle: bundlePath, signature: badSig, descriptor: descriptor, descriptorSignature: descriptor + ".sig"},
			wantErr: trust.ErrBadSignature},
		{name: "wrong descriptor format", src: vulnDataSources{bundle: bundlePath, signature: bundlePath + ".sig", descriptor: wrongFormat, descriptorSignature: wrongFormat + ".sig"},
			wantErr: ErrInvalidOption},
		{name: "no signed document", src: vulnDataSources{bundle: bundlePath, signature: bundlePath + ".sig"}, wantErr: ErrInvalidOption},
		{name: "release not cached", src: vulnDataSources{bundle: bundlePath, signature: bundlePath + ".sig", releaseVersion: "1.3.0"}, wantErr: release.ErrNotCached},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &settings{opts: opts}
			result, err := s.verifyVulnData(tt.src)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantID, result.ID)
			require.Equal(t, tt.wantSource, result.Source)
		})
	}
}

func TestVulnDataContentDigest(t *testing.T) {
	dir := t.TempDir()
	first := vulnDataTar(t, dir, "a.tar", map[string]string{"./vdb/b": "two", "vdb/a": "one"})
	sameFiles := vulnDataTar(t, dir, "b.tar", map[string]string{"vdb/a": "one", "vdb/b": "two"})
	otherFile := vulnDataTar(t, dir, "c.tar", map[string]string{"vdb/a": "one", "vdb/b": "three"})

	_, a, err := vulnDataDigests(first)
	require.NoError(t, err)
	_, b, err := vulnDataDigests(sameFiles)
	require.NoError(t, err)
	_, c, err := vulnDataDigests(otherFile)
	require.NoError(t, err)

	listing := sha256Text([]byte(sha256Text([]byte("one")) + "  vdb/a\n" + sha256Text([]byte("two")) + "  vdb/b\n"))
	require.Equal(t, listing, a)
	require.Equal(t, a, b)
	require.NotEqual(t, a, c)
}

func TestVulnDataConfirmation(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	tests := []struct {
		name    string
		logs    string
		wantErr error
	}{
		{name: "confirmed", logs: "importing\n" + ResultPrefix + `{"id":"vdb-1","contentSHA256":"` + digest + `"}` + "\n"},
		{name: "other content", logs: ResultPrefix + `{"id":"vdb-1","contentSHA256":"` + strings.Repeat("cd", 32) + `"}`, wantErr: ErrVulnDataUnconfirmed},
		{name: "other id", logs: ResultPrefix + `{"id":"vdb-2","contentSHA256":"` + digest + `"}`, wantErr: ErrVulnDataUnconfirmed},
		{name: "no result", logs: "imported\n", wantErr: ErrVulnDataUnconfirmed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.ErrorIs(t, checkVulnDataConfirmation([]byte(tt.logs), "vdb-1", digest), tt.wantErr)
		})
	}
}

func TestVulnDataRequestJob(t *testing.T) {
	template := podTemplate{Spec: map[string]any{
		"restartPolicy":  "OnFailure",
		"initContainers": []any{map[string]any{"name": "platform-init"}, map[string]any{"name": "osv", "args": []any{"-source", "osv"}}},
		"containers":     []any{map[string]any{"name": "ghsa", "image": "vuln-refresh@sha256:1", "args": []any{"-source", "ghsa"}}, map[string]any{"name": "nvd"}},
	}}
	template.Metadata.Labels = map[string]string{"app.kubernetes.io/component": "vulndb-refresh"}

	job, err := vulnDataRequestJob("nullify", template, "vdb-0123456789abcdef", "c0ffee")
	require.NoError(t, err)
	require.Equal(t, "nullify-vulndb-request-vdb-0123456789abcdef", job["metadata"].(map[string]any)["name"])
	spec := job["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	require.Equal(t, "Never", spec["restartPolicy"])
	require.Equal(t, []any{map[string]any{"name": "platform-init"}}, spec["initContainers"])
	require.Equal(t, []any{map[string]any{"name": "request", "image": "vuln-refresh@sha256:1", "args": []any{"-request-bundle", "vdb-0123456789abcdef", "-content-sha256", "c0ffee", "-timeout", "10m"}}}, spec["containers"])
	require.Equal(t, []any{"-source", "ghsa"}, template.Spec["containers"].([]any)[0].(map[string]any)["args"], "the CronJob template is not changed")
}

func TestReleaseEventsFilter(t *testing.T) {
	events := `{"items":[` +
		`{"metadata":{"namespace":"nullify"},"type":"Warning","reason":"BackOff","message":"token=abc123456789abcdef back-off","count":3,"lastTimestamp":"2026-12-14T23:30:00Z","involvedObject":{"kind":"Pod","name":"api-1"}},` +
		`{"metadata":{"namespace":"nullify"},"type":"Normal","reason":"Pulled","message":"old","count":1,"lastTimestamp":"2026-12-01T00:00:00Z","involvedObject":{"kind":"Pod","name":"api-0"}}]}`
	fakeTools(t, []response{
		{match: "helm * get values *", exit: 1},
		{match: "kubectl --namespace nullify get events -o json", out: events},
		{match: "kubectl --namespace nullify-jobs get events -o json", out: `{"items":[]}`},
	})
	k := &kube{namespace: "nullify", release: "nullify", stdout: new(strings.Builder), stderr: new(strings.Builder)}
	got, err := releaseEvents(t.Context(), k, testNow.Add(-time.Hour), false)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "Pod/api-1", got[0].Object)
	require.Equal(t, 3, got[0].Count)
}

func TestHealthWatchPrintsOneEnvelopePerRun(t *testing.T) {
	testHome(t)
	fakeTools(t, []response{{match: "helm *", exit: 1, stderr: "Error: release: not found"}})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	cmd := New(Options{})
	var stdout strings.Builder
	cmd.SetOut(&stdout)
	cmd.SetErr(new(strings.Builder))
	cmd.SetArgs([]string{"health", "--watch", "1m", "--kube-context", "c", "--output", "json"})
	require.NoError(t, cmd.ExecuteContext(ctx))
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	require.Len(t, lines, 1)
	e := decodeEnvelope(t, lines[0])
	require.False(t, e.OK)
	require.Equal(t, "selfhosted health", e.Command)
	require.NotEmpty(t, e.Checks)
}

// TestHealthHidesTheChecksThatASignalStopped runs the checks in a context that
// a signal cancelled.
func TestHealthHidesTheChecksThatASignalStopped(t *testing.T) {
	for _, tt := range []struct {
		args    []string
		wantErr error
	}{
		{args: []string{"health"}, wantErr: ErrInterrupted},
		{args: []string{"diagnose"}, wantErr: ErrInterrupted},
		{args: []string{"health", "--watch", "1m"}},
		{args: []string{"health", "--watch", "1m", "--output", "json"}},
	} {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			testHome(t)
			fakeTools(t, nil)
			ctx, cancel := context.WithCancelCause(t.Context())
			cancel(ErrInterrupted)
			cmd := New(Options{})
			var stdout strings.Builder
			cmd.SetOut(&stdout)
			cmd.SetErr(new(strings.Builder))
			cmd.SetArgs(append(slices.Clone(tt.args), "--kube-context", "c"))

			err := cmd.ExecuteContext(ctx)

			require.ErrorIs(t, err, tt.wantErr)
			require.NotErrorIs(t, err, ErrChecksFailed)
			require.NotContains(t, stdout.String(), "FAIL")
			require.NotContains(t, stdout.String(), "canceled")
		})
	}
}

func TestLogsFlags(t *testing.T) {
	testHome(t)
	calls := fakeTools(t, []response{{match: "kubectl * get pods *", out: "pod/acme-api-1\n"}})
	_, _, err := runSelfhosted(t, Options{}, "logs", "api", "--kube-context", "c", "--tail", "50", "--since", "1h")
	require.NoError(t, err)
	logged := loggedCalls(t, calls)
	require.Contains(t, logged[len(logged)-1], " --tail=50 --since=1h0m0s")

	_, _, err = runSelfhosted(t, Options{}, "logs", "api", "--tail", "0")
	require.ErrorIs(t, err, ErrInvalidOption)
}

func TestFileFlagsHaveNoShorthand(t *testing.T) {
	testHome(t)
	_, _, err := runSelfhosted(t, Options{}, "support-bundle", "-o", "x.tgz")
	require.ErrorContains(t, err, "use text or json")
	group := New(Options{})
	for path, flag := range map[string]string{"install": "values-output", "config init": "values-output", "support-bundle": "file", "license usage export": "file"} {
		cmd, _, err := group.Find(strings.Fields(path))
		require.NoError(t, err, path)
		require.Empty(t, cmd.Flags().Lookup(flag).Shorthand, "%s --%s", path, flag)
	}
}

func TestLegacyCommandsAreGone(t *testing.T) {
	group := New(Options{})
	for _, path := range []string{"values init", "license usage-export"} {
		cmd, _, err := group.Find(strings.Fields(path))
		require.True(t, err != nil || cmd.Name() != strings.Fields(path)[len(strings.Fields(path))-1], path)
	}
	out, _, err := runSelfhosted(t, Options{}, "update")
	require.NoError(t, err)
	require.Contains(t, out, "Available Commands:", "update with no subcommand prints help instead of running upgrade")
	_, _, err = runSelfhosted(t, Options{}, "update", "__unknown__")
	require.ErrorContains(t, err, `unknown command "__unknown__"`)
	upgrade, _, err := group.Find([]string{"upgrade"})
	require.NoError(t, err)
	require.Nil(t, upgrade.Flags().Lookup("dry-run"))
}

func TestNoCommandHidesAGlobalFlag(t *testing.T) {
	group := New(Options{})
	var walk func(cmd *cobra.Command)
	walk = func(cmd *cobra.Command) {
		if cmd != group {
			for _, name := range []string{"install", "host", "dist-url", "license", "output", "yes", "release-key-file"} {
				require.Nil(t, cmd.LocalNonPersistentFlags().Lookup(name), "%s has a local --%s", cmd.CommandPath(), name)
			}
		}
		for _, child := range cmd.Commands() {
			walk(child)
		}
	}
	walk(group)
}

// TestCustomerCommandsOfTheInternalBinary checks that the public CLI has each
// command and flag that a customer used with nullify-k8s, the internal binary
// that releases no longer ship. The install pack of the distribution service
// runs setup, doctor, health and registry pull-secret refresh.
func TestCustomerCommandsOfTheInternalBinary(t *testing.T) {
	group := New(Options{})
	tests := []struct {
		path  string
		flags []string
	}{
		{path: "setup", flags: []string{"apply", "chart", "license", "values"}},
		{path: "doctor", flags: []string{"drain-workers", "license"}},
		{path: "health", flags: nil},
		{path: "install", flags: []string{"apply", "chart", "skip-preflight"}},
		{path: "upgrade", flags: []string{"allow-downgrade", "backup-skip-databases", "chart", "skip-preflight"}},
		{path: "backup create", flags: []string{"skip-databases"}},
		{path: "uninstall", flags: []string{"jobs-namespace", "delete-namespace"}},
		{path: "support-bundle", flags: []string{"full", "since"}},
		{path: "registry pull-secret refresh", flags: []string{"apply", "jobs-namespace", "license"}},
		{path: "license request", flags: nil},
		{path: "secrets init", flags: []string{"apply"}},
		{path: "release verify", flags: []string{"file", "signature", "chart"}},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			cmd, _, err := group.Find(strings.Fields(tt.path))
			require.NoError(t, err)
			require.Equal(t, tt.path, strings.TrimPrefix(cmd.CommandPath(), group.CommandPath()+" "))
			for _, name := range tt.flags {
				flag := cmd.Flags().Lookup(name)
				if flag == nil {
					flag = cmd.InheritedFlags().Lookup(name)
				}
				require.NotNil(t, flag, "%s has no --%s", cmd.CommandPath(), name)
			}
		})
	}
}

func TestReleaseChartUsesTheSignedChartOfTheInstalledVersion(t *testing.T) {
	testHome(t)
	f := newReleaseFixture(t)
	licence := writeLicenseFile(t, LicenseClaims{ID: "lic-1", Region: "eu"})
	fakeTools(t, []response{
		{match: "helm*history*", out: `[{"status":"deployed","description":"Upgrade complete"}]`},
		{match: "helm*get metadata*", out: `{"chart":"nullify","version":"1.1.0","status":"deployed"}`},
	})
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	cmd.SetErr(new(strings.Builder))

	s := &settings{opts: f.options(), g: globalOptions{distURL: f.server.URL, license: licence}}
	chart, cleanup, err := s.installedChart(cmd, testKube())
	require.NoError(t, err)
	require.Contains(t, chart.ref, "nullify-1.1.0.tgz")
	cleanup()
	require.NoFileExists(t, chart.ref)

	s = &settings{opts: f.options(), chart: "./mine.tgz"}
	chart, _, err = s.installedChart(cmd, testKube())
	require.NoError(t, err)
	require.Equal(t, "./mine.tgz", chart.ref)
}

func TestUnknownSubcommandsExitNonZero(t *testing.T) {
	for _, args := range [][]string{
		{"__nonexistent__"},
		{"release", "list"},
		{"bundle", "__nonexistent__"},
		{"certs", "__nonexistent__"},
		{"config", "__nonexistent__"},
		{"images", "__nonexistent__"},
		{"license", "__nonexistent__"},
		{"license", "usage", "__nonexistent__"},
		{"maintenance", "__nonexistent__"},
		{"migrate", "__nonexistent__"},
		{"registry", "__nonexistent__"},
		{"registry", "pull-secret", "__nonexistent__"},
		{"secrets", "__nonexistent__"},
		{"update", "__nonexistent__"},
		{"vulndata", "__nonexistent__"},
		{"backup", "__nonexistent__"},
		{"github", "__nonexistent__"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			_, _, err := runSelfhosted(t, Options{}, args...)
			require.Error(t, err)
			require.ErrorContains(t, err, "unknown command")
		})
	}

	out, _, err := runSelfhosted(t, Options{}, "release")
	require.NoError(t, err)
	require.Contains(t, out, "Available Commands:")
}

func TestVersionWithoutReleaseKeys(t *testing.T) {
	testHome(t)
	emptyKeyFile := filepath.Join(t.TempDir(), "empty-keys.pem")
	require.NoError(t, os.WriteFile(emptyKeyFile, nil, 0o600))
	t.Setenv(EnvReleaseKeyFile, emptyKeyFile)
	fakeTools(t, []response{{match: "kubectl * get configmap nullify-operator -o json", out: `{"data":{"facts.json":"{\"version\":\"1.2.0\",\"factsSchema\":3}"}}`}})

	out, _, err := runSelfhosted(t, Options{}, "version", "--kube-context", "c", "--output", "json")
	require.NoError(t, err)
	var report VersionReport
	dataOf(t, decodeEnvelope(t, out), &report)
	require.Equal(t, "1.2.0", report.Installed)
	require.Empty(t, report.ReleaseKeys)
	require.Empty(t, report.VulnDataKeys)
	require.Equal(t, VerdictNoReleaseKeys, report.Verdict)
	require.NotEmpty(t, report.Problems)
	require.Contains(t, report.Problems[0], "no Nullify release signing key")
}

func TestVersionWithEmbeddedReleaseKeys(t *testing.T) {
	testHome(t)
	fakeTools(t, []response{{match: "kubectl * get configmap nullify-operator -o json", out: `{"data":{"facts.json":"{\"version\":\"1.2.0\",\"factsSchema\":3}"}}`}})

	out, _, err := runSelfhosted(t, Options{}, "version", "--kube-context", "c", "--output", "json")
	require.NoError(t, err)
	var report VersionReport
	dataOf(t, decodeEnvelope(t, out), &report)
	require.Equal(t, "1.2.0", report.Installed)
	require.NotEmpty(t, report.ReleaseKeys)
	require.NotEmpty(t, report.VulnDataKeys)
	require.Equal(t, VerdictOK, report.Verdict)
}
