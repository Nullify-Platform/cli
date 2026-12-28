package operator

import (
	"encoding/base64"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/release"
	"github.com/nullify-platform/cli/selfhosted/trust"
)

func TestUpdateCommandsReadClusterLicenseSecret(t *testing.T) {
	testHome(t)
	validFile := writeLicenseFile(t, LicenseClaims{ID: "lic-1", Region: "eu"})
	validRaw, err := os.ReadFile(validFile)
	require.NoError(t, err)
	validSecret := mustJSON(t, map[string]any{
		"data": map[string]string{licenseSecretKey: base64.StdEncoding.EncodeToString(validRaw)},
	})

	t.Run("update check reads licence from cluster Secret", func(t *testing.T) {
		f := newReleaseFixture(t)
		f.entitled = []string{"1.0.0", "1.1.0"}
		calls := fakeTools(t, []response{
			{match: "helm*list*", out: "[]"},
			{match: "helm * get values nullify --all --output json", out: "{}"},
			{match: "kubectl * get secret nullify-license * -o json", out: string(validSecret)},
		})

		out, _, err := runSelfhosted(t, f.options(), "update", "check", "--kube-context", "fixture", "--dist-url", f.server.URL, "--installed", "1.0.0", "--output", "json")
		require.Equal(t, ExitUpdateAvailable, exitCode(err))

		var check UpdateCheck
		dataOf(t, decodeEnvelope(t, out), &check)
		require.Equal(t, "distribution", check.Source)
		require.Equal(t, "1.1.0", check.Latest)
		require.Equal(t, 1, f.requests["releases"])
		require.True(t, hasLoggedCall(t, calls, "get secret nullify-license"))
	})

	t.Run("update notes reads licence from cluster Secret", func(t *testing.T) {
		f := newReleaseFixture(t)
		calls := fakeTools(t, []response{
			{match: "helm*list*", out: "[]"},
			{match: "helm * get values nullify --all --output json", out: "{}"},
			{match: "kubectl * get secret nullify-license * -o json", out: string(validSecret)},
		})

		out, _, err := runSelfhosted(t, f.options(), "update", "notes", "--kube-context", "fixture", "--dist-url", f.server.URL, "--from", "1.0.0", "--output", "json")
		require.NoError(t, err)

		var notes UpdateNotes
		dataOf(t, decodeEnvelope(t, out), &notes)
		require.Equal(t, "1.2.0", notes.To)
		require.Len(t, notes.Releases, 2)
		require.True(t, hasLoggedCall(t, calls, "get secret nullify-license"))
	})
}

func TestUpdateCommandsLicenseFlagPrecedence(t *testing.T) {
	testHome(t)
	validFile := writeLicenseFile(t, LicenseClaims{ID: "lic-1", Region: "eu"})
	validRaw, err := os.ReadFile(validFile)
	require.NoError(t, err)
	validSecret := mustJSON(t, map[string]any{
		"data": map[string]string{licenseSecretKey: base64.StdEncoding.EncodeToString(validRaw)},
	})

	wrongFile, _ := licenseBundleFile(t, LicenseClaims{ID: "lic-1", Region: "eu"}, "wrong-credential")
	wrongRaw, err := os.ReadFile(wrongFile)
	require.NoError(t, err)
	wrongSecret := mustJSON(t, map[string]any{
		"data": map[string]string{licenseSecretKey: base64.StdEncoding.EncodeToString(wrongRaw)},
	})

	tests := []struct {
		name      string
		args      []string
		license   string
		secretOut string
		wantErr   error
	}{
		{
			name:      "update check prefers valid --license over wrong cluster Secret",
			args:      []string{"update", "check", "--installed", "1.2.0", "--output", "json"},
			license:   validFile,
			secretOut: string(wrongSecret),
		},
		{
			name:      "update notes prefers valid --license over wrong cluster Secret",
			args:      []string{"update", "notes", "--from", "1.0.0", "--output", "json"},
			license:   validFile,
			secretOut: string(wrongSecret),
		},
		{
			name:      "update check fails with wrong --license instead of falling back to valid cluster Secret",
			args:      []string{"update", "check", "--installed", "1.0.0", "--output", "json"},
			license:   wrongFile,
			secretOut: string(validSecret),
			wantErr:   release.ErrUnauthorized,
		},
		{
			name:      "update notes fails with wrong --license instead of falling back to valid cluster Secret",
			args:      []string{"update", "notes", "--from", "1.0.0", "--output", "json"},
			license:   wrongFile,
			secretOut: string(validSecret),
			wantErr:   release.ErrUnauthorized,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newReleaseFixture(t)
			calls := fakeTools(t, []response{
				{match: "helm*list*", out: "[]"},
				{match: "helm * get values nullify --all --output json", out: "{}"},
				{match: "kubectl * get secret nullify-license * -o json", out: tt.secretOut},
			})

			args := append(append([]string{}, tt.args...), "--license", tt.license, "--kube-context", "fixture", "--dist-url", f.server.URL)
			_, _, err := runSelfhosted(t, f.options(), args...)
			require.ErrorIs(t, err, tt.wantErr)
			require.False(t, hasLoggedCall(t, calls, "get secret nullify-license"))
		})
	}
}

func TestUpdateCommandsMissingLicenseSources(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{
			name: "update check names all three licence sources when unavailable",
			args: []string{"update", "check", "--installed", "1.0.0"},
		},
		{
			name: "update notes names all three licence sources when unavailable",
			args: []string{"update", "notes", "--from", "1.0.0"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			f := newReleaseFixture(t)
			fakeTools(t, []response{
				{match: "helm*list*", out: "[]"},
				{match: "helm * get values nullify --all --output json", out: "{}"},
				{match: "kubectl * get secret nullify-license * -o json", out: ""},
			})

			args := append(append([]string{}, tt.args...), "--kube-context", "fixture", "--dist-url", f.server.URL)
			_, _, err := runSelfhosted(t, f.options(), args...)
			require.ErrorIs(t, err, ErrInvalidOption)
			require.Contains(t, err.Error(), "--license "+LicenseFileName)
			require.Contains(t, err.Error(), "nullify selfhosted --kube-context fixture install add")
			require.Contains(t, err.Error(), "licence Secret")
		})
	}
}

func hasLoggedCall(t *testing.T, callsFile, substr string) bool {
	t.Helper()
	for _, line := range loggedCalls(t, callsFile) {
		if strings.Contains(line, substr) {
			return true
		}
	}
	return false
}

func TestUpdateCommandsAirgappedClusterLicenseSecret(t *testing.T) {
	airgappedV4File := writeLicenseFile(t, LicenseClaims{
		ID:         "lic-air-v4",
		Region:     "eu",
		Deployment: &LicenseDeployment{Connectivity: "airgapped"},
	})
	airgappedV4Raw, err := os.ReadFile(airgappedV4File)
	require.NoError(t, err)

	airgappedLegacyFile := writeLicenseFile(t, LicenseClaims{
		ID:           "lic-air-legacy",
		BillingModes: []string{"offline"},
	})
	airgappedLegacyRaw, err := os.ReadFile(airgappedLegacyFile)
	require.NoError(t, err)

	secretOf := func(raw []byte) string {
		return string(mustJSON(t, map[string]any{
			"data": map[string]string{licenseSecretKey: base64.StdEncoding.EncodeToString(raw)},
		}))
	}

	tests := []struct {
		name      string
		secretOut string
		populate  bool
		args      []string
		wantErr   error
		wantExit  int
		checkJSON func(t *testing.T, out string)
	}{
		{
			name:      "update check reads local cache for v4 air-gapped cluster Secret",
			wantExit:  ExitUpdateAvailable,
			secretOut: secretOf(airgappedV4Raw),
			populate:  true,
			args:      []string{"update", "check", "--installed", "1.0.0", "--output", "json"},
			checkJSON: func(t *testing.T, out string) {
				var check UpdateCheck
				dataOf(t, decodeEnvelope(t, out), &check)
				require.Equal(t, "cache", check.Source)
				require.Equal(t, "1.2.0", check.Latest)
				require.Len(t, check.Available, 2)
			},
		},
		{
			name:      "update notes reads local cache for v4 air-gapped cluster Secret",
			secretOut: secretOf(airgappedV4Raw),
			populate:  true,
			args:      []string{"update", "notes", "--from", "1.0.0", "--output", "json"},
			checkJSON: func(t *testing.T, out string) {
				var notes UpdateNotes
				dataOf(t, decodeEnvelope(t, out), &notes)
				require.Equal(t, "1.2.0", notes.To)
				require.Len(t, notes.Releases, 2)
			},
		},
		{
			name:      "update check reads local cache for legacy offline cluster Secret",
			wantExit:  ExitUpdateAvailable,
			secretOut: secretOf(airgappedLegacyRaw),
			populate:  true,
			args:      []string{"update", "check", "--installed", "1.0.0", "--output", "json"},
			checkJSON: func(t *testing.T, out string) {
				var check UpdateCheck
				dataOf(t, decodeEnvelope(t, out), &check)
				require.Equal(t, "cache", check.Source)
				require.Equal(t, "1.2.0", check.Latest)
			},
		},
		{
			name:      "update check with empty cache returns ErrNotCached instead of errAirgapped",
			secretOut: secretOf(airgappedV4Raw),
			args:      []string{"update", "check", "--installed", "1.0.0"},
			wantErr:   release.ErrNotCached,
		},
		{
			name:      "update notes with empty cache returns ErrNotCached instead of errAirgapped",
			secretOut: secretOf(airgappedV4Raw),
			args:      []string{"update", "notes", "--from", "1.0.0"},
			wantErr:   release.ErrNotCached,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			f := newReleaseFixture(t)
			if tt.populate {
				f.cacheIndex(t)
				f.cacheRelease(t, "1.1.0")
				f.cacheRelease(t, "1.2.0")
			}
			calls := fakeTools(t, []response{
				{match: "helm*list*", out: "[]"},
				{match: "helm * get values nullify --all --output json", out: "{}"},
				{match: "kubectl * get secret nullify-license * -o json", out: tt.secretOut},
			})

			args := append(append([]string{}, tt.args...), "--kube-context", "fixture", "--dist-url", f.server.URL)
			out, _, err := runSelfhosted(t, f.options(), args...)
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				require.NotErrorIs(t, err, errAirgapped)
			} else {
				require.Equal(t, tt.wantExit, exitCode(err))
				tt.checkJSON(t, out)
			}
			require.Empty(t, f.requests)
			require.True(t, hasLoggedCall(t, calls, "get secret nullify-license"))
		})
	}
}

func TestUpdateCommandsRenewalLicenseInheritsClusterCredential(t *testing.T) {
	testHome(t)
	validFile := writeLicenseFile(t, LicenseClaims{ID: "lic-1", InstallID: "install-a", Region: "eu"})
	validRaw, err := os.ReadFile(validFile)
	require.NoError(t, err)
	validSecret := string(mustJSON(t, map[string]any{
		"data": map[string]string{licenseSecretKey: base64.StdEncoding.EncodeToString(validRaw)},
	}))

	renewalFile, _ := licenseBundleFile(t, LicenseClaims{ID: "lic-2", InstallID: "install-a", Region: "eu"}, "")
	otherInstallRenewal, _ := licenseBundleFile(t, LicenseClaims{ID: "lic-3", InstallID: "install-b", Region: "eu"}, "")
	wrongFile, _ := licenseBundleFile(t, LicenseClaims{ID: "lic-2", InstallID: "install-a", Region: "eu"}, "wrong-credential")

	tests := []struct {
		name           string
		args           []string
		license        string
		wantErr        error
		wantSecretRead bool
		wantRequests   int
		checkJSON      func(t *testing.T, out string)
	}{
		{
			name:           "update check inherits cluster Secret credential for renewal file",
			args:           []string{"update", "check", "--installed", "1.2.0", "--output", "json"},
			license:        renewalFile,
			wantSecretRead: true,
			wantRequests:   1,
			checkJSON: func(t *testing.T, out string) {
				var check UpdateCheck
				dataOf(t, decodeEnvelope(t, out), &check)
				require.Equal(t, "distribution", check.Source)
				require.Equal(t, "1.2.0", check.Latest)
			},
		},
		{
			name:           "update notes inherits cluster Secret credential for renewal file",
			args:           []string{"update", "notes", "--from", "1.0.0", "--output", "json"},
			license:        renewalFile,
			wantSecretRead: true,
			wantRequests:   3,
			checkJSON: func(t *testing.T, out string) {
				var notes UpdateNotes
				dataOf(t, decodeEnvelope(t, out), &notes)
				require.Equal(t, "1.2.0", notes.To)
				require.Len(t, notes.Releases, 2)
			},
		},
		{
			name:           "update check refuses to inherit cluster Secret credential for another install ID",
			args:           []string{"update", "check", "--installed", "1.0.0", "--output", "json"},
			license:        otherInstallRenewal,
			wantErr:        ErrLicenseInvalid,
			wantSecretRead: true,
			wantRequests:   0,
		},
		{
			name:           "update notes refuses to inherit cluster Secret credential for another install ID",
			args:           []string{"update", "notes", "--from", "1.0.0", "--output", "json"},
			license:        otherInstallRenewal,
			wantErr:        ErrLicenseInvalid,
			wantSecretRead: true,
			wantRequests:   0,
		},
		{
			name:           "update check refuses wrong non-empty --license credential without reading cluster Secret",
			args:           []string{"update", "check", "--installed", "1.0.0", "--output", "json"},
			license:        wrongFile,
			wantErr:        release.ErrUnauthorized,
			wantSecretRead: false,
			wantRequests:   1,
		},
		{
			name:           "update notes refuses wrong non-empty --license credential without reading cluster Secret",
			args:           []string{"update", "notes", "--from", "1.0.0", "--output", "json"},
			license:        wrongFile,
			wantErr:        release.ErrUnauthorized,
			wantSecretRead: false,
			wantRequests:   1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newReleaseFixture(t)
			calls := fakeTools(t, []response{
				{match: "helm*list*", out: "[]"},
				{match: "helm * get values nullify --all --output json", out: "{}"},
				{match: "kubectl * get secret nullify-license * -o json", out: validSecret},
			})

			args := append(append([]string{}, tt.args...), "--license", tt.license, "--kube-context", "fixture", "--dist-url", f.server.URL)
			out, _, err := runSelfhosted(t, f.options(), args...)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantSecretRead, hasLoggedCall(t, calls, "get secret nullify-license"))
			require.Equal(t, tt.wantRequests, f.requests["releases"])
			if tt.checkJSON != nil {
				tt.checkJSON(t, out)
			}
		})
	}
}

func TestUpdateCheckTellsThatSupportEnded(t *testing.T) {
	newer := []release.IndexEntry{{Version: "1.1.0"}}
	tests := []struct {
		name   string
		result UpdateCheck
		want   string
	}{
		{name: "a newer release is allowed", result: UpdateCheck{Installed: "1.0.0", Latest: "1.1.0", Available: newer, Unsupported: true},
			want: "The support window of 1.0.0 has ended: upgrade."},
		{name: "the licence allows no newer release", result: UpdateCheck{Installed: "1.0.0", Latest: "1.0.0", Unsupported: true},
			want: "The support window of 1.0.0 has ended: ask Nullify for a licence that allows a newer release."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out strings.Builder
			require.NoError(t, printUpdateCheck(&out, tt.result))
			require.Contains(t, out.String(), tt.want)
		})
	}
}

func TestUpdateCheckExitCode(t *testing.T) {
	for _, tt := range []struct {
		name string
		args []string
		want int
	}{
		{name: "a newer release", args: []string{"--installed", "1.0.0"}, want: ExitUpdateAvailable},
		{name: "the newest release", args: []string{"--installed", "1.2.0"}},
		{name: "no installed release", args: []string{"--kube-context", "prod"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			f := newReleaseFixture(t)
			f.cacheIndex(t)
			fakeTools(t, nil)

			_, _, err := runSelfhosted(t, f.options(), append([]string{"update", "check", "--offline"}, tt.args...)...)

			require.Equal(t, tt.want, exitCode(err))
		})
	}
}

// TestUpdateCheckOfAnAirgappedLicenceOnAConnectedMachine covers the machine that
// downloads the bundle: it has no cluster and no cached index.
func TestUpdateCheckOfAnAirgappedLicenceOnAConnectedMachine(t *testing.T) {
	testHome(t)
	f := newReleaseFixture(t)
	calls := fakeTools(t, nil)
	licence := writeLicenseFile(t, LicenseClaims{ID: "lic-1", Region: "eu", Deployment: &LicenseDeployment{Connectivity: "airgapped"}})

	out, _, err := runSelfhosted(t, f.options(), "update", "check", "--license", licence, "--dist-url", f.server.URL, "--installed", "1.0.0", "--output", "json")

	require.Equal(t, ExitUpdateAvailable, exitCode(err))
	var check UpdateCheck
	dataOf(t, decodeEnvelope(t, out), &check)
	require.Equal(t, originDistribution, check.Source)
	require.Equal(t, "1.2.0", check.Latest)
	require.Empty(t, loggedCalls(t, calls))
}

func TestAnOldCachedIndexNeverNamesTheNewestRelease(t *testing.T) {
	for _, tt := range []struct {
		name string
		age  time.Duration
		want string
		not  string
	}{
		{name: "a fresh index", age: 24 * time.Hour, want: "Installed 1.2.0 is the newest release", not: "newer releases can exist"},
		{name: "an old index", age: 15 * 24 * time.Hour, want: "newer releases can exist", not: "is the newest release"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			f := newReleaseFixture(t)
			f.cacheIndex(t)
			opts := f.options()
			opts.Distribution.Now = func() time.Time { return testNow.Add(tt.age) }

			out, _, err := runSelfhosted(t, opts, "update", "check", "--offline", "--installed", "1.2.0")

			require.NoError(t, err)
			require.Contains(t, out, tt.want)
			require.NotContains(t, out, tt.not)
			require.Contains(t, out, testNow.Add(-time.Hour).UTC().Format(time.DateOnly))
		})
	}
}

func TestUpgradeCheckSaysWhenTheIndexIsOld(t *testing.T) {
	index := &release.Index{GeneratedAt: testNow, Releases: []release.IndexEntry{{Version: "1.2.0"}}}
	for _, tt := range []struct {
		name   string
		source string
		want   string
		not    string
	}{
		{name: "the cache", source: originCache, want: "newer releases can exist", not: "up to date"},
		{name: "the service", source: originDistribution, want: "up to date", not: "newer releases can exist"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			check := compareIndex(index, "1.2.0")
			check.indexOrigin = newIndexOrigin(tt.source, index, testNow.Add(15*24*time.Hour))
			var out strings.Builder

			check.print(&out)

			require.Contains(t, out.String(), tt.want)
			require.NotContains(t, out.String(), tt.not)
		})
	}
}

// TestUpgradeCheckRefusesTheCacheOfAConnectedInstall covers an account that lost
// the right to read what tells whether the install is connected.
func TestUpgradeCheckRefusesTheCacheOfAConnectedInstall(t *testing.T) {
	const forbidden = "Error from server (Forbidden): secrets is forbidden"
	for _, tt := range []struct {
		name   string
		values response
		secret response
	}{
		{name: "the licence Secret", values: response{out: "{}"}, secret: response{exit: 1, stderr: forbidden}},
		{name: "the values of the release", values: response{exit: 1, stderr: forbidden}, secret: response{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			f := newReleaseFixture(t)
			f.cacheIndex(t)
			tt.values.match, tt.secret.match = "helm*get values*", "kubectl*get secret nullify-license*"
			fakeTools(t, []response{{match: "helm*list*", out: installed}, {match: "kubectl*get configmap nullify-operator*", out: factsVersion("1.2.0")}, tt.values, tt.secret})

			_, _, err := runSelfhosted(t, f.options(), "upgrade", "--check", "--kube-context", "prod")

			require.ErrorIs(t, err, ErrCommand)
			require.ErrorContains(t, err, "forbidden")
		})
	}
}

func TestStoreBundleIndex(t *testing.T) {
	f := newReleaseFixture(t)
	document := func(generated time.Time) string {
		index := mustJSON(t, release.Index{SchemaVersion: release.IndexSchemaV1, GeneratedAt: generated, Releases: []release.IndexEntry{
			{Version: "1.2.0", PublishedAt: testNow.Add(-24 * time.Hour), ReleaseJSONSHA256: sha256Text(nil)}}})
		return string(mustJSON(t, map[string][]byte{"index": index, "signature": f.signer.sign(t, index)}))
	}
	older, newer := testNow.Add(-48*time.Hour), testNow.Add(-24*time.Hour)
	forged := string(mustJSON(t, map[string][]byte{"index": f.index, "signature": []byte("c2lnbmF0dXJl")}))
	for _, tt := range []struct {
		name    string
		files   map[string]string
		cached  time.Time
		want    time.Time
		wantErr error
	}{
		{name: "a newer index", files: map[string]string{"vdb/releases/index.json": document(newer)}, cached: older, want: newer},
		{name: "an older index", files: map[string]string{"vdb/releases/index.json": document(older)}, cached: newer, want: newer},
		{name: "no index", files: map[string]string{"vdb/manifest.json": "{}"}, cached: older, want: older},
		{name: "an index with another signature", files: map[string]string{"vdb/releases/index.json": forged}, cached: older, want: older, wantErr: trust.ErrBadSignature},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			opts := f.options()
			opts.Distribution.CacheDir = t.TempDir()
			s := &settings{opts: opts}
			require.NoError(t, s.storeBundleIndex(vulnDataTar(t, dir, "cached.tar", map[string]string{"releases/index.json": document(tt.cached)})))

			require.ErrorIs(t, s.storeBundleIndex(vulnDataTar(t, dir, "vdb.tar", tt.files)), tt.wantErr)

			index, err := release.NewCache(opts.Distribution.CacheDir).Index(opts.Distribution.Keys, testNow)
			require.NoError(t, err)
			require.True(t, tt.want.Equal(index.GeneratedAt))
		})
	}
}

func TestUpdateCheckTellsTheEndOfSupport(t *testing.T) {
	tests := []struct {
		name            string
		until           string
		wantUnsupported bool
		wantText        string
	}{
		{name: "no end of support", wantText: "Installed 1.0.0 is the newest release"},
		{name: "supported until a later day", until: "2027-01-31", wantText: "Nullify supports 1.0.0 until 2027-01-31."},
		{name: "last day of support", until: "2026-12-15", wantText: "Nullify supports 1.0.0 until 2026-12-15."},
		{name: "support ended", until: "2026-12-14", wantUnsupported: true, wantText: "The support window of 1.0.0 has ended"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := UpdateCheck{Installed: "1.0.0"}
			index := &release.Index{Releases: []release.IndexEntry{{Version: "1.0.0", SupportedUntil: tt.until}}}

			fillUpdateCheck(&result, index, testNow.Format(time.DateOnly))
			var out strings.Builder
			require.NoError(t, printUpdateCheck(&out, result))

			require.Equal(t, tt.wantUnsupported, result.Unsupported)
			require.Contains(t, out.String(), tt.wantText)
		})
	}
}
