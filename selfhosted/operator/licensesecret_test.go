package operator

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/registrycred"
)

const (
	splitFacts = `{"data":{"facts.json":"{\"licenseCredentialKey\":\"install-credential\"}"}}`
	olderFacts = `{"data":{"facts.json":"{}"}}`
)

func secretObject(t *testing.T, data map[string][]byte) string {
	t.Helper()
	return string(mustJSON(t, map[string]any{"data": encodeData(data)}))
}

// writtenSecret returns the data of the last Secret that the command wrote.
func writtenSecret(t *testing.T) map[string][]byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(os.Getenv("FAKE_DIR"), "stdin.last"))
	require.NoError(t, err)
	var manifest struct {
		Data map[string][]byte `json:"data"`
	}
	require.NoError(t, json.Unmarshal(raw, &manifest))
	return manifest.Data
}

func licenceSecret(t *testing.T, claims LicenseClaims, credential string, split bool) map[string][]byte {
	t.Helper()
	_, bundle := licenseBundleFile(t, claims, credential)
	data, err := bundle.licenseSecretData(split)
	require.NoError(t, err)
	return data
}

func TestLicenseRenewalKeepsTheCredential(t *testing.T) {
	first := LicenseClaims{ID: "lic-1", Serial: 1, InstallID: "install-a"}
	renewal := LicenseClaims{ID: "lic-2", Serial: 2, InstallID: "install-a"}
	tests := []struct {
		name       string
		installed  map[string][]byte
		facts      string
		next       LicenseClaims
		credential string
		wantID     string
		want       string
		wantSplit  bool
		wantErr    string
	}{
		{name: "a split Secret stays split", installed: licenceSecret(t, first, "cred", true), facts: splitFacts, next: renewal, wantID: "lic-2", want: "cred", wantSplit: true},
		{name: "a whole bundle becomes split", installed: licenceSecret(t, first, "cred", false), facts: splitFacts, next: renewal, wantID: "lic-2", want: "cred", wantSplit: true},
		{name: "an older chart keeps the whole bundle", installed: licenceSecret(t, first, "cred", false), facts: olderFacts, next: renewal, wantID: "lic-2", want: "cred"},
		{name: "a split Secret on a chart without the fact becomes a whole bundle", installed: licenceSecret(t, first, "cred", true), facts: olderFacts, next: renewal, wantID: "lic-2", want: "cred"},
		{name: "a file with a new credential replaces the old one", installed: licenceSecret(t, first, "cred", true), facts: splitFacts, next: renewal, credential: "new", wantID: "lic-2", want: "new", wantSplit: true},
		{name: "the first file gives back a lost credential and keeps the newer licence", installed: licenceSecret(t, renewal, "", false), facts: splitFacts, next: first, credential: "cred", wantID: "lic-2", want: "cred", wantSplit: true},
		{name: "an unreadable installed licence is not replaced without a credential", installed: map[string][]byte{licenseSecretKey: []byte("{")}, facts: splitFacts, next: renewal, wantErr: "its credential would be lost"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "kubectl*get secret nullify-generated*", out: secretObject(t, map[string][]byte{"install-id": []byte("install-a")})},
				{match: "kubectl*get secret nullify-license*-o json", out: secretObject(t, tt.installed)},
				{match: "kubectl*get secret nullify-license*-o name", out: "secret/nullify-license"},
				{match: "kubectl*get configmap nullify-operator*", out: tt.facts},
				{match: "kubectl*replace -f -"},
			})
			_, bundle := licenseBundleFile(t, tt.next, tt.credential)
			k := &kube{namespace: "nullify", release: "nullify", stdout: io.Discard, stderr: io.Discard, opts: Options{License: &fakeAuthority{summary: LicenseSummary{ID: tt.wantID}}}}

			err := installLicense(t.Context(), k, licenseInstallOptions{}.withDefaults(defaultReleaseSecrets(k)), bundle)

			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				require.NoFileExists(t, filepath.Join(os.Getenv("FAKE_DIR"), "stdin.last"))
				return
			}
			require.NoError(t, err)
			data := writtenSecret(t)
			file, err := parseLicenseBundle(data[licenseSecretKey])
			require.NoError(t, err)
			claims, err := file.claims()
			require.NoError(t, err)
			require.Equal(t, tt.wantID, claims.ID)
			if tt.wantSplit {
				require.Empty(t, file.Credential, "the licence file of a split Secret has no credential")
				require.Equal(t, tt.want, string(data[licenseCredentialKey]))
			} else {
				require.Equal(t, tt.want, file.Credential)
				require.NotContains(t, data, licenseCredentialKey)
			}
		})
	}
}

func TestInstallWritesTheFormThatTheRunningChartReads(t *testing.T) {
	planned := &chartValues{facts: chartFacts{LicenseCredentialKey: licenseCredentialKey}}
	tests := []struct {
		name      string
		values    *chartValues
		facts     string
		wantSplit bool
	}{
		{name: "first install", values: planned, wantSplit: true},
		{name: "a release that reads the split form", values: planned, facts: splitFacts, wantSplit: true},
		{name: "a running release on an older chart", values: planned, facts: olderFacts},
		{name: "an older chart", values: &chartValues{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: "kubectl*get configmap*", out: tt.facts}, {match: "kubectl*"}})
			path, _ := licenseBundleFile(t, LicenseClaims{ID: "lic-1"}, "cred")
			lic, err := readInstallLicense(path)
			require.NoError(t, err)
			require.NoError(t, resolveInstallLicense(t.Context(), testKube(), &settings{}, lic, nil))

			require.NoError(t, writeInstallLicense(t.Context(), testKube(), tt.values, lic))

			_, split := writtenSecret(t)[licenseCredentialKey]
			require.Equal(t, tt.wantSplit, split)
		})
	}
}

func TestInstallKeepsANewerInstalledLicence(t *testing.T) {
	first := LicenseClaims{ID: "lic-1", Serial: 1, InstallID: "install-a"}
	renewal := LicenseClaims{ID: "lic-2", Serial: 2, InstallID: "install-a"}
	synced := LicenseClaims{ID: "lic-3", Serial: 3, InstallID: "install-a"}
	tests := []struct {
		name           string
		installed      map[string][]byte
		next           string
		file           LicenseClaims
		credential     string
		wantErr        error
		wantErrText    string
		wantID         string
		wantCredential string
		wantWrite      bool
		wantNote       string
	}{
		{name: "a licence that the sync installed stays", installed: licenceSecret(t, renewal, "cred", true), file: first, credential: "cred",
			wantID: "lic-2", wantCredential: "cred", wantNote: "Secret nullify-license has licence lic-2, which is newer than licence lic-1"},
		{name: "a file without a credential keeps the newer licence", installed: licenceSecret(t, renewal, "cred", false), file: first,
			wantID: "lic-2", wantCredential: "cred", wantNote: "The installed licence stays"},
		{name: "the first file gives back a lost credential and keeps the newer licence", installed: licenceSecret(t, renewal, "", false), file: first, credential: "cred",
			wantID: "lic-2", wantCredential: "cred", wantWrite: true, wantNote: "wrote"},
		{name: "a newer file replaces the installed licence", installed: licenceSecret(t, first, "cred", true), file: renewal, credential: "cred",
			wantID: "lic-2", wantCredential: "cred", wantWrite: true, wantNote: "wrote"},
		{name: "a licence that the sync wrote after the first read stops the run", installed: licenceSecret(t, first, "cred", true),
			next: secretObject(t, licenceSecret(t, synced, "cred", true)), file: renewal, credential: "cred",
			wantErr: ErrLicenseSecretChanged, wantErrText: "Secret nullify-license now holds licence lic-3, but the run planned with licence lic-2", wantID: "lic-2", wantCredential: "cred"},
		{name: "a credential that the sync wrote after the first read stops the run", installed: licenceSecret(t, renewal, "", false),
			next: secretObject(t, licenceSecret(t, renewal, "other", true)), file: first, credential: "cred",
			wantErr: ErrLicenseSecretChanged, wantErrText: "the install credential of licence lic-2 in Secret nullify-license changed during the run", wantID: "lic-2", wantCredential: "cred"},
		{name: "a newer licence that lost its credential after the first read stops the run", installed: licenceSecret(t, synced, "cred", true),
			next: secretObject(t, licenceSecret(t, synced, "", false)), file: renewal,
			wantErr: ErrLicenseSecretChanged, wantErrText: "the install credential of licence lic-3 in Secret nullify-license changed during the run", wantID: "lic-3", wantCredential: "cred"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, []response{
				{match: "kubectl*get secret nullify-license*-o json", out: secretObject(t, tt.installed), next: tt.next},
				{match: "kubectl*get secret nullify-license*-o name", out: "secret/nullify-license"},
				{match: "kubectl*get configmap nullify-operator*", out: splitFacts},
				{match: "kubectl*replace -f -"},
			})
			path, _ := licenseBundleFile(t, tt.file, tt.credential)
			lic, err := readInstallLicense(path)
			require.NoError(t, err)
			var stderr bytes.Buffer
			k := &kube{namespace: "nullify", release: "nullify", stdout: io.Discard, stderr: &stderr}
			require.NoError(t, resolveInstallLicense(t.Context(), k, &settings{}, lic, nil))

			err = writeInstallLicense(t.Context(), k, &chartValues{facts: chartFacts{LicenseCredentialKey: licenseCredentialKey}}, lic)

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, fmt.Sprint(err), tt.wantErrText)
			claims, err := lic.bundle.claims()
			require.NoError(t, err)
			require.Equal(t, tt.wantID, claims.ID)
			require.Equal(t, tt.wantID, lic.claims.ID)
			require.Equal(t, tt.wantCredential, lic.bundle.Credential)
			require.Equal(t, tt.wantWrite, strings.Contains(strings.Join(loggedCalls(t, calls), "\n"), "replace -f -"))
			require.Contains(t, stderr.String(), tt.wantNote)
		})
	}
}

func TestRollbackJoinsTheCredentialForAnOlderChart(t *testing.T) {
	split := licenceSecret(t, LicenseClaims{ID: "lic-1"}, "cred", true)
	split[revocationsSecretKey] = []byte(`{}`)
	manifest := func(facts string) string {
		return "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: nullify-operator}\ndata:\n  facts.json: '" + facts + "'\n"
	}
	tests := []struct {
		name      string
		installed map[string][]byte
		manifest  string
		want      bool
	}{
		{name: "the older chart gets the whole bundle", installed: split, manifest: manifest("{}"), want: true},
		{name: "a chart that reads the split form", installed: split, manifest: manifest(`{"licenseCredentialKey":"install-credential"}`)},
		{name: "a whole bundle stays", installed: licenceSecret(t, LicenseClaims{ID: "lic-1"}, "cred", false), manifest: manifest("{}")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "helm*get values*", out: "{}"},
				{match: "helm*get manifest nullify --revision 3*", out: tt.manifest},
				{match: "kubectl*get secret nullify-license*-o json", out: secretObject(t, tt.installed)},
				{match: "kubectl*"},
			})

			require.NoError(t, joinLicenseSecretFor(t.Context(), testKube(), 3))

			if !tt.want {
				require.NoFileExists(t, filepath.Join(os.Getenv("FAKE_DIR"), "stdin.last"))
				return
			}
			data := writtenSecret(t)
			bundle, err := parseLicenseBundle(data[licenseSecretKey])
			require.NoError(t, err)
			require.Equal(t, "cred", bundle.Credential)
			require.NotContains(t, data, licenseCredentialKey)
			require.Contains(t, data, revocationsSecretKey)
		})
	}
}

func TestEveryReaderJoinsTheSplitSecret(t *testing.T) {
	fakeTools(t, []response{
		{match: "helm*list*", out: "[]"},
		{match: "helm*get values*", out: "{}"},
		{match: "kubectl*get secret nullify-license*", out: secretObject(t, licenceSecret(t, LicenseClaims{ID: "lic-1"}, "cred", true))},
	})

	raw, err := licenseFile(t.Context(), "", testKube())
	require.NoError(t, err)
	bundle, err := parseLicenseBundle(raw)
	require.NoError(t, err)
	require.Equal(t, "cred", bundle.Credential)

	bundle, err = licenseSecretBundle(t.Context(), testKube())
	require.NoError(t, err)
	require.Equal(t, "cred", bundle.Credential)
}

func TestPullSecretSendsTheCredentialOfTheLicenceSecret(t *testing.T) {
	renewal, _ := licenseBundleFile(t, LicenseClaims{ID: "lic-2", Serial: 2}, "")
	tests := []struct {
		name        string
		installed   map[string][]byte
		licenseFile string
		wantErr     error
	}{
		{name: "a split Secret", installed: licenceSecret(t, LicenseClaims{ID: "lic-1"}, "cred", true)},
		{name: "a whole bundle", installed: licenceSecret(t, LicenseClaims{ID: "lic-1"}, "cred", false)},
		{name: "a renewal file uses the credential of the Secret", installed: licenceSecret(t, LicenseClaims{ID: "lic-1"}, "cred", true), licenseFile: renewal},
		{name: "no credential calls nothing", installed: licenceSecret(t, LicenseClaims{ID: "lic-1"}, "", true), wantErr: ErrLicenseInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "helm*list*", out: "[]"},
				{match: "kubectl*get namespace*", out: "namespace/nullify"},
				{match: "kubectl*get secret nullify-license*", out: secretObject(t, tt.installed)},
				{match: "kubectl*"},
			})
			var sent []string
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				sent = append(sent, r.Header.Get("Authorization"))
				w.WriteHeader(http.StatusForbidden)
			}))
			defer server.Close()
			client := registrycred.Client{HTTP: server.Client(), BaseURL: server.URL}

			err := writePullSecret(t.Context(), testKube(), pullSecretOptions{apply: true, licenseFile: tt.licenseFile}, client)

			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				require.Empty(t, sent)
				return
			}
			require.ErrorIs(t, err, registrycred.ErrRefused)
			require.Equal(t, []string{"Bearer cred"}, sent)
		})
	}
}

func TestDoctorFailsWithoutAnInstallCredential(t *testing.T) {
	for _, credential := range []string{"", "cred"} {
		fakeTools(t, []response{
			{match: "kubectl*get secret nullify-license*", out: secretObject(t, licenceSecret(t, LicenseClaims{ID: "lic-1"}, credential, true))},
			{match: "kubectl*get secret nullify-generated*", out: secretObject(t, map[string][]byte{"install-id": []byte("install-a")})},
		})
		k := testKube()
		k.opts.License = &fakeAuthority{summary: LicenseSummary{ID: "lic-1", InstallID: "install-a", ExpiresAt: time.Now().AddDate(1, 0, 0)}}
		values := &chartValues{}
		values.Advanced.Images.PullCredentials.Enabled = true
		var out bytes.Buffer
		r := &report{out: &out}

		checkLicense(t.Context(), k, values, r)

		failed := false
		for _, result := range r.results {
			if strings.HasPrefix(result.check, "license credential") {
				failed = result.status == statusFail && result.fix == missingCredentialFix
			}
		}
		require.Equal(t, credential == "", failed)
	}
}

// TestTheRegistryLoginOfARestoreReadsTheLicenceOfTheValues checks the name of
// the licence Secret of a release that is not installed.
func TestTheRegistryLoginOfARestoreReadsTheLicenceOfTheValues(t *testing.T) {
	for named, want := range map[string]string{"": "nullify-license", "my-licence": "my-licence"} {
		t.Run(want, func(t *testing.T) {
			fakeTools(t, []response{{match: "helm*list*", out: "[]"}})
			k := testKube()
			k.licenseSecret = named

			refs, err := readReleaseSecrets(t.Context(), k)

			require.NoError(t, err)
			require.Equal(t, want, refs.License)
		})
	}
}
