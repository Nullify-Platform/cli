package operator

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/registrycred"
)

func TestUsagePeriod(t *testing.T) {
	now := time.Date(2026, 12, 5, 9, 30, 0, 0, time.UTC)

	tests := []struct {
		name     string
		from     string
		to       string
		wantFrom time.Time
		wantTo   time.Time
		wantErr  bool
	}{
		{name: "default is the previous month", wantFrom: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), wantTo: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)},
		{name: "explicit period", from: "2026-01-01", to: "2026-04-01", wantFrom: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), wantTo: time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)},
		{name: "end before start", from: "2026-04-01", to: "2026-01-01", wantErr: true},
		{name: "not a date", from: "April", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			from, to, err := usagePeriod(tt.from, tt.to, now)
			require.Equal(t, tt.wantErr, err != nil)
			require.Equal(t, tt.wantFrom, from)
			require.Equal(t, tt.wantTo, to)
		})
	}
}

// licenseDocument returns a signed licence document with the claims. The
// signature is not valid: the tests use a fake LicenseAuthority.
func licenseDocument(t *testing.T, claims LicenseClaims) []byte {
	t.Helper()
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	raw, err := json.Marshal(signedLicense{Format: "nullify-license/v1", KeyID: "ci-test", Payload: base64.RawURLEncoding.EncodeToString(payload), Signature: "c2ln"})
	require.NoError(t, err)
	return raw
}

func licenseBundleFile(t *testing.T, claims LicenseClaims, credential string) (string, LicenseBundle) {
	t.Helper()
	bundle := LicenseBundle{License: licenseDocument(t, claims), Credential: credential}
	raw, err := bundle.encode()
	require.NoError(t, err)
	file := filepath.Join(t.TempDir(), LicenseFileName)
	require.NoError(t, os.WriteFile(file, raw, 0o600))
	return file, bundle
}

func TestLicensePublicKey(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	pem, err := encodePrivateKeyPEM(private)
	require.NoError(t, err)
	tests := []struct {
		name   string
		args   []string
		secret string
		key    string
		data   []byte
	}{
		{name: "generated", secret: "nullify-generated", key: usageSigningKeyName, data: pem},
		{name: "custom", args: []string{"--signing-secret", "custom-key", "--signing-key", "private.pem"}, secret: "custom-key", key: "private.pem", data: pem},
		{name: "invalid key", secret: "nullify-generated", key: usageSigningKeyName, data: []byte("invalid PEM")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			secret, err := json.Marshal(map[string]any{"data": map[string]string{tt.key: base64.StdEncoding.EncodeToString(tt.data)}})
			require.NoError(t, err)
			get := "kubectl --context fixture --namespace nullify get secret " + tt.secret + " -o json"
			calls := fakeTools(t, []response{{match: "helm*list*", out: "[]"}, {match: get, out: string(secret)}})
			var stdout, stderr bytes.Buffer
			cmd := New(Options{})
			cmd.SetOut(&stdout)
			cmd.SetErr(&stderr)
			cmd.SetArgs(append([]string{"license", "public-key", "--namespace", "nullify", "--release", "nullify", "--kube-context", "fixture"}, tt.args...))
			err = cmd.ExecuteContext(t.Context())
			if tt.name == "invalid key" {
				require.ErrorIs(t, err, ErrMalformedKey)
				require.Empty(t, stdout.String())
			} else {
				require.NoError(t, err)
				require.Equal(t, encodePublicKey(public)+"\n", stdout.String())
			}
			logged := loggedCalls(t, calls)
			require.Equal(t, get, logged[len(logged)-1])
		})
	}
}

func TestLicenseInstallVerifiesSigningKeyBeforeWrite(t *testing.T) {
	installPublic, installPrivate, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	otherPublic, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	pem, err := encodePrivateKeyPEM(installPrivate)
	require.NoError(t, err)
	issueDate := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	encodeSecret := func(data map[string][]byte) string {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"data": encodeData(data)})
		require.NoError(t, err)
		return string(raw)
	}
	claims := LicenseClaims{ID: "lic-1", Customer: "acme", InstallID: "install-a", Plan: "enterprise"}
	installed := LicenseBundle{License: licenseDocument(t, claims), Credential: "installed-credential"}
	installedRaw, err := installed.encode()
	require.NoError(t, err)

	const get = "kubectl --context fixture --namespace nullify get secret "
	const getGenerated = get + "nullify-generated -o json"
	const getCustom = get + "custom-key -o json"
	const getLicence = get + "nullify-license --ignore-not-found -o name"
	const readLicence = get + "nullify-license --ignore-not-found -o json"
	const readFacts = "kubectl --context fixture --namespace nullify get configmap nullify-operator --ignore-not-found --output=json"
	const replace = "kubectl --context fixture --namespace nullify replace -f -"
	const listRelease = "helm --kube-context fixture --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json"
	const success = "wrote licence lic-1 (customer acme, plan enterprise, expires 2027-12-01) to Secret nullify-license\n"
	tests := []struct {
		name           string
		publicKey      string
		credential     string
		verifyErr      error
		args           []string
		wantCalls      []string
		wantOutput     string
		wantCredential string
		installedList  string
		listFile       string
		wantList       string
		wantErr        error
	}{
		{name: "matching key replaces the licence", publicKey: encodePublicKey(installPublic), credential: "new-credential",
			wantCalls: []string{listRelease, getGenerated, readLicence, readFacts, getGenerated, getLicence, replace}, wantOutput: success, wantCredential: "new-credential"},
		{name: "mismatched key leaves the licence untouched", publicKey: encodePublicKey(otherPublic), credential: "new-credential",
			wantCalls: []string{listRelease, getGenerated, readLicence, readFacts, getGenerated}, wantErr: ErrLicenseInstallKey},
		{name: "explicit custom Secret and key", publicKey: encodePublicKey(installPublic), credential: "new-credential",
			args:      []string{"--signing-secret", "custom-key", "--signing-key", "private.pem"},
			wantCalls: []string{listRelease, getGenerated, readLicence, readFacts, getCustom, getLicence, replace}, wantOutput: success, wantCredential: "new-credential"},
		{name: "renewal keeps the installed credential",
			wantCalls: []string{listRelease, getGenerated, readLicence, readFacts, getLicence, replace}, wantOutput: success, wantCredential: "installed-credential"},
		{name: "a new licence keeps the installed revocation list", publicKey: encodePublicKey(installPublic), credential: "new-credential",
			installedList: `{"format":"nullify-revocations/v1","payload":"installed"}`,
			wantCalls:     []string{listRelease, getGenerated, readLicence, readFacts, getGenerated, getLicence, replace}, wantOutput: success, wantCredential: "new-credential",
			wantList: `{"format":"nullify-revocations/v1","payload":"installed"}`},
		{name: "--revocations replaces the installed list", publicKey: encodePublicKey(installPublic), credential: "new-credential",
			installedList: `{"format":"nullify-revocations/v1","payload":"installed"}`, listFile: `{"format":"nullify-revocations/v1","payload":"new"}`,
			wantCalls: []string{listRelease, getGenerated, readLicence, readFacts, getGenerated, getLicence, replace}, wantOutput: success, wantCredential: "new-credential",
			wantList: `{"format":"nullify-revocations/v1","payload":"new"}`},
		{name: "--revocations refuses a file that is not a revocation list", publicKey: encodePublicKey(installPublic), credential: "new-credential",
			listFile: `{"format":"nullify-license/v4"}`, wantCalls: []string{listRelease, getGenerated, readLicence, readFacts}, wantErr: ErrLicenseInvalid},
		{name: "a licence of another install leaves the licence untouched", credential: "new-credential", verifyErr: ErrLicenseWrongInstall,
			wantCalls: []string{listRelease, getGenerated, readLicence, readFacts}, wantErr: ErrLicenseWrongInstall},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file, bundle := licenseBundleFile(t, claims, tt.credential)
			installedData := map[string][]byte{licenseSecretKey: installedRaw}
			if tt.installedList != "" {
				installedData[revocationsSecretKey] = []byte(tt.installedList)
			}
			args := tt.args
			if tt.listFile != "" {
				listPath := filepath.Join(t.TempDir(), "revocations.json")
				require.NoError(t, os.WriteFile(listPath, []byte(tt.listFile), 0o600))
				args = append(args, "--revocations", listPath)
			}
			calls := fakeTools(t, []response{
				{match: getGenerated, out: encodeSecret(map[string][]byte{"install-id": []byte("install-a"), usageSigningKeyName: pem})},
				{match: getCustom, out: encodeSecret(map[string][]byte{"private.pem": pem})},
				{match: readLicence, out: encodeSecret(installedData)},
				{match: readFacts, out: `{"data":{"facts.json":"{}"}}`},
				{match: getLicence, out: "secret/nullify-license\n"},
				{match: replace},
				{match: listRelease, out: "[]"},
			})
			authority := &fakeAuthority{err: tt.verifyErr, summary: LicenseSummary{ID: "lic-1", Customer: "acme", Plan: "enterprise", InstallID: "install-a",
				ExpiresAt: issueDate.AddDate(1, 0, 0), InstallPublicKey: tt.publicKey}}
			cmd := licenseInstallCommand(&settings{kubeContext: "fixture", namespace: "nullify", release: "nullify", opts: Options{License: authority}})
			var stdout, stderr bytes.Buffer
			cmd.SetOut(&stdout)
			cmd.SetErr(&stderr)
			cmd.SetArgs(append([]string{file, "--apply"}, args...))

			err = cmd.ExecuteContext(t.Context())

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantCalls, loggedCalls(t, calls))
			require.Equal(t, tt.wantOutput, stdout.String())
			if errors.Is(tt.wantErr, ErrLicenseInvalid) {
				require.Empty(t, authority.requests)
				return
			}
			require.Len(t, authority.requests, 1)
			wantList := []byte(nil)
			if tt.wantList != "" {
				wantList = []byte(tt.wantList)
			}
			require.Equal(t, LicenseRequest{License: bundle.License, Revocations: wantList, InstallID: "install-a", Admit: true}, authority.requests[0])
			if tt.wantCredential != "" {
				written, err := os.ReadFile(filepath.Join(os.Getenv("FAKE_DIR"), "stdin.last"))
				require.NoError(t, err)
				var manifest struct {
					Data map[string][]byte `json:"data"`
				}
				require.NoError(t, json.Unmarshal(written, &manifest))
				got, err := parseLicenseBundle(manifest.Data[licenseSecretKey])
				require.NoError(t, err)
				require.Equal(t, tt.wantCredential, got.Credential)
				require.JSONEq(t, string(bundle.License), string(got.License))
				require.Equal(t, tt.wantList, string(manifest.Data[revocationsSecretKey]))
			}
		})
	}
}

func TestLicenseInstallWritesAtTheReadVersion(t *testing.T) {
	installPublic, installPrivate, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	pem, err := encodePrivateKeyPEM(installPrivate)
	require.NoError(t, err)
	claims := LicenseClaims{ID: "lic-1", Customer: "acme", InstallID: "install-a", Plan: "enterprise"}
	installed := LicenseBundle{License: licenseDocument(t, claims), Credential: "installed-credential"}
	installedRaw, err := installed.encode()
	require.NoError(t, err)
	generated, err := json.Marshal(map[string]any{"data": encodeData(map[string][]byte{"install-id": []byte("install-a"), usageSigningKeyName: pem})})
	require.NoError(t, err)
	licence, err := json.Marshal(map[string]any{"metadata": map[string]any{"resourceVersion": "41"}, "data": encodeData(map[string][]byte{licenseSecretKey: installedRaw})})
	require.NoError(t, err)

	const get = "kubectl --context fixture --namespace nullify get secret "
	tests := []struct {
		name         string
		replaceExit  int
		replaceError string
		wantErr      error
	}{
		{name: "the replace names the version that the command read"},
		{name: "a licence that the sync wrote after the read stops the replace", replaceExit: 1,
			replaceError: `Operation cannot be fulfilled on secrets "nullify-license": the object has been modified`, wantErr: ErrCommand},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file, _ := licenseBundleFile(t, claims, "new-credential")
			fakeTools(t, []response{
				{match: get + "nullify-generated -o json", out: string(generated)},
				{match: get + "nullify-license --ignore-not-found -o json", out: string(licence)},
				{match: "kubectl*get configmap nullify-operator*", out: `{"data":{"facts.json":"{}"}}`},
				{match: get + "nullify-license --ignore-not-found -o name", out: "secret/nullify-license\n"},
				{match: "kubectl*replace -f -", exit: tt.replaceExit, stderr: tt.replaceError},
				{match: "helm*list*", out: "[]"},
			})
			authority := &fakeAuthority{summary: LicenseSummary{ID: "lic-1", Customer: "acme", Plan: "enterprise", InstallID: "install-a",
				ExpiresAt: time.Date(2027, 12, 1, 0, 0, 0, 0, time.UTC), InstallPublicKey: encodePublicKey(installPublic)}}
			cmd := licenseInstallCommand(&settings{kubeContext: "fixture", namespace: "nullify", release: "nullify", opts: Options{License: authority}})
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			cmd.SetArgs([]string{file, "--apply"})

			err := cmd.ExecuteContext(t.Context())

			require.ErrorIs(t, err, tt.wantErr)
			written, readErr := os.ReadFile(filepath.Join(os.Getenv("FAKE_DIR"), "stdin.last"))
			require.NoError(t, readErr)
			var manifest struct {
				Metadata struct {
					ResourceVersion string `json:"resourceVersion"`
				} `json:"metadata"`
			}
			require.NoError(t, json.Unmarshal(written, &manifest))
			require.Equal(t, "41", manifest.Metadata.ResourceVersion)
		})
	}
}

func TestLicenseInstallBeforeTheFirstInstall(t *testing.T) {
	installPublic, installPrivate, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	otherPublic, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	pem, err := encodePrivateKeyPEM(installPrivate)
	require.NoError(t, err)
	generated, err := json.Marshal(map[string]any{"data": encodeData(map[string][]byte{"install-id": []byte("install-a"), usageSigningKeyName: pem})})
	require.NoError(t, err)

	const get = "kubectl --context fixture --namespace nullify get secret "
	const getGenerated = get + "nullify-generated -o json"
	const getLicence = get + "nullify-license --ignore-not-found -o name"
	const readLicence = get + "nullify-license --ignore-not-found -o json"
	const readFacts = "kubectl --context fixture --namespace nullify get configmap nullify-operator --ignore-not-found --output=json"
	const create = "kubectl --context fixture --namespace nullify create -f -"
	const listRelease = "helm --kube-context fixture --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json"
	tests := []struct {
		name       string
		claims     LicenseClaims
		wantCalls  []string
		wantOutput string
		wantErr    error
	}{
		{name: "a licence of this install is written",
			claims:    LicenseClaims{ID: "lic-1", Customer: "acme", InstallID: "install-a", InstallPublicKey: encodePublicKey(installPublic), Plan: "enterprise", ExpiresAt: time.Date(2027, 1, 14, 0, 0, 0, 0, time.UTC)},
			wantCalls: []string{listRelease, getGenerated, readLicence, readFacts, getGenerated, getLicence, create},
			wantOutput: "wrote licence lic-1 (customer acme, plan enterprise, expires 2027-01-14) to Secret nullify-license\n" +
				"the release is not installed yet: install id and install key match; the release checks the licence signature when it starts\n"},
		{name: "a licence of another install is refused",
			claims:    LicenseClaims{ID: "lic-1", Customer: "acme", InstallID: "install-b", Plan: "enterprise"},
			wantCalls: []string{listRelease, getGenerated, readLicence, readFacts}, wantErr: ErrLicenseWrongInstall},
		{name: "a licence of another install key is refused",
			claims:    LicenseClaims{ID: "lic-1", Customer: "acme", InstallID: "install-a", InstallPublicKey: encodePublicKey(otherPublic), Plan: "enterprise"},
			wantCalls: []string{listRelease, getGenerated, readLicence, readFacts, getGenerated}, wantErr: ErrLicenseInstallKey},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file, _ := licenseBundleFile(t, tt.claims, "credential")
			calls := fakeTools(t, []response{
				{match: getGenerated, out: string(generated)},
				{match: readLicence},
				{match: readFacts},
				{match: getLicence},
				{match: create},
				{match: listRelease, out: "[]"},
			})
			authority := &fakeAuthority{err: fmt.Errorf("%w: no api Deployment nullify-api", ErrReleaseMissing)}
			cmd := licenseInstallCommand(&settings{kubeContext: "fixture", namespace: "nullify", release: "nullify", opts: Options{License: authority}})
			var stdout bytes.Buffer
			cmd.SetOut(&stdout)
			cmd.SetErr(new(bytes.Buffer))
			cmd.SetArgs([]string{file, "--apply"})

			err := cmd.ExecuteContext(t.Context())

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantCalls, loggedCalls(t, calls))
			require.Equal(t, tt.wantOutput, stdout.String())
		})
	}
}

// generatedSecretJSON is the generated Secret of an install with install id.
func generatedSecretJSON(installID string) string {
	return `{"data":{"install-id":"` + base64.StdEncoding.EncodeToString([]byte(installID)) + `"}}`
}

func licensedSecretJSON(t *testing.T, claims LicenseClaims) string {
	t.Helper()
	raw, err := LicenseBundle{License: licenseDocument(t, claims), Credential: "installed"}.encode()
	require.NoError(t, err)
	return `{"data":{"` + licenseSecretKey + `":"` + base64.StdEncoding.EncodeToString(raw) + `"}}`
}

func TestLicenseInstallWithoutApplyChangesNothing(t *testing.T) {
	calls := fakeTools(t, []response{{match: "helm*list*", out: "[]"}, {match: "kubectl*get secret nullify-generated*", out: generatedSecretJSON("install-a")}})
	file, _ := licenseBundleFile(t, LicenseClaims{ID: "lic-1", Customer: "acme", InstallID: "install-a", Plan: "enterprise"}, "credential")
	authority := &fakeAuthority{}
	cmd := licenseInstallCommand(&settings{kubeContext: "fixture", namespace: "nullify", release: "nullify", opts: Options{License: authority}})
	var stdout bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetErr(new(bytes.Buffer))
	cmd.SetArgs([]string{file})

	require.NoError(t, cmd.ExecuteContext(t.Context()))
	require.Contains(t, stdout.String(), "dry run: would verify licence lic-1")
	require.Contains(t, stdout.String(), "Secret nullify-license in namespace nullify")
	require.Equal(t, []string{
		"helm --kube-context fixture --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
		"kubectl --context fixture --namespace nullify get secret nullify-generated --ignore-not-found -o json",
		"kubectl --context fixture --namespace nullify get secret nullify-license --ignore-not-found -o json",
		"kubectl --context fixture --namespace nullify get configmap nullify-operator --ignore-not-found --output=json",
	}, loggedCalls(t, calls), "the preview only reads")
	require.Empty(t, authority.requests)
}

func TestLicenseInstallPreviewRefusesWhatTheInstallRefuses(t *testing.T) {
	now := time.Now()
	tests := []struct {
		name      string
		claims    LicenseClaims
		responses []response
		want      error
		message   string
	}{
		{name: "a cluster without an install id",
			claims:  LicenseClaims{ID: "lic-1", InstallID: "install-a"},
			want:    ErrLicenseWrongInstall,
			message: "this cluster has no install id yet (Secret nullify-generated). Nothing changed. Run nullify selfhosted license request"},
		{name: "a licence for another install",
			claims:    LicenseClaims{ID: "lic-1", InstallID: "install-a"},
			responses: []response{{match: "kubectl*get secret nullify-generated*", out: generatedSecretJSON("install-b")}},
			want:      ErrLicenseWrongInstall,
			message:   "this cluster is install install-b"},
		{name: "a licence older than the installed one",
			claims: LicenseClaims{ID: "lic-1", InstallID: "install-a", Serial: 1, IssuedAt: now.Add(-48 * time.Hour)},
			responses: []response{
				{match: "kubectl*get secret nullify-generated*", out: generatedSecretJSON("install-a")},
				{match: "kubectl*get secret nullify-license*",
					out: licensedSecretJSON(t, LicenseClaims{ID: "lic-2", Serial: 2, IssuedAt: now.Add(-time.Hour)})}},
			want:    ErrLicenseInvalid,
			message: "is older than the installed licence lic-2"},
		{name: "a licence whose grace period ended",
			claims:    LicenseClaims{ID: "lic-1", InstallID: "install-a", ExpiresAt: now.Add(-48 * time.Hour), GraceDays: 1},
			responses: []response{{match: "kubectl*get secret nullify-generated*", out: generatedSecretJSON("install-a")}},
			want:      ErrLicenseInvalid,
			message:   "its grace period ended"},
		{name: "an expired licence with no grace period",
			claims:    LicenseClaims{ID: "lic-1", InstallID: "install-a", ExpiresAt: now.Add(-48 * time.Hour), GraceDays: 0},
			responses: []response{{match: "kubectl*get secret nullify-generated*", out: generatedSecretJSON("install-a")}},
			want:      ErrLicenseInvalid,
			message:   "expired on"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, append(tt.responses, response{match: "helm*list*", out: "[]"}))
			file, _ := licenseBundleFile(t, tt.claims, "credential")
			cmd := licenseInstallCommand(&settings{kubeContext: "fixture", namespace: "nullify", release: "nullify", opts: Options{License: &fakeAuthority{}}})
			cmd.SetOut(new(bytes.Buffer))
			cmd.SetErr(new(bytes.Buffer))
			cmd.SetArgs([]string{file})

			err := cmd.ExecuteContext(t.Context())

			require.ErrorIs(t, err, tt.want)
			require.ErrorContains(t, err, tt.message)
			if tt.claims.GraceDays == 0 && !tt.claims.ExpiresAt.IsZero() {
				require.NotContains(t, err.Error(), "grace period ended")
			}
			for _, call := range loggedCalls(t, calls) {
				require.Regexp(t, " --namespace nullify (get|list) ", call, "the preview only reads")
			}
		})
	}
}

func TestLicenseInstallRefusesADownloadLicence(t *testing.T) {
	file, _ := licenseBundleFile(t, LicenseClaims{ID: "lic-download", Customer: "acme"}, "credential")
	bundle, err := readLicenseBundle(file)
	require.NoError(t, err)
	k := &kube{context: "fixture", namespace: "nullify", release: "nullify", stdout: new(bytes.Buffer), stderr: new(bytes.Buffer),
		opts: Options{License: &fakeAuthority{err: ErrReleaseMissing}}}

	for name, install := range map[string]func() error{
		"preview": func() error { return checkLicenseInstall(t.Context(), k, licenseInstallOptions{}, bundle, time.Now()) },
		"apply": func() error {
			return installLicense(t.Context(), k, licenseInstallOptions{}.withDefaults(defaultReleaseSecrets(k)), bundle)
		},
	} {
		t.Run(name, func(t *testing.T) {
			calls := fakeTools(t, nil)

			err := install()

			require.ErrorIs(t, err, ErrLicenseWrongInstall)
			require.ErrorContains(t, err, "lic-download is a download licence")
			require.ErrorContains(t, err, "nullify selfhosted license request --kube-context fixture --namespace nullify --release nullify")
			require.ErrorContains(t, err, "--apply")
			require.Empty(t, loggedCalls(t, calls))
		})
	}
}

func TestPullSecretBootstrapsReleaseNamespace(t *testing.T) {
	tests := []struct {
		name        string
		release     string
		jobs        string
		jobsNS      string
		status      int
		registry    string
		dockerAuth  string
		newer       string
		wantErr     error
		wantCalls   []string
		wantWritten string
		wantNotice  string
	}{
		{
			name:   "first install creates release namespace and writes its credential",
			status: http.StatusOK,
			wantCalls: []string{
				"kubectl get namespace nullify --ignore-not-found -o name",
				"kubectl --namespace nullify apply -f -",
				"kubectl --namespace nullify get secret fixture-registry --ignore-not-found -o name",
				"kubectl --namespace nullify create -f -",
				"kubectl get namespace nullify-jobs --ignore-not-found -o name",
			},
			wantWritten: "wrote nullify/fixture-registry",
		},
		{
			name:    "renew in existing release and job namespaces",
			release: "namespace/nullify",
			jobs:    "namespace/nullify-jobs",
			status:  http.StatusOK,
			wantCalls: []string{
				"kubectl get namespace nullify --ignore-not-found -o name",
				"kubectl --namespace nullify get secret fixture-registry --ignore-not-found -o name",
				"kubectl --namespace nullify create -f -",
				"kubectl get namespace nullify-jobs --ignore-not-found -o name",
				"kubectl --namespace nullify-jobs get secret fixture-registry --ignore-not-found -o name",
				"kubectl --namespace nullify-jobs create -f -",
			},
			wantWritten: "wrote nullify-jobs/fixture-registry",
		},
		{
			name:    "shared namespace writes one credential",
			release: "namespace/nullify",
			jobsNS:  "nullify",
			status:  http.StatusOK,
			wantCalls: []string{
				"kubectl get namespace nullify --ignore-not-found -o name",
				"kubectl --namespace nullify get secret fixture-registry --ignore-not-found -o name",
				"kubectl --namespace nullify create -f -",
			},
			wantWritten: "wrote nullify/fixture-registry",
		},
		{
			name:      "rejected licence leaves namespace absent",
			status:    http.StatusForbidden,
			wantErr:   registrycred.ErrRefused,
			wantCalls: []string{"kubectl get namespace nullify --ignore-not-found -o name"},
		},
		{
			name:       "malformed receipt leaves the existing secret untouched",
			release:    "namespace/nullify",
			status:     http.StatusOK,
			dockerAuth: `null`,
			wantErr:    registrycred.ErrTokenService,
			wantCalls:  []string{"kubectl get namespace nullify --ignore-not-found -o name"},
		},
		{
			name:      "wrong registry leaves the existing secret untouched",
			release:   "namespace/nullify",
			status:    http.StatusOK,
			registry:  "other.example.test",
			wantErr:   registrycred.ErrTokenService,
			wantCalls: []string{"kubectl get namespace nullify --ignore-not-found -o name"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, []response{
				{match: "kubectl get namespace nullify --ignore-not-found -o name", out: tt.release},
				{match: "kubectl get namespace nullify-jobs --ignore-not-found -o name", out: tt.jobs},
			})
			now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
			var sent []byte
			var authorization string
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != registrycred.TokenPath {
					t.Error("unexpected registry credential request")
				}
				sent, authorization = readAll(r.Body), r.Header.Get("Authorization")
				w.WriteHeader(tt.status)
				auth := firstNonEmpty(tt.dockerAuth, `{"auth":"QVdTOnRva2Vu"}`)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"registry":           "registry.example.test",
					"expires_at":         now.Add(time.Hour),
					"docker_config_json": `{"auths":{"registry.example.test":` + auth + `}}`,
					"newer_license_id":   tt.newer,
				})
			}))
			defer server.Close()
			client := registrycred.Client{HTTP: server.Client(), BaseURL: server.URL, ExpectedRegistry: tt.registry, Now: func() time.Time { return now }}
			file, bundle := licenseBundleFile(t, LicenseClaims{ID: "lic-1"}, "credential-canary")
			var stdout, stderr bytes.Buffer
			k := &kube{namespace: "nullify", release: "fixture", stdout: &stdout, stderr: &stderr}

			err := writePullSecret(t.Context(), k, pullSecretOptions{apply: true, licenseFile: file, jobsNamespace: tt.jobsNS}, client)
			require.ErrorIs(t, err, tt.wantErr)
			require.JSONEq(t, `{"license":`+string(bundle.License)+`}`, string(sent), "only the signed licence goes to the token service")
			require.NotContains(t, string(sent), "credential-canary")
			require.Equal(t, "Bearer credential-canary", authorization, "the credential goes only in the bearer header")
			require.Equal(t, tt.wantCalls, loggedCalls(t, calls))
			require.Contains(t, stdout.String(), tt.wantWritten)
			require.NotContains(t, stdout.String()+stderr.String(), "docker_config_json")
			if tt.wantNotice != "" {
				require.Contains(t, stderr.String(), tt.wantNotice)
			} else {
				require.NotContains(t, stderr.String(), "newer licence")
			}
		})
	}
}

func TestPullSecretPreviewGetsNoCredentialAndWritesNothing(t *testing.T) {
	calls := fakeTools(t, []response{{match: "kubectl get namespace nullify-jobs --ignore-not-found -o name", out: ""}})
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("a preview calls the token service")
	}))
	defer server.Close()
	client := registrycred.Client{HTTP: server.Client(), BaseURL: server.URL}
	file, _ := licenseBundleFile(t, LicenseClaims{ID: "lic-1"}, "credential-canary")
	var stdout bytes.Buffer
	k := &kube{namespace: "nullify", release: "fixture", stdout: &stdout, stderr: &bytes.Buffer{}}

	require.NoError(t, writePullSecret(t.Context(), k, pullSecretOptions{licenseFile: file}, client))

	require.Equal(t, []string{
		"kubectl get namespace nullify --ignore-not-found -o name",
		"kubectl get namespace nullify-jobs --ignore-not-found -o name",
	}, loggedCalls(t, calls))
	require.Contains(t, stdout.String(), "dry run: would create namespace nullify\n")
	require.Contains(t, stdout.String(), "dry run: would write image pull Secret nullify/fixture-registry\n")
	require.Contains(t, stdout.String(), "Run the same command with --apply")
	require.NotContains(t, stdout.String(), "credential-canary")
}

// readAll returns the bytes of r, or nil when r fails.
func readAll(r io.Reader) []byte {
	b, _ := io.ReadAll(r)
	return b
}

// TestRenewedLicenseData checks the Secret data that a renewal writes from
// every path (license install, setup, install --license and the doctor fix):
// a renewal file without a credential keeps the installed credential and
// revocation list, and an older licence or one whose grace period ended is
// refused before anything is written.
func TestRenewedLicenseData(t *testing.T) {
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	claims := func(id string, serial int64, issued time.Time, expires time.Time) LicenseClaims {
		return LicenseClaims{ID: id, Customer: "acme", InstallID: "install-1", Serial: serial, IssuedAt: issued, ExpiresAt: expires, GraceDays: 14}
	}
	_, current := licenseBundleFile(t, claims("lic-1", 2, now.AddDate(0, -6, 0), now.AddDate(0, 1, 0)), testCredential)
	installedLicense, err := current.encode()
	require.NoError(t, err)
	installed := map[string][]byte{licenseSecretKey: installedLicense, revocationsSecretKey: []byte(`{"revoked":[]}`)}

	tests := []struct {
		name           string
		claims         LicenseClaims
		credential     string
		wantCredential string
		wantErr        string
	}{
		{name: "a renewal without a credential keeps the installed one", claims: claims("lic-2", 3, now, now.AddDate(1, 0, 0)), wantCredential: testCredential},
		{name: "a renewal with a credential uses its own", claims: claims("lic-2", 3, now, now.AddDate(1, 0, 0)), credential: "new-credential", wantCredential: "new-credential"},
		{name: "a lower serial is refused", claims: claims("lic-0", 1, now, now.AddDate(1, 0, 0)), wantErr: "older than the installed licence lic-1"},
		{name: "the same serial issued earlier is refused", claims: claims("lic-0", 2, now.AddDate(-1, 0, 0), now.AddDate(1, 0, 0)), wantErr: "older than the installed licence lic-1"},
		{name: "a licence past its grace period is refused", claims: claims("lic-2", 3, now.AddDate(-1, 0, 0), now.AddDate(0, 0, -15)), wantErr: "grace period ended"},
		{name: "an expired licence without grace omits grace period wording", claims: LicenseClaims{ID: "lic-2", Customer: "acme", InstallID: "install-1", Serial: 3, IssuedAt: now.AddDate(-1, 0, 0), ExpiresAt: now.AddDate(0, 0, -2), GraceDays: 0}, wantErr: "expired on 2026-12-14. Nothing changed"},
		{name: "a licence in its grace period is written", claims: claims("lic-2", 3, now.AddDate(-1, 0, 0), now.AddDate(0, 0, -1)), wantCredential: testCredential},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, bundle := licenseBundleFile(t, tt.claims, tt.credential)

			data, err := renewedLicenseData(bundle, installed, false, now)

			if tt.wantErr != "" {
				require.ErrorIs(t, err, ErrLicenseInvalid)
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			written, err := parseLicenseBundle(data[licenseSecretKey])
			require.NoError(t, err)
			require.Equal(t, tt.wantCredential, written.Credential)
			require.Equal(t, installed[revocationsSecretKey], data[revocationsSecretKey])
		})
	}
}
