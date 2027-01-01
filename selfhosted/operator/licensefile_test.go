package operator

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestParseLicenseBundle(t *testing.T) {
	doc := licenseDocument(t, LicenseClaims{ID: "lic-1", Customer: "acme", Region: "eu", Connectivity: "connected"})
	bundle, err := json.Marshal(map[string]any{"license": json.RawMessage(doc), "credential": "secret-token"})
	require.NoError(t, err)

	got, err := parseLicenseBundle(bundle)
	require.NoError(t, err)
	require.Equal(t, "secret-token", got.Credential)
	require.JSONEq(t, string(doc), string(got.License))
	claims, err := got.claims()
	require.NoError(t, err)
	require.Equal(t, "lic-1", claims.ID)
	require.Equal(t, "eu", claims.Region)

	bare, err := parseLicenseBundle(doc)
	require.NoError(t, err)
	require.Empty(t, bare.Credential)
	require.JSONEq(t, string(doc), string(bare.License))

	signed, err := signedLicenseOf(bundle)
	require.NoError(t, err)
	require.JSONEq(t, string(doc), string(signed))

	for _, bad := range []string{`not json`, `{"license":{"format":"f"}}`, `{"license":` + string(doc) + `,"credential":" padded "}`} {
		_, err := parseLicenseBundle([]byte(bad))
		require.ErrorIs(t, err, ErrLicenseInvalid, bad)
	}
}

func TestLicenseSettings(t *testing.T) {
	for _, tt := range []struct {
		name   string
		claims LicenseClaims
		want   map[string]any
	}{
		{name: "air-gapped", claims: LicenseClaims{Connectivity: "airgapped", BillingModes: []string{"local", "offline"}},
			want: map[string]any{"billing": map[string]any{"mode": "offline"}}},
		{name: "connected with the gateway", claims: LicenseClaims{Connectivity: "connected", BillingModes: []string{"remote"}, CloudURL: "https://billing.example.com", AISource: aiSourceGateway},
			want: map[string]any{"billing": map[string]any{"mode": "remote", "cloud": map[string]any{"url": "https://billing.example.com"}}, "ai": map[string]any{"mode": "nullifyGateway"}}},
		{name: "region sets the region and leaves the URL empty", claims: LicenseClaims{Region: "eu"},
			want: map[string]any{"billing": map[string]any{"cloud": map[string]any{"region": "eu", "url": ""}}}},
		{name: "the deployment region takes precedence", claims: LicenseClaims{Region: "au", Deployment: &LicenseDeployment{Region: "eu"}},
			want: map[string]any{"billing": map[string]any{"cloud": map[string]any{"region": "eu", "url": ""}}}},
		{name: "licence v4 profile", claims: LicenseClaims{Region: "us", Deployment: &LicenseDeployment{Connectivity: "airgapped"}},
			want: map[string]any{"billing": map[string]any{"mode": "offline", "cloud": map[string]any{"region": "us", "url": ""}}}},
		{name: "a test stack URL clears the region", claims: LicenseClaims{Region: "au", Deployment: &LicenseDeployment{Connectivity: "connected", Region: "au",
			ServiceURLs: &struct {
				Billing      string `json:"billing,omitempty"`
				Distribution string `json:"distribution,omitempty"`
				AIGateway    string `json:"ai_gateway,omitempty"`
			}{Billing: "https://billing.test.example"}, StaffTestStack: true}},
			want: map[string]any{"billing": map[string]any{"cloud": map[string]any{"region": "", "url": "https://billing.test.example"}}}},
		{name: "legacy cloud URL is the AU region", claims: LicenseClaims{CloudURL: "https://billing.nullify.ai"},
			want: map[string]any{"billing": map[string]any{"cloud": map[string]any{"region": "au", "url": ""}}}},
		{name: "own keys with no mode leave the choice to the install", claims: LicenseClaims{AISource: aiSourceBYOK},
			want: map[string]any{}},
		{name: "own keys with both modes leave the choice to the install", claims: LicenseClaims{AISource: aiSourceBYOK, AIModes: []string{"byo", "customerGateway"}},
			want: map[string]any{}},
		{name: "own keys with an explicit provider mode", claims: LicenseClaims{AISource: aiSourceBYOK, AIModes: []string{"byo"}},
			want: map[string]any{"ai": map[string]any{"mode": "byo"}}},
		{name: "one AI mode", claims: LicenseClaims{AIModes: []string{"customerGateway"}},
			want: map[string]any{"ai": map[string]any{"mode": "customerGateway"}}},
		{name: "the gateway without local credits needs remote billing", claims: LicenseClaims{Deployment: &LicenseDeployment{Connectivity: "connected",
			AI: struct {
				Source        string `json:"source,omitempty"`
				GatewayRegion string `json:"gateway_region,omitempty"`
			}{Source: aiSourceGateway}}},
			want: map[string]any{"billing": map[string]any{"mode": "remote"}, "ai": map[string]any{"mode": "nullifyGateway"}}},
		{name: "the gateway with local credits leaves the billing mode to the install", claims: LicenseClaims{AISource: aiSourceGateway, LocalCredits: json.RawMessage(`{"prices":{}}`)},
			want: map[string]any{"ai": map[string]any{"mode": "nullifyGateway"}}},
		{name: "several billing modes leave the choice to the install", claims: LicenseClaims{BillingModes: []string{"local", "remote"}},
			want: map[string]any{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			settings, err := licenseSettings(tt.claims)
			require.NoError(t, err)
			require.Equal(t, tt.want, licenseValues(settings))
		})
	}
}

func TestBYOKGatewayLicenseRestrictsSetup(t *testing.T) {
	for _, connectivity := range []string{"connected", "airgapped"} {
		t.Run(connectivity, func(t *testing.T) {
			deployment := &LicenseDeployment{Connectivity: connectivity}
			deployment.AI.Source = aiSourceBYOK
			claims := LicenseClaims{Deployment: deployment, AIModes: []string{aiModeCustomerGateway}}
			settings, err := licenseSettings(claims)
			require.NoError(t, err)

			require.Equal(t, map[string]any{"mode": aiModeCustomerGateway}, licenseValues(settings)["ai"])
			require.ErrorContains(t, checkLicenseSettings(settings, nil, []string{"ai.mode=byo"}), "ai.mode")
			a := answers{licenseAIMode: licenseAIMode(claims), aiProviders: "fireworks"}
			require.ErrorContains(t, a.validateAI(), "ai.mode=customerGateway")
		})
	}
}

func TestCheckLicenseSettings(t *testing.T) {
	settings, err := licenseSettings(LicenseClaims{BillingModes: []string{"remote"}, AISource: aiSourceGateway})
	require.NoError(t, err)
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		return path
	}
	same := write("same.yaml", "billing:\n  mode: remote\nai:\n  mode: nullifyGateway\n")
	other := write("other.yaml", "billing:\n  mode: offline\ndomain: nullify.example.com\n")
	unrelated := write("unrelated.yaml", "domain: nullify.example.com\nai:\n  enabled: true\n")

	require.NoError(t, checkLicenseSettings(settings, []string{same, unrelated}, []string{"domain=x"}))
	err = checkLicenseSettings(settings, []string{other}, []string{"ai.mode=byo"})
	require.ErrorIs(t, err, ErrLicenseConflict)
	require.ErrorContains(t, err, `--set sets ai.mode to "byo"`)
	require.ErrorContains(t, err, other+` sets billing.mode to "offline"`)
}

func TestLicenseRegionConflicts(t *testing.T) {
	_, err := licenseSettings(LicenseClaims{Region: "eu", CloudURL: "https://billing.us.nullify.ai"})
	require.ErrorIs(t, err, ErrLicenseInvalid)

	settings, err := licenseSettings(LicenseClaims{Region: "eu"})
	require.NoError(t, err)
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		return path
	}
	same := write("same.yaml", "billing:\n  cloud:\n    region: eu\n    url: https://billing.eu.nullify.ai/\n")
	otherRegion := write("region.yaml", "billing:\n  cloud:\n    region: us\n")
	otherURL := write("url.yaml", "billing:\n  cloud:\n    url: https://billing.us.nullify.ai\n")

	require.NoError(t, checkLicenseSettings(settings, []string{same}, nil))
	err = checkLicenseSettings(settings, []string{otherRegion, otherURL}, []string{"billing.cloud.region=au"})
	require.ErrorIs(t, err, ErrLicenseConflict)
	require.ErrorContains(t, err, `sets billing.cloud.region to "us"`)
	require.ErrorContains(t, err, `sets billing.cloud.url to "https://billing.us.nullify.ai"`)
	require.ErrorContains(t, err, `--set sets billing.cloud.region to "au"`)
}

func TestPrepareInstallLicense(t *testing.T) {
	file, _ := licenseBundleFile(t, LicenseClaims{ID: "lic-1", Customer: "acme", Connectivity: "airgapped"}, "token")
	lic, err := readInstallLicense(file)
	require.NoError(t, err)
	dir := t.TempDir()
	values := filepath.Join(dir, "values.yaml")
	require.NoError(t, os.WriteFile(values, []byte("domain: nullify.example.com\n"), 0o600))
	var stderr bytes.Buffer
	k := &kube{namespace: "nullify", release: "acme", stdout: &bytes.Buffer{}, stderr: &stderr}
	fakeTools(t, nil)

	o := releaseOptions{values: []string{values}, license: lic}
	require.NoError(t, resolveInstallLicense(t.Context(), k, &settings{}, lic, o.values))
	cleanup, err := prepareInstallLicense(k, &o)
	require.NoError(t, err)
	require.Len(t, o.values, 2)
	raw, err := os.ReadFile(o.values[1])
	require.NoError(t, err)
	var got map[string]any
	require.NoError(t, yaml.Unmarshal(raw, &got))
	require.Equal(t, map[string]any{"billing": map[string]any{"mode": "offline"}, "license": map[string]any{"existingSecret": "acme-license"}}, got)
	require.Equal(t, "acme-license", lic.secret)
	require.Contains(t, stderr.String(), "licence lic-1 (customer acme, not verified yet) sets billing.mode=offline, license.existingSecret=acme-license")
	cleanup()
	_, err = os.Stat(o.values[1])
	require.ErrorIs(t, err, os.ErrNotExist)

	custom := filepath.Join(dir, "custom.yaml")
	require.NoError(t, os.WriteFile(custom, []byte("license:\n  existingSecret: my-licence\n"), 0o600))
	o = releaseOptions{values: []string{custom}, license: lic}
	require.NoError(t, resolveInstallLicense(t.Context(), k, &settings{}, lic, o.values))
	cleanup, err = prepareInstallLicense(k, &o)
	require.NoError(t, err)
	defer cleanup()
	require.Equal(t, "my-licence", lic.secret)

	conflict := filepath.Join(dir, "conflict.yaml")
	require.NoError(t, os.WriteFile(conflict, []byte("billing:\n  mode: local\n"), 0o600))
	o = releaseOptions{values: []string{conflict}, license: lic}
	require.NoError(t, resolveInstallLicense(t.Context(), k, &settings{}, lic, o.values))
	_, err = prepareInstallLicense(k, &o)
	require.ErrorIs(t, err, ErrLicenseConflict)
	require.Equal(t, []string{conflict}, o.values)
}

func TestInstallTakesItsAnswersAndSettingsFromTheKeptLicence(t *testing.T) {
	file := LicenseClaims{ID: "lic-1", InstallID: "install-a", BillingModes: []string{"local"}}
	newer := LicenseClaims{ID: "lic-2", InstallID: "install-a", BillingModes: []string{"remote"}}
	older := LicenseClaims{ID: "lic-0", InstallID: "install-a", BillingModes: []string{"remote"}}
	otherInstall := LicenseClaims{ID: "lic-9", InstallID: "install-b", BillingModes: []string{"remote"}}
	gatewayFile := LicenseClaims{ID: "lic-1", InstallID: "install-a", BillingModes: []string{"remote"}, AISource: aiSourceGateway}
	ownGateway := LicenseClaims{ID: "lic-2", InstallID: "install-a", BillingModes: []string{"remote"}, AIModes: []string{aiModeCustomerGateway}}
	airgappedFile := LicenseClaims{ID: "lic-1", InstallID: "install-a", Connectivity: "airgapped"}
	const kept = "The installed licence stays, and its settings apply"
	tests := []struct {
		name          string
		file          LicenseClaims
		values        string
		secret        string
		installed     string
		wantID        string
		wantMode      string
		wantAIMode    string
		wantAirgapped bool
		wantNote      string
	}{
		{name: "a missing Secret", file: file, values: "{}\n", secret: "nullify-license", installed: "",
			wantID: "lic-1", wantMode: "local", wantNote: "licence lic-1 ("},
		{name: "an empty Secret", file: file, values: "{}\n", secret: "nullify-license", installed: secretObject(t, map[string][]byte{}),
			wantID: "lic-1", wantMode: "local", wantNote: "licence lic-1 ("},
		{name: "a newer installed licence decides", file: file, values: "{}\n", secret: "nullify-license", installed: secretObject(t, licenceSecret(t, newer, "cred", true)),
			wantID: "lic-2", wantMode: "remote", wantNote: "installed in Secret nullify-license and newer than licence lic-1 of"},
		{name: "a newer installed licence without a credential decides", file: file, values: "{}\n", secret: "nullify-license", installed: secretObject(t, licenceSecret(t, newer, "", false)),
			wantID: "lic-2", wantMode: "remote", wantNote: kept},
		{name: "the file decides over an older installed licence", file: file, values: "{}\n", secret: "nullify-license", installed: secretObject(t, licenceSecret(t, older, "cred", true)),
			wantID: "lic-1", wantMode: "local", wantNote: "licence lic-1 ("},
		{name: "the file decides over a licence of another install", file: file, values: "{}\n", secret: "nullify-license", installed: secretObject(t, licenceSecret(t, otherInstall, "cred", true)),
			wantID: "lic-1", wantMode: "local", wantNote: "licence lic-1 ("},
		{name: "the Secret that the values name", file: file, values: "license:\n  existingSecret: my-licence\n", secret: "my-licence", installed: secretObject(t, licenceSecret(t, newer, "cred", true)),
			wantID: "lic-2", wantMode: "remote", wantNote: "installed in Secret my-licence"},
		{name: "a kept licence that allows only the own gateway", file: gatewayFile, values: "ai:\n  mode: customerGateway\n", secret: "nullify-license", installed: secretObject(t, licenceSecret(t, ownGateway, "cred", true)),
			wantID: "lic-2", wantMode: "remote", wantAIMode: aiModeCustomerGateway, wantNote: kept},
		{name: "a connected kept licence after an air-gapped file", file: airgappedFile, values: "{}\n", secret: "nullify-license", installed: secretObject(t, licenceSecret(t, newer, "cred", true)),
			wantID: "lic-2", wantMode: "remote", wantNote: kept},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: "kubectl*get secret " + tt.secret + " *-o json", out: tt.installed}})
			path, _ := licenseBundleFile(t, tt.file, "cred")
			lic, err := readInstallLicense(path)
			require.NoError(t, err)
			values := filepath.Join(t.TempDir(), "values.yaml")
			require.NoError(t, os.WriteFile(values, []byte(tt.values), 0o600))
			s := &settings{}
			s.g.license = path
			var stderr bytes.Buffer
			k := &kube{namespace: "nullify", release: "nullify", stdout: io.Discard, stderr: &stderr}
			o := releaseOptions{values: []string{values}, license: lic}

			require.NoError(t, resolveInstallLicense(t.Context(), k, s, lic, o.values))
			cleanup, err := prepareInstallLicense(k, &o)

			require.ErrorIs(t, err, nil)
			defer cleanup()
			raw, err := os.ReadFile(o.values[1])
			require.NoError(t, err)
			var got struct {
				Billing struct {
					Mode string `yaml:"mode"`
				} `yaml:"billing"`
			}
			require.NoError(t, yaml.Unmarshal(raw, &got))
			require.Equal(t, tt.wantMode, got.Billing.Mode)
			require.Equal(t, tt.wantID, lic.claims.ID)
			require.Equal(t, tt.wantAIMode, licenseAIMode(lic.claims))
			require.Equal(t, tt.wantAirgapped, s.installProfile().IsAirgapped())
			require.Contains(t, stderr.String(), tt.wantNote)
		})
	}
}

func TestInstallStopsWhenTheLicenceSecretCannotBeRead(t *testing.T) {
	fakeTools(t, []response{{match: "kubectl*get secret nullify-license*", exit: 1, stderr: "forbidden"}})
	path, _ := licenseBundleFile(t, LicenseClaims{ID: "lic-1", InstallID: "install-a"}, "cred")
	lic, err := readInstallLicense(path)
	require.NoError(t, err)
	k := &kube{namespace: "nullify", release: "nullify", stdout: io.Discard, stderr: io.Discard}

	err = resolveInstallLicense(t.Context(), k, &settings{}, lic, nil)

	require.ErrorIs(t, err, ErrCommand)
	require.Equal(t, "lic-1", lic.claims.ID)
}

func TestCheckLicenseVerifiesWithTheAuthority(t *testing.T) {
	doc := licenseDocument(t, LicenseClaims{ID: "lic-1", InstallID: "install-a"})
	bundle, err := LicenseBundle{License: doc, Credential: "token"}.encode()
	require.NoError(t, err)
	secret, err := json.Marshal(map[string]any{"data": encodeData(map[string][]byte{licenseSecretKey: bundle})})
	require.NoError(t, err)
	generated, err := json.Marshal(map[string]any{"data": encodeData(map[string][]byte{"install-id": []byte("install-a")})})
	require.NoError(t, err)
	fakeTools(t, []response{
		{match: "kubectl * get secret nullify-license *", out: string(secret)},
		{match: "kubectl * get secret nullify-generated *", out: string(generated)},
	})
	authority := &fakeAuthority{summary: LicenseSummary{ID: "lic-1", InstallID: "install-a", ExpiresAt: farFuture, GraceEndsAt: farFuture, Products: []string{"sast"}}}
	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}, opts: Options{License: authority}}
	values := &chartValues{facts: chartFacts{Products: []string{"sast"}, BillingMode: "offline", AIMode: "byo"}}
	r := &report{table: true}

	checkLicense(t.Context(), k, values, r)

	require.Len(t, r.results, 1)
	require.Equal(t, "license", r.results[0].check)
	require.Equal(t, statusPass, r.results[0].status)
	require.Regexp(t, `^licence lic-1 names install install-a and expires on 2999-01-01 \(\d+ days remaining\)$`, r.results[0].detail)
	require.Empty(t, r.results[0].fix)
	require.Equal(t, []LicenseRequest{{License: doc, Secret: "nullify-license", InstallID: "install-a",
		Deployment: Deployment{BillingMode: "offline", AIMode: "byo", Products: []string{"sast"}}, Admit: true}}, authority.requests)
}

// A generated Secret that cannot be read leaves the licence not checked; a generated Secret without the install
// id asks for secrets init.
func TestCheckLicenseReadsTheInstallID(t *testing.T) {
	doc := licenseDocument(t, LicenseClaims{ID: "lic-1", InstallID: "install-a"})
	bundle, err := LicenseBundle{License: doc, Credential: "token"}.encode()
	require.NoError(t, err)
	secret, err := json.Marshal(map[string]any{"data": encodeData(map[string][]byte{licenseSecretKey: bundle})})
	require.NoError(t, err)
	tests := []struct {
		name      string
		generated response
		want      checkResult
	}{
		{name: "a generated Secret that cannot be read",
			generated: response{match: "kubectl * get secret nullify-generated *", exit: 1, stderr: `Error from server (Forbidden): secrets "nullify-generated" is forbidden`},
			want:      licenseNotChecked(`read Secret nullify-generated: command failed: kubectl get secret: exit 1: Error from server (Forbidden): secrets "nullify-generated" is forbidden`)},
		{name: "a generated Secret without the install id",
			generated: response{match: "kubectl * get secret nullify-generated *", out: `{"data":{}}`},
			want:      checkResult{check: "license", status: statusWarn, detail: "the install id is not known yet, so the licence is not checked against it", fix: secretsInitFix, remedy: remedySecretsInit}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: "kubectl * get secret nullify-license *", out: string(secret)}, tt.generated})
			k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}, opts: Options{License: &fakeAuthority{}}}
			r := &report{table: true}

			checkLicense(t.Context(), k, &chartValues{}, r)

			require.Equal(t, []checkResult{tt.want}, r.results)
		})
	}
}

// TestCheckLicenseWithoutAnAnswer checks the state that a failed first install
// leaves: helm has the release, and no api Deployment can check the licence. The
// options of the release are judged only after the check answered.
func TestCheckLicenseWithoutAnAnswer(t *testing.T) {
	doc := licenseDocument(t, LicenseClaims{ID: "lic-1", InstallID: "install-a"})
	bundle, err := LicenseBundle{License: doc, Credential: "token"}.encode()
	require.NoError(t, err)
	secret, err := json.Marshal(map[string]any{"data": encodeData(map[string][]byte{licenseSecretKey: bundle})})
	require.NoError(t, err)
	tests := []struct {
		name      string
		authority *fakeAuthority
		want      map[string]string
	}{
		{name: "no api Deployment after a failed first install", authority: &fakeAuthority{err: fmt.Errorf("%w: no api Deployment nullify-api", ErrReleaseMissing)},
			want: map[string]string{"license": statusWarn}},
		{name: "a licence with a signature that does not verify", authority: &fakeAuthority{err: fmt.Errorf("%w: the signature does not verify", ErrLicenseUntrusted)},
			want: map[string]string{"license": statusFail}},
		{name: "a licence that is refused", authority: &fakeAuthority{err: fmt.Errorf("%w: revoked", ErrLicenseRefused)},
			want: map[string]string{"license": statusFail}},
		{name: "a licence without the install key and the product", authority: &fakeAuthority{summary: LicenseSummary{ID: "lic-1", InstallID: "install-a", ExpiresAt: farFuture, GraceEndsAt: farFuture}},
			want: map[string]string{"license": statusPass, "license signing": statusFail, "license products": statusWarn}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "kubectl * get secret nullify-license *", out: string(secret)},
				{match: "kubectl * get secret nullify-generated *", out: `{"data":{"install-id":"aW5zdGFsbC1h"}}`},
			})
			k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}, opts: Options{License: tt.authority}}
			values := &chartValues{facts: chartFacts{Products: []string{"sast"}, BillingMode: "remote", AIMode: "byo"}}
			r := &report{table: true}

			checkLicense(t.Context(), k, values, r)

			got := map[string]string{}
			for _, result := range r.results {
				got[result.check] = result.status
			}
			require.Equal(t, tt.want, got)
		})
	}
}

func TestCheckLicenseRefusesADownloadLicence(t *testing.T) {
	secret, err := json.Marshal(map[string]any{"data": encodeData(map[string][]byte{licenseSecretKey: licenseDocument(t, LicenseClaims{ID: "lic-1"})})})
	require.NoError(t, err)
	generated, err := json.Marshal(map[string]any{"data": encodeData(map[string][]byte{"install-id": []byte("install-a")})})
	require.NoError(t, err)
	fakeTools(t, []response{
		{match: "kubectl * get secret nullify-license *", out: string(secret)},
		{match: "kubectl * get secret nullify-generated *", out: string(generated)},
	})
	k := &kube{context: "prod", namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
	r := &report{table: true}

	checkLicense(t.Context(), k, &chartValues{}, r)

	require.Len(t, r.results, 1)
	require.Equal(t, statusFail, r.results[0].status)
	require.Contains(t, r.results[0].detail, "lic-1 is a download licence")
	require.Contains(t, r.results[0].fix, "license request --kube-context prod")
}

func TestCheckLicenseWaitsForTheRelease(t *testing.T) {
	doc := licenseDocument(t, LicenseClaims{ID: "lic-1", InstallID: "install-a"})
	secret, err := json.Marshal(map[string]any{"data": encodeData(map[string][]byte{licenseSecretKey: doc})})
	require.NoError(t, err)
	generated, err := json.Marshal(map[string]any{"data": encodeData(map[string][]byte{"install-id": []byte("install-a")})})
	require.NoError(t, err)
	fakeTools(t, []response{
		{match: "kubectl * get secret nullify-license *", out: string(secret)},
		{match: "kubectl * get secret nullify-generated *", out: string(generated)},
		{match: "helm * list *", out: "[]"},
	})
	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
	r := &report{table: true}

	checkLicense(t.Context(), k, &chartValues{}, r)

	require.Equal(t, []checkResult{{check: "license", status: statusSkip, detail: "the release checks the licence in the cluster after install; run nullify selfhosted doctor again then"}}, r.results)
}

var farFuture = time.Date(2999, 1, 1, 0, 0, 0, 0, time.UTC)

func TestLicenseAIMode(t *testing.T) {
	require.Equal(t, aiModeGateway, licenseAIMode(LicenseClaims{AISource: aiSourceGateway}))
	require.Equal(t, aiModeCustomerGateway, licenseAIMode(LicenseClaims{AIModes: []string{aiModeCustomerGateway}}))
	require.Empty(t, licenseAIMode(LicenseClaims{AIModes: []string{"byo", aiModeCustomerGateway}}))
	require.Empty(t, licenseAIMode(LicenseClaims{AISource: aiSourceBYOK}))
}

func TestInstallAndSetupPreviewsShowTheKeptLicence(t *testing.T) {
	file := LicenseClaims{ID: "lic-1", InstallID: "install-a", Customer: "acme", BillingModes: []string{"remote"}}
	newer := LicenseClaims{ID: "lic-2", InstallID: "install-a", Customer: "acme", BillingModes: []string{"remote"}}
	installArgs := []string{"install", "--kube-context", "prod", "--chart", "/chart", "--skip-preflight"}
	tests := []struct {
		name       string
		args       []string
		credential string
		wantOut    string
		wantErr    error
	}{
		{name: "install keeps a newer licence with its credential and writes nothing", args: installArgs, credential: "cred",
			wantOut: "dry run: Secret nullify-license keeps licence lic-2, no write"},
		{name: "install gives a newer licence the lost credential", args: installArgs,
			wantOut: "dry run: would write licence lic-2 to Secret nullify-license"},
		{name: "setup shows the kept licence", args: []string{"setup", "--kube-context", "prod"}, credential: "cred",
			wantOut: "Licence: lic-2 for acme", wantErr: ErrInvalidOption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			fakeTools(t, []response{
				{match: "kubectl *get namespace kube-system *", out: "uid"},
				{match: "kubectl *get nodes *", out: `{"items":[{}]}`},
				{match: "helm*list*", out: "[]"},
				{match: "kubectl*get secret nullify-license *", out: secretObject(t, licenceSecret(t, newer, tt.credential, tt.credential != ""))},
				{match: "helm*install*--dry-run*", out: plannedExternal},
			})
			path, _ := licenseBundleFile(t, file, "cred")
			values := filepath.Join(t.TempDir(), "values.yaml")
			require.NoError(t, os.WriteFile(values, []byte("{}\n"), 0o600))

			out, _, err := runSelfhosted(t, Options{}, append(tt.args, "-f", values, "--license", path)...)

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, out, tt.wantOut)
		})
	}
}
