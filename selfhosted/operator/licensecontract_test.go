package operator

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestLicenseAdmissionFallsBackForAnOlderRelease(t *testing.T) {
	const kctl = "kubectl --namespace nullify "
	calls := fakeTools(t, []response{
		{match: kctl + "get deployment nullify-api -o json", out: apiDeployment},
		{match: kctl + "get job * -o json", out: `{"status":{"conditions":[{"type":"Failed","status":"True"}]}}`, next: `{"status":{"conditions":[{"type":"Complete","status":"True"}]}}`},
		{match: kctl + "logs job/*", out: "flag provided but not defined: -admit\n", next: `nullify-result: {"id":"lic-1","installId":"install-a"}` + "\n"},
	})
	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}

	summary, err := clusterLicenseAuthority{k: k}.Verify(t.Context(), LicenseRequest{License: []byte(`{}`), Revocations: []byte(`{}`), InstallID: "install-a", Admit: true})

	require.NoError(t, err)
	require.Equal(t, "lic-1", summary.ID)
	require.False(t, summary.IntegrityChecked)
	require.Contains(t, summary.IntegrityNote, "cannot check the licence")
	require.Equal(t, 2, strings.Count(strings.Join(loggedCalls(t, calls), "\n"), "logs job/"))
}

func TestLicenseRefusalsNameTheNextStep(t *testing.T) {
	for code := range jobErrorFixes {
		t.Run(code, func(t *testing.T) {
			err := decodeJobError([]byte(`{"code":"`+code+`","message":"refused","licenseId":"lic-1"}`), ErrCommand)
			require.ErrorIs(t, err, ErrLicenseRefused)
			require.ErrorContains(t, err, "Next: ")
		})
	}
}

func TestLicenseInstallPendingUsesTheSecretsOfTheRelease(t *testing.T) {
	_, pending := licenseBundleFile(t, LicenseClaims{ID: "lic-2", Serial: 2, Customer: "acme", InstallID: "install-a", Plan: "enterprise"}, "")
	pendingRaw, err := pending.encode()
	require.NoError(t, err)
	_, installed := licenseBundleFile(t, LicenseClaims{ID: "lic-1", Serial: 1, InstallID: "install-a"}, "credential")
	installedRaw, err := installed.encode()
	require.NoError(t, err)
	secret := func(data map[string][]byte) string {
		return string(mustJSON(t, map[string]any{"data": encodeData(data)}))
	}
	fakeTools(t, []response{
		{match: "helm*list*", out: `[{"name":"nullify"}]`},
		{match: "helm*get values*", out: `{"license":{"existingSecret":"own-license"},"advanced":{"secrets":{"generatedSecret":"own-generated"}}}`},
		{match: "kubectl*get secret own-license*-o json", out: secret(map[string][]byte{licenseSecretKey: installedRaw, pendingSecretKey: pendingRaw})},
		{match: "kubectl*get secret own-generated*", out: secret(map[string][]byte{"install-id": []byte("install-a")})},
	})
	authority := &fakeAuthority{summary: LicenseSummary{ID: "lic-2"}}
	s := &settings{namespace: "nullify", release: "nullify", opts: Options{License: authority}}

	preview := licenseInstallCommand(s)
	var stdout bytes.Buffer
	preview.SetOut(&stdout)
	preview.SetErr(new(bytes.Buffer))
	preview.SetArgs([]string{"--pending"})
	require.NoError(t, preview.ExecuteContext(t.Context()))
	require.Contains(t, stdout.String(), "licence lic-2")
	require.Contains(t, stdout.String(), "Secret own-license")
	require.Empty(t, authority.requests)

	k := &kube{namespace: "nullify", release: "nullify", stdout: new(bytes.Buffer), stderr: new(bytes.Buffer), opts: s.opts}
	refs, err := readReleaseSecrets(t.Context(), k)
	require.NoError(t, err)
	require.NoError(t, installLicense(t.Context(), k, licenseInstallOptions{}.withDefaults(refs), pending))
	written, err := os.ReadFile(filepath.Join(os.Getenv("FAKE_DIR"), "stdin.last"))
	require.NoError(t, err)
	var manifest struct {
		Metadata struct {
			Name string `json:"name"`
		} `json:"metadata"`
		Data map[string][]byte `json:"data"`
	}
	require.NoError(t, json.Unmarshal(written, &manifest))
	require.Equal(t, "own-license", manifest.Metadata.Name)
	require.NotContains(t, manifest.Data, pendingSecretKey, "the install clears the pending licence")
	got, err := parseLicenseBundle(manifest.Data[licenseSecretKey])
	require.NoError(t, err)
	require.Equal(t, "credential", got.Credential)

	authority.summary.ID = "lic-other"
	require.ErrorIs(t, installLicense(t.Context(), k, licenseInstallOptions{}.withDefaults(refs), pending), ErrLicenseInvalid)
}

// TestLicenseInstallPendingKeepsThePendingLicence holds the release with another
// operation: a repeat needs the pending licence.
func TestLicenseInstallPendingKeepsThePendingLicence(t *testing.T) {
	_, pending := licenseBundleFile(t, LicenseClaims{ID: "lic-2", Serial: 2, Customer: "acme", InstallID: "install-a", Plan: "enterprise"}, "")
	raw, err := pending.encode()
	require.NoError(t, err)
	calls := fakeTools(t, []response{
		{match: "kubectl*get lease*", out: leaseJSON(t, "other@laptop/run-0", time.Now())},
		{match: "helm*list*", out: installed},
		{match: "helm*get values*", out: `{"license":{"existingSecret":"nullify-license"}}`},
		{match: "kubectl*get secret nullify-license*", out: string(mustJSON(t, map[string]any{"data": encodeData(map[string][]byte{pendingSecretKey: raw})}))},
	})
	cmd := licenseInstallCommand(&settings{namespace: "nullify", release: "nullify", opts: Options{License: &fakeAuthority{summary: LicenseSummary{ID: "lic-2"}}}})
	cmd.SetOut(new(bytes.Buffer))
	cmd.SetErr(new(bytes.Buffer))
	cmd.SetArgs([]string{"--pending", "--apply"})

	err = cmd.ExecuteContext(t.Context())

	require.ErrorIs(t, err, ErrMaintenanceLocked)
	require.ErrorContains(t, err, "Nothing changed")
	requireNoWrites(t, strings.Join(loggedCalls(t, calls), "\n"))
}

func TestStatusShowsTheLicenceSyncAndTheReportDeadline(t *testing.T) {
	soon := time.Now().Add(time.Hour)
	state := InstallState{
		LicenseSync: &InstallLicenseSync{Enabled: true, Result: "settings_changed", PendingLicenseID: "lic-2", Next: "nullify selfhosted license install --pending --apply"},
		UsageReport: InstallUsageReport{OverdueAt: &soon},
	}
	var out bytes.Buffer
	require.NoError(t, printInstallState(&out, &state))
	require.Contains(t, out.String(), "settings changed, newer licence lic-2 is not installed")
	require.Contains(t, out.String(), "next: nullify selfhosted license install --pending --apply")
	require.Contains(t, out.String(), "WARNING: the licence stops new AI work at")

	out.Reset()
	later := time.Now().AddDate(0, 0, 20)
	require.NoError(t, printInstallState(&out, &InstallState{UsageReport: InstallUsageReport{OverdueAt: &later}}))
	require.NotContains(t, out.String(), "Licence sync")
	require.NotContains(t, out.String(), "WARNING")

	out.Reset()
	require.NoError(t, printInstallState(&out, &InstallState{LicenseSync: &InstallLicenseSync{}, Modes: InstallModes{Billing: "local"}}))
	require.Contains(t, out.String(), "Licence sync: off. This install does not receive a renewal from Nullify")

	out.Reset()
	require.NoError(t, printInstallState(&out, &InstallState{LicenseSync: &InstallLicenseSync{}, Modes: InstallModes{Billing: "offline"}}))
	require.Contains(t, out.String(), "Licence sync: off. This install does not receive a renewal from Nullify")

	out.Reset()
	require.NoError(t, printInstallState(&out, &InstallState{Modes: InstallModes{Billing: "offline"}}))
	require.Contains(t, out.String(), "Licence sync: off. This install does not receive a renewal from Nullify")
}
