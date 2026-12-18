package operator

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestDoctorLicenseFixWritesTheSecretOfTheReleaseInLicenceOrder checks that
// doctor --fix --license writes to the licence Secret that the release reads
// (license.existingSecret), and that it orders licences as the install does:
// by serial and issue time, not by expiry. A renewal that changes only limits
// keeps the expiry date.
func TestDoctorLicenseFixWritesTheSecretOfTheReleaseInLicenceOrder(t *testing.T) {
	issued := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	expires := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	installedClaims := LicenseClaims{ID: "lic-1", Serial: 1, IssuedAt: issued, ExpiresAt: expires}
	installedFile := writeLicenseFile(t, installedClaims)
	installedRaw, err := os.ReadFile(installedFile)
	require.NoError(t, err)
	secret := mustJSON(t, map[string]any{"data": map[string]string{licenseSecretKey: base64.StdEncoding.EncodeToString(installedRaw)}})

	tests := []struct {
		name    string
		claims  LicenseClaims
		wantFix bool
	}{
		{name: "a renewal of the limits with the same expiry", claims: LicenseClaims{ID: "lic-2", Serial: 2, IssuedAt: issued.AddDate(0, 3, 0), ExpiresAt: expires}, wantFix: true},
		{name: "an older licence with a later expiry", claims: LicenseClaims{ID: "lic-0", Serial: 0, IssuedAt: issued.AddDate(-1, 0, 0), ExpiresAt: expires.AddDate(1, 0, 0)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "helm*get values*", out: `{"license":{"existingSecret":"own-license"}}`},
				{match: "kubectl*get secret own-license*", out: string(secret)},
			})
			s := &settings{}
			s.g.license = writeLicenseFile(t, tt.claims)

			fix, _ := s.licenseFix(t.Context(), testKube())

			if !tt.wantFix {
				require.Nil(t, fix)
				return
			}
			require.NotNil(t, fix)
			require.Contains(t, fix.Detail, "renew: write")
			require.Contains(t, fix.Detail, "to Secret own-license")
		})
	}
}

func TestDoctorLicenseFixChecksTheSettingsOfTheKeptLicence(t *testing.T) {
	older := LicenseClaims{ID: "lic-1", Serial: 1, InstallID: "install-a", BillingModes: []string{"local"}}
	newer := LicenseClaims{ID: "lic-2", Serial: 2, InstallID: "install-a", BillingModes: []string{"remote"}}
	tests := []struct {
		name        string
		installed   map[string][]byte
		secretExit  int
		file        LicenseClaims
		wantSafe    bool
		wantDetail  string
		wantCommand string
	}{
		{name: "a file that gives back the credential of a newer licence keeps its settings", installed: licenceSecret(t, newer, "", false), file: older, wantSafe: true,
			wantCommand: "license install"},
		{name: "a licence Secret that cannot be read stops the fix", secretExit: 1, file: older,
			wantDetail: "Secret nullify-license cannot be read", wantCommand: "--namespace nullify get secret nullify-license"},
		{name: "a newer file that changes the billing mode upgrades the release", installed: licenceSecret(t, LicenseClaims{ID: "lic-0", InstallID: "install-a", BillingModes: []string{"remote"}}, "cred", true),
			file: LicenseClaims{ID: "lic-3", Serial: 3, InstallID: "install-a", BillingModes: []string{"local"}}, wantDetail: "The licence changes", wantCommand: "license install"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "helm*get values*", out: `{"billing":{"mode":"remote"}}`},
				{match: "kubectl*get secret nullify-license*", out: secretObject(t, tt.installed), exit: tt.secretExit, stderr: "forbidden"},
			})
			s := &settings{}
			s.g.license, _ = licenseBundleFile(t, tt.file, "cred")

			fix, _ := s.licenseFix(t.Context(), testKube())

			require.NotNil(t, fix)
			require.Equal(t, tt.wantSafe, fix.Safe, fix.Detail)
			require.Contains(t, fix.Detail, tt.wantDetail)
			require.Contains(t, fix.Command, tt.wantCommand)
		})
	}
}

func TestDoctorLicenseFixNeedsTheValuesOfTheRelease(t *testing.T) {
	first := secretObject(t, licenceSecret(t, LicenseClaims{ID: "lic-1", Serial: 1, InstallID: "install-a"}, "cred", true))
	newerInvalid := secretObject(t, licenceSecret(t, LicenseClaims{ID: "lic-3", Serial: 3, InstallID: "install-a", Region: "nowhere-1"}, "", false))
	renewal := LicenseClaims{ID: "lic-2", Serial: 2, InstallID: "install-a", BillingModes: []string{"remote"}}
	tests := []struct {
		name        string
		values      response
		releases    response
		installed   string
		file        LicenseClaims
		wantSafe    bool
		wantDetail  string
		wantCommand string
		wantFile    bool
		wantRun     bool
	}{
		{name: "values that cannot be read stop the fix of an installed release", file: renewal, installed: first,
			values:     response{exit: 1, stderr: "connection refused"},
			releases:   response{out: `[{"name":"nullify"}]`},
			wantDetail: "the values of release nullify cannot be read (read values of release nullify: command failed", wantCommand: "helm get values nullify --all --namespace nullify"},
		{name: "a release list that fails stops the fix", file: renewal, installed: first,
			values:     response{exit: 1, stderr: "connection refused"},
			releases:   response{exit: 1, stderr: "connection refused"},
			wantDetail: "doctor cannot find out if release nullify is installed", wantCommand: "helm list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter '^nullify$' --namespace nullify"},
		{name: "a fresh install has no release values to check", file: renewal, installed: first,
			values:   response{exit: 1, stderr: "Error: release: not found"},
			releases: response{out: "[]"},
			wantSafe: true, wantCommand: "license install", wantFile: true, wantRun: true},
		{name: "a licence with settings that cannot be read stops the fix", file: LicenseClaims{ID: "lic-2", Serial: 2, InstallID: "install-a", Region: "nowhere-1"}, installed: first,
			values:     response{out: `{"billing":{"mode":"remote"}}`},
			releases:   response{out: `[{"name":"nullify"}]`},
			wantDetail: "the settings of licence lic-2 cannot be read", wantCommand: "nullify selfhosted license show", wantFile: true},
		{name: "a kept newer licence with settings that cannot be read is shown from the Secret", file: LicenseClaims{ID: "lic-2", Serial: 2, InstallID: "install-a", BillingModes: []string{"remote"}},
			installed:  newerInvalid,
			values:     response{out: `{"billing":{"mode":"remote"}}`},
			releases:   response{out: `[{"name":"nullify"}]`},
			wantDetail: "the settings of licence lic-3 cannot be read", wantCommand: "nullify selfhosted license show --kube-context prod --namespace nullify --release nullify"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			values, releases := tt.values, tt.releases
			values.match, releases.match = "helm*get values*", "helm*list*"
			fakeTools(t, []response{values, releases, {match: "kubectl*get secret nullify-license*", out: tt.installed}})
			s := &settings{}
			s.g.license, _ = licenseBundleFile(t, tt.file, "cred")

			fix, run := s.licenseFix(t.Context(), testKube())

			require.Equal(t, tt.wantSafe, fix.Safe, fix.Detail)
			require.Contains(t, fix.Detail, tt.wantDetail)
			require.Contains(t, fix.Command, tt.wantCommand)
			require.Equal(t, tt.wantFile, strings.Contains(fix.Command, s.g.license))
			require.Equal(t, tt.wantRun, run != nil)
		})
	}
}

func TestCheckLicenseFileWarnsAboutAnUnreadableFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "license.json")
	require.NoError(t, os.WriteFile(path, []byte("not a licence"), 0o600))
	r := &report{table: true}

	(&settings{}).checkLicenseFile(r)
	require.Empty(t, r.results)

	(&settings{g: globalOptions{license: path}}).checkLicenseFile(r)
	require.Len(t, r.results, 1)
	require.Equal(t, statusWarn, r.results[0].status)
	require.Contains(t, r.results[0].detail, path)
}
