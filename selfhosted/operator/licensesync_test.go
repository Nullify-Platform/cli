package operator

import (
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCheckLicenseSync(t *testing.T) {
	const current = `{"at":"2026-12-17T01:00:00Z","result":"current"}`
	tests := []struct {
		name       string
		existing   string
		billing    string
		annotation string
		want       []checkResult
	}{
		{name: "no sync yet", billing: "local"},
		{name: "current", billing: "local", annotation: current,
			want: []checkResult{{check: "licence sync", status: statusPass, detail: "current at 2026-12-17T01:00:00Z"}}},
		{name: "sync on, the CLI names the Secret of the release", existing: "nullify-license", billing: "remote", annotation: current,
			want: []checkResult{{check: "licence sync", status: statusPass, detail: "current at 2026-12-17T01:00:00Z"}}},
		{name: "sync off, the operator names another Secret", existing: "customer-licence", billing: "local", annotation: current},
		{name: "sync off, offline billing", existing: "nullify-license", billing: "offline", annotation: current},
		{name: "current, with a step", billing: "local", annotation: `{"at":"2026-12-17T01:00:00Z","result":"current","next":"install the licence file that Nullify sent"}`,
			want: []checkResult{{check: "licence sync", status: statusWarn, detail: "current at 2026-12-17T01:00:00Z. The next sync updates this result", fix: "install the licence file that Nullify sent"}}},
		{name: "refused", billing: "local", annotation: `{"at":"2026-12-17T01:00:00Z","result":"credential_refused","message":"401","next":"install it"}`,
			want: []checkResult{{check: "licence sync", status: statusFail, detail: "credential refused at 2026-12-17T01:00:00Z: 401. The next sync updates this result", fix: "install it"}}},
		{name: "revoked without next", billing: "local", annotation: `{"at":"2026-12-17T01:00:00Z","result":"install_revoked"}`,
			want: []checkResult{{check: "licence sync", status: statusFail, detail: "install revoked at 2026-12-17T01:00:00Z. The next sync updates this result", fix: "run nullify selfhosted license status and contact Nullify support"}}},
		{name: "current licence invalid", billing: "local", annotation: `{"at":"2026-12-17T01:00:00Z","result":"current_licence_invalid","next":"reinstall"}`,
			want: []checkResult{{check: "licence sync", status: statusFail, detail: "current licence invalid at 2026-12-17T01:00:00Z. The next sync updates this result", fix: "reinstall"}}},
		{name: "fetched licence invalid", billing: "local", annotation: `{"at":"2026-12-17T01:00:00Z","result":"fetched_licence_invalid","next":"check"}`,
			want: []checkResult{{check: "licence sync", status: statusFail, detail: "fetched licence invalid at 2026-12-17T01:00:00Z. The next sync updates this result", fix: "check"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			annotations := map[string]string{}
			if tt.annotation != "" {
				annotations[licenseSyncAnnotation] = tt.annotation
			}
			secret, err := json.Marshal(map[string]any{"metadata": map[string]any{"annotations": annotations}})
			require.NoError(t, err)
			fakeTools(t, []response{{match: "kubectl*get secret *", out: string(secret)}})
			values := &chartValues{}
			values.License.ExistingSecret = tt.existing
			values.facts.BillingMode = tt.billing
			r := &report{out: io.Discard}

			checkLicenseSync(t.Context(), testKube(), values, r)

			require.Equal(t, tt.want, r.results)
		})
	}
}

func TestLicenceOfYourOwnSecretSaysThatNoRenewalComes(t *testing.T) {
	const note = "This install does not receive a renewal from Nullify: install each licence file with nullify selfhosted license install <license.json> --apply"
	now := time.Now()
	const day = 24 * time.Hour
	tests := []struct {
		name       string
		release    string
		existing   string
		expiresIn  time.Duration
		wantStatus string
		wantNote   string
	}{
		{name: "the Secret of the release by default", release: "nullify", expiresIn: 90 * day, wantStatus: statusPass},
		{name: "the Secret of the release by name", release: "nullify", existing: "nullify-license", expiresIn: 90 * day, wantStatus: statusPass},
		{name: "a Secret of your own", release: "nullify", existing: "acme-licence", expiresIn: 90 * day, wantStatus: statusPass, wantNote: note},
		{name: "the name of another release", release: "acme", existing: "nullify-license", expiresIn: 90 * day, wantStatus: statusPass, wantNote: note},
		{name: "a Secret of your own near the end", release: "nullify", existing: "acme-licence", expiresIn: 10 * day, wantStatus: statusWarn, wantNote: note},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			claims := LicenseClaims{ID: "lic-1", InstallID: "install-a", Connectivity: "connected", ExpiresAt: now.Add(tt.expiresIn)}
			values, err := json.Marshal(map[string]any{"license": map[string]any{"existingSecret": tt.existing}})
			require.NoError(t, err)
			generated, err := json.Marshal(map[string]any{"data": encodeData(map[string][]byte{"install-id": []byte("install-a")})})
			require.NoError(t, err)
			fakeTools(t, []response{
				{match: "helm*get values*", out: string(values)},
				{match: "kubectl*get secret " + tt.release + "-generated *", out: string(generated)},
				{match: "kubectl*get secret " + firstNonEmpty(tt.existing, tt.release+"-license") + " *", out: licensedSecretJSON(t, claims)},
			})
			authority := &fakeAuthority{summary: LicenseSummary{ID: "lic-1", InstallID: "install-a", ExpiresAt: claims.ExpiresAt, IntegrityChecked: true}}
			k := testKube()
			k.release = tt.release
			k.opts.License = authority
			installed := &chartValues{}
			installed.License.ExistingSecret = tt.existing
			r := &report{out: io.Discard}

			checkInstalledLicense(t.Context(), k, installed, r)
			out, _, err := runSelfhosted(t, Options{License: authority}, "license", "status", "--release", tt.release, "--output", "json")
			require.NoError(t, err)

			var status LicenseStatus
			dataOf(t, decodeEnvelope(t, out), &status)
			require.Len(t, r.results, 1)
			require.Equal(t, tt.wantStatus, r.results[0].status)
			require.Equal(t, tt.wantNote != "", strings.HasSuffix(r.results[0].detail, ". "+note))
			require.Equal(t, strings.Replace(tt.wantNote, "nullify selfhosted", "nullify selfhosted --release "+tt.release, 1), status.RenewalNote)
		})
	}
}
