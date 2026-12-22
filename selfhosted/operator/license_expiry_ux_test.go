package operator

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"
)

func TestPrintInstallStateLicenseExpiry(t *testing.T) {
	now := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	at := func(v time.Time) *time.Time { return &v }
	syncOff := &InstallLicenseSync{Enabled: false}

	tests := []struct {
		name           string
		state          InstallState
		wantContains   []string
		wantNotContain []string
	}{
		{
			name: "active more than 30 days remaining",
			state: InstallState{
				License: InstallLicense{
					State: "active", ID: "lic-1", Customer: "acme", Plan: "enterprise",
					ExpiresAt: at(now.AddDate(0, 0, 90)), Connectivity: "connected",
				},
				Modes: InstallModes{Billing: "remote", AI: "byo"},
			},
			wantContains:   []string{"Licence:      active, lic-1 (acme, plan enterprise), expires 2027-03-22 (90 days left)"},
			wantNotContain: []string{"WARNING:", "ACTION REQUIRED:"},
		},
		{
			name: "active expiring within 30 days",
			state: InstallState{
				License: InstallLicense{
					State: "active", ID: "lic-1", Customer: "acme", Plan: "enterprise",
					ExpiresAt: at(now.AddDate(0, 0, 14)), Connectivity: "connected",
				},
				Modes: InstallModes{Billing: "remote", AI: "byo"},
			},
			wantContains: []string{
				"Licence:      active, lic-1 (acme, plan enterprise), expires 2027-01-05 (14 days left)",
				"WARNING: licence expires on 2027-01-05 (14 days left). Ask Nullify for a new licence, then run nullify selfhosted license install <license.json> --apply",
			},
		},
		{
			name: "active expiring in less than one day",
			state: InstallState{
				License: InstallLicense{
					State: "active", ID: "lic-1", Customer: "acme", Plan: "enterprise",
					ExpiresAt: at(now.Add(12 * time.Hour)), Connectivity: "airgapped",
				},
				Modes: InstallModes{Billing: "offline", AI: "byo"},
			},
			wantContains: []string{
				"expires 2026-12-22 (<1 day left)",
				"WARNING: licence expires on 2026-12-22 (<1 day left).",
				"Licence sync: off. This install does not receive a renewal from Nullify: install each licence file with nullify selfhosted license install <license.json> --apply",
			},
		},
		{
			name: "grace period connected",
			state: InstallState{
				License: InstallLicense{
					State: "grace", ID: "lic-1", Customer: "acme", Plan: "enterprise",
					ExpiresAt: at(now.AddDate(0, 0, -9)), GraceEndsAt: at(now.AddDate(0, 0, 5)),
					Connectivity: "connected",
				},
				Modes:       InstallModes{Billing: "local", AI: "byo"},
				LicenseSync: syncOff,
			},
			wantContains: []string{
				"Licence:      grace, lic-1 (acme, plan enterprise), expired 2026-12-13, grace until 2026-12-27 (5 days left)",
				"WARNING: licence expired on 2026-12-13 and runs in grace until 2026-12-27 (5 days left). Ask Nullify for a new licence, then run nullify selfhosted license install <license.json> --apply",
				"Licence sync: off. This install does not receive a renewal from Nullify: install each licence file with nullify selfhosted license install <license.json> --apply",
			},
		},
		{
			name: "expired read-only air-gapped shows install hint and sync line",
			state: InstallState{
				License: InstallLicense{
					State: "read_only", ID: "lic-1", Customer: "acme", Plan: "enterprise",
					ExpiresAt: at(now.AddDate(0, 0, -20)), GraceEndsAt: at(now.AddDate(0, 0, -6)),
					Connectivity: "airgapped",
				},
				Modes:       InstallModes{Billing: "offline", AI: "byo"},
				LicenseSync: syncOff,
			},
			wantContains: []string{
				"Licence:      read_only, lic-1 (acme, plan enterprise), expired 2026-12-02, grace ended 2026-12-16",
				"ACTION REQUIRED: licence expired on 2026-12-02 and grace ended on 2026-12-16 (no new scans run; only administrators can sign in). Ask Nullify for a new licence, then run nullify selfhosted license install <license.json> --apply",
				"Licence sync: off. This install does not receive a renewal from Nullify: install each licence file with nullify selfhosted license install <license.json> --apply",
			},
		},
		{
			name: "expired read-only connected",
			state: InstallState{
				License: InstallLicense{
					State: "read_only", ID: "lic-1", Customer: "acme", Plan: "enterprise",
					ExpiresAt: at(now.AddDate(0, 0, -20)), GraceEndsAt: at(now.AddDate(0, 0, -6)),
					Connectivity: "connected",
				},
				Modes: InstallModes{Billing: "remote", AI: "byo"},
			},
			wantContains: []string{
				"ACTION REQUIRED: licence expired on 2026-12-02 and grace ended on 2026-12-16 (no new scans run; only administrators can sign in). Ask Nullify for a new licence, then run nullify selfhosted license install <license.json> --apply",
			},
		},
		{
			name: "revoked read-only before expiry",
			state: InstallState{
				License: InstallLicense{
					State: "read_only", ID: "lic-1", Customer: "acme", Plan: "enterprise",
					Reason: "licence revoked", ExpiresAt: at(now.AddDate(0, 0, 90)),
					GraceEndsAt: at(now.AddDate(0, 0, 104)), Connectivity: "connected",
				},
				Modes: InstallModes{Billing: "remote", AI: "byo"},
			},
			wantContains: []string{
				"Licence:      read_only, lic-1 (acme, plan enterprise), expires 2027-03-22: licence revoked",
				"ACTION REQUIRED: licence is read-only (no new scans run; only administrators can sign in). Ask Nullify for a new licence, then run nullify selfhosted license install <license.json> --apply",
			},
		},
		{
			name: "unlicensed install",
			state: InstallState{
				License: InstallLicense{State: "unlicensed"},
				Modes:   InstallModes{Billing: "offline", AI: "byo"},
			},
			wantContains: []string{
				"Licence:      unlicensed",
				"ACTION REQUIRED: licence has expired or is not installed (no new scans run; only administrators can sign in). Ask Nullify for a new licence, then run nullify selfhosted license install <license.json> --apply",
				"Licence sync: off. This install does not receive a renewal from Nullify: install each licence file with nullify selfhosted license install <license.json> --apply",
			},
		},
		{
			name: "air-gapped install prints offline usage report, offline update hint, and profile",
			state: InstallState{
				License: InstallLicense{
					State: "active", ID: "lic-air", Customer: "acme", Plan: "enterprise",
					ExpiresAt: at(now.AddDate(0, 0, 90)), Connectivity: "airgapped", Region: "eu", AISource: "byok",
				},
				Modes: InstallModes{Billing: "offline", AI: "customerGateway"},
			},
			wantContains: []string{
				"Profile:      region eu, airgapped, AI byok",
				"Usage report: offline (export with nullify selfhosted license usage export)",
				"Update:       offline (import offline bundles with nullify selfhosted bundle import and check with nullify selfhosted update check)",
			},
			wantNotContain: []string{
				"0 pending days",
				"unknown (no usage report acknowledgement yet)",
			},
		},
		{
			name: "air-gapped install inferred from offline billing shows profile and offline hints",
			state: InstallState{
				License: InstallLicense{State: "active", ID: "lic-air-2", Customer: "acme", Plan: "enterprise"},
				Modes:   InstallModes{Billing: "offline", AI: "byo"},
			},
			wantContains: []string{
				"Profile:      region -, airgapped, AI byok",
				"Usage report: offline (export with nullify selfhosted license usage export)",
				"Update:       offline (import offline bundles with nullify selfhosted bundle import and check with nullify selfhosted update check)",
			},
			wantNotContain: []string{
				"0 pending days",
				"unknown (no usage report acknowledgement yet)",
			},
		},
		{
			name: "connected install without acknowledgement keeps pending days and unknown update",
			state: InstallState{
				License: InstallLicense{State: "active", ID: "lic-conn", Customer: "acme", Plan: "enterprise", Connectivity: "connected"},
				Modes:   InstallModes{Billing: "local", AI: "byo"},
			},
			wantContains: []string{
				"Profile:      region -, connected, AI byok",
				"Usage report: 0 pending days",
				"Update:       unknown (no usage report acknowledgement yet)",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			require.NoError(t, printInstallStateAt(&buf, &tt.state, now))
			out := buf.String()
			for _, want := range tt.wantContains {
				require.Contains(t, out, want)
			}
			for _, absent := range tt.wantNotContain {
				require.NotContains(t, out, absent)
			}
		})
	}
	t.Run("printInstallState delegates with current time", func(t *testing.T) {
		var buf bytes.Buffer
		require.NoError(t, printInstallState(&buf, &InstallState{
			License: InstallLicense{State: "unlicensed"},
			Modes:   InstallModes{Billing: "offline", AI: "byo"},
		}))
		require.Contains(t, buf.String(), "ACTION REQUIRED:")
	})
}

func TestInstallStateForbiddenLicenseError(t *testing.T) {
	tests := []struct {
		name           string
		status         int
		headers        map[string]string
		body           string
		wantContains   string
		wantNotContain string
	}{
		{
			name:           "403 json message for expired licence",
			status:         http.StatusForbidden,
			body:           `{"message":"The installation licence has expired. Only administrators can sign in while the installation is read-only."}`,
			wantContains:   "The installation licence has expired. Only administrators can sign in while the installation is read-only.",
			wantNotContain: "the token needs config:read",
		},
		{
			name:           "403 json error string for admins only",
			status:         http.StatusForbidden,
			body:           `{"error":"license expired: only admins can access this install"}`,
			wantContains:   "license expired: only admins can access this install",
			wantNotContain: "the token needs config:read",
		},
		{
			name:           "403 nested json error object",
			status:         http.StatusForbidden,
			body:           `{"error":{"code":"license_expired","message":"This installation is read-only."}}`,
			wantContains:   "This installation is read-only.",
			wantNotContain: "the token needs config:read",
		},
		{
			name:           "403 plain text licence restriction",
			status:         http.StatusForbidden,
			body:           "Only administrators can sign in while the licence is expired.\n",
			wantContains:   "Only administrators can sign in while the licence is expired.",
			wantNotContain: "the token needs config:read",
		},
		{
			name:           "403 read_only header with empty body",
			status:         http.StatusForbidden,
			headers:        map[string]string{"X-Nullify-Licence-State": "read_only"},
			body:           "",
			wantContains:   "licence is read-only",
			wantNotContain: "the token needs config:read",
		},
		{
			name:           "403 read_only header with localized body",
			status:         http.StatusForbidden,
			headers:        map[string]string{"X-Nullify-Licence-State": "READ_ONLY"},
			body:           `{"message":"Accès restreint"}`,
			wantContains:   "Accès restreint",
			wantNotContain: "the token needs config:read",
		},
		{
			name:           "403 empty body falls back to config:read hint",
			status:         http.StatusForbidden,
			body:           `{}`,
			wantContains:   "the token needs config:read",
			wantNotContain: "licence",
		},
		{
			name:           "403 missing scope keeps config:read hint",
			status:         http.StatusForbidden,
			body:           `{"message":"missing required scope"}`,
			wantContains:   "the token needs config:read",
			wantNotContain: "licence",
		},
		{
			name:         "401 unauthorized keeps config:read hint",
			status:       http.StatusUnauthorized,
			body:         `{"message":"token expired"}`,
			wantContains: "the token needs config:read",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				require.Equal(t, "/api/admin/install", r.URL.Path)
				for k, v := range tt.headers {
					w.Header().Set(k, v)
				}
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			}))
			t.Cleanup(server.Close)
			_, _, err := runSelfhosted(t, apiOptions(server), "status", "--host", "nullify.example.com")
			require.ErrorIs(t, err, ErrAPIAuth)
			require.ErrorContains(t, err, tt.wantContains)
			if tt.wantNotContain != "" {
				require.NotContains(t, err.Error(), tt.wantNotContain)
			}
		})
	}
}

func TestSanitizeAPIErrorUTF8Boundary(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "short ascii collapses whitespace",
			in:   "  licence   expired\n",
			want: "licence expired",
		},
		{
			name: "3-byte rune starting at byte 255 is backed up cleanly",
			in:   strings.Repeat("a", 255) + "€tail",
			want: strings.Repeat("a", 255),
		},
		{
			name: "3-byte rune starting at byte 254 is backed up cleanly",
			in:   strings.Repeat("a", 254) + "€tail",
			want: strings.Repeat("a", 254),
		},
		{
			name: "3-byte rune ending at byte 256 is kept intact",
			in:   strings.Repeat("a", 253) + "€tail",
			want: strings.Repeat("a", 253) + "€",
		},
		{
			name: "4-byte rune crossing byte 256 is backed up cleanly",
			in:   strings.Repeat("a", 254) + "🔒tail",
			want: strings.Repeat("a", 254),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := sanitizeAPIError(tt.in)
			require.True(t, utf8.ValidString(got))
			require.LessOrEqual(t, len(got), 256)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestLicenseShowAndStatus(t *testing.T) {
	now := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	opts := Options{Distribution: &DistributionOptions{Now: func() time.Time { return now }}}

	tests := []struct {
		name               string
		claims             LicenseClaims
		useFlag            bool
		fromCluster        bool
		wantState          string
		wantHumanState     string
		wantConnectivity   string
		wantAISource       string
		wantDaysExpiry     int
		wantDaysGraceEnd   int
		wantTextContains   []string
		wantTextNotContain []string
		wantWarning        bool
		wantNextStep       bool
		// wantTarget is the target in the command of the next step.
		wantTarget string
	}{
		{
			name: "active more than 30 days connected",
			claims: LicenseClaims{
				ID: "lic-active", Customer: "acme", InstallID: "install-a", Plan: "enterprise",
				NotBefore: now.AddDate(-1, 0, 0), ExpiresAt: now.AddDate(0, 0, 90), GraceDays: 14,
				Connectivity: "connected", Region: "eu",
			},
			wantState:        licenseStateActive,
			wantHumanState:   "State:        active",
			wantConnectivity: "connected",
			wantDaysExpiry:   90,
			wantDaysGraceEnd: 104,
			wantTextContains: []string{
				"Licence:      lic-active (acme, plan enterprise)",
				"Connectivity: connected",
				"Expires:      2027-03-22 (90 days left)",
				"Grace ends:   2027-04-05 (104 days left)",
			},
			wantTextNotContain: []string{"WARNING:", "ACTION REQUIRED:", "Next step:"},
		},
		{
			name: "expiring soon air-gapped via --license flag",
			claims: LicenseClaims{
				ID: "lic-soon", Customer: "acme", InstallID: "install-a", Plan: "enterprise",
				NotBefore: now.AddDate(-1, 0, 0), ExpiresAt: now.AddDate(0, 0, 14), GraceDays: 14,
				Deployment: &LicenseDeployment{Connectivity: "airgapped", Region: "us"},
			},
			useFlag:          true,
			wantState:        licenseStateExpiringSoon,
			wantHumanState:   "State:        expiring soon",
			wantConnectivity: "airgapped",
			wantDaysExpiry:   14,
			wantDaysGraceEnd: 28,
			wantWarning:      true,
			wantNextStep:     true,
			wantTextContains: []string{
				"Licence:      lic-soon (acme, plan enterprise)",
				"Connectivity: airgapped",
				"Expires:      2027-01-05 (14 days left)",
				"Grace ends:   2027-01-19 (28 days left)",
				"WARNING: licence expires on 2027-01-05 (14 days left)",
				"Next step:    Ask Nullify for a new licence, then run: nullify selfhosted license install <license.json> --apply",
			},
		},
		{
			name: "grace period air-gapped",
			claims: LicenseClaims{
				ID: "lic-grace", Customer: "acme", InstallID: "install-a", Plan: "enterprise",
				NotBefore: now.AddDate(-1, 0, 0), ExpiresAt: now.AddDate(0, 0, -9), GraceDays: 14,
				Connectivity: "airgapped",
			},
			wantState:        licenseStateGrace,
			wantHumanState:   "State:        grace",
			wantConnectivity: "airgapped",
			wantDaysExpiry:   0,
			wantDaysGraceEnd: 5,
			wantWarning:      true,
			wantNextStep:     true,
			wantTextContains: []string{
				"Connectivity: airgapped",
				"Expires:      2026-12-13 (expired)",
				"Grace ends:   2026-12-27 (5 days left)",
				"WARNING: licence expired on 2026-12-13 and runs in grace until 2026-12-27 (5 days left)",
				"Next step:    Ask Nullify for a new licence, then run: nullify selfhosted license install <license.json> --apply",
			},
		},
		{
			name: "expired read-only air-gapped",
			claims: LicenseClaims{
				ID: "lic-expired", Customer: "acme", InstallID: "install-a", Plan: "enterprise",
				NotBefore: now.AddDate(-1, 0, 0), ExpiresAt: now.AddDate(0, 0, -20), GraceDays: 14,
				Connectivity: "airgapped",
			},
			wantState:        licenseStateExpired,
			wantHumanState:   "State:        expired / read-only",
			wantConnectivity: "airgapped",
			wantDaysExpiry:   0,
			wantDaysGraceEnd: 0,
			wantWarning:      true,
			wantNextStep:     true,
			wantTextContains: []string{
				"Connectivity: airgapped",
				"Expires:      2026-12-02 (expired)",
				"Grace ends:   2026-12-16 (ended)",
				"ACTION REQUIRED: licence expired on 2026-12-02 and its grace period ended on 2026-12-16",
				"Next step:    Ask Nullify for a new licence, then run: nullify selfhosted license install <license.json> --apply",
			},
		},
		{
			name: "expired read-only connected",
			claims: LicenseClaims{
				ID: "lic-expired-conn", Customer: "acme", InstallID: "install-a", Plan: "enterprise",
				NotBefore: now.AddDate(-1, 0, 0), ExpiresAt: now.AddDate(0, 0, -20), GraceDays: 14,
				Connectivity: "connected",
			},
			wantState:        licenseStateExpired,
			wantHumanState:   "State:        expired / read-only",
			wantConnectivity: "connected",
			wantDaysExpiry:   0,
			wantDaysGraceEnd: 0,
			wantWarning:      true,
			wantNextStep:     true,
			wantTextContains: []string{
				"Connectivity: connected",
				"ACTION REQUIRED: licence expired on 2026-12-02 and its grace period ended on 2026-12-16",
				"Next step:    Ask Nullify for a new licence, then run: nullify selfhosted license install <license.json> --apply",
			},
		},
		{
			name: "expiring in 1 day uses singular day unit",
			claims: LicenseClaims{
				ID: "lic-1day", Customer: "acme", InstallID: "install-a", Plan: "enterprise",
				NotBefore: now.AddDate(-1, 0, 0), ExpiresAt: now.Add(36 * time.Hour), GraceDays: 14,
				Connectivity: "connected",
			},
			wantState:        licenseStateExpiringSoon,
			wantHumanState:   "State:        expiring soon",
			wantConnectivity: "connected",
			wantDaysExpiry:   1,
			wantDaysGraceEnd: 15,
			wantWarning:      true,
			wantNextStep:     true,
			wantTextContains: []string{
				"Expires:      2026-12-23 (1 day left)",
				"Grace ends:   2027-01-06 (15 days left)",
				"WARNING: licence expires on 2026-12-23 (1 day left)",
			},
		},
		{
			name: "not yet valid",
			claims: LicenseClaims{
				ID: "lic-future", Customer: "acme", InstallID: "install-a", Plan: "enterprise",
				NotBefore: now.AddDate(0, 0, 10), ExpiresAt: now.AddDate(1, 0, 0), GraceDays: 14,
				Connectivity: "airgapped",
			},
			wantState:        licenseStateNotYetValid,
			wantHumanState:   "State:        not yet valid",
			wantConnectivity: "airgapped",
			wantDaysExpiry:   365,
			wantDaysGraceEnd: 379,
			wantWarning:      true,
			wantTextContains: []string{
				"WARNING: licence is not valid until 2027-01-01",
			},
			wantTextNotContain: []string{"ACTION REQUIRED:", "Next step:"},
		},
		{
			name: "zero expiry date reports unknown",
			claims: LicenseClaims{
				ID: "lic-nodates", Customer: "acme", InstallID: "install-a", Plan: "enterprise",
				Connectivity: "connected",
			},
			wantState:        licenseStateUnknown,
			wantHumanState:   "State:        unknown",
			wantConnectivity: "connected",
			wantTextContains: []string{
				"Licence:      lic-nodates (acme, plan enterprise)",
				"Connectivity: connected",
			},
			wantTextNotContain: []string{"Expires:", "Grace ends:", "WARNING:", "ACTION REQUIRED:", "Next step:"},
		},
		{
			name: "expired with zero grace days omits grace ended text",
			claims: LicenseClaims{
				ID: "lic-nograce", Customer: "acme", InstallID: "install-a", Plan: "enterprise",
				NotBefore: now.AddDate(-1, 0, 0), ExpiresAt: now.AddDate(0, 0, -20), GraceDays: 0,
				Connectivity: "airgapped",
			},
			wantState:        licenseStateExpired,
			wantHumanState:   "State:        expired / read-only",
			wantConnectivity: "airgapped",
			wantWarning:      true,
			wantNextStep:     true,
			wantTextContains: []string{
				"Expires:      2026-12-02 (expired)",
				"Grace ends:   none",
				"ACTION REQUIRED: licence expired on 2026-12-02 (no new scans run; only administrators can sign in)",
				"Next step:    Ask Nullify for a new licence, then run: nullify selfhosted license install <license.json> --apply",
			},
			wantTextNotContain: []string{"and its grace period ended"},
		},
		{
			name: "negative grace days clamped to zero",
			claims: LicenseClaims{
				ID: "lic-neggrace", Customer: "acme", InstallID: "install-a", Plan: "enterprise",
				NotBefore: now.AddDate(-1, 0, 0), ExpiresAt: now.AddDate(0, 0, -20), GraceDays: -5,
				Connectivity: "airgapped",
			},
			wantState:        licenseStateExpired,
			wantHumanState:   "State:        expired / read-only",
			wantConnectivity: "airgapped",
			wantWarning:      true,
			wantNextStep:     true,
			wantTextContains: []string{
				"Expires:      2026-12-02 (expired)",
				"Grace ends:   none",
				"ACTION REQUIRED: licence expired on 2026-12-02 (no new scans run; only administrators can sign in)",
			},
			wantTextNotContain: []string{"and its grace period ended"},
		},
		{
			name: "cluster secret when no file is passed",
			claims: LicenseClaims{
				ID: "lic-cluster", Customer: "acme", InstallID: "install-a", Plan: "enterprise",
				NotBefore: now.AddDate(-1, 0, 0), ExpiresAt: now.AddDate(0, 0, -9), GraceDays: 14,
				Connectivity: "airgapped",
			},
			fromCluster:      true,
			wantState:        licenseStateGrace,
			wantHumanState:   "State:        grace",
			wantConnectivity: "airgapped",
			wantDaysExpiry:   0,
			wantDaysGraceEnd: 5,
			wantWarning:      true,
			wantNextStep:     true,
			wantTarget:       " --kube-context fixture",
			wantTextContains: []string{
				"Licence:      lic-cluster (acme, plan enterprise)",
				"Connectivity: airgapped",
				"Grace ends:   2026-12-27 (5 days left)",
				"WARNING: licence expired on 2026-12-13 and runs in grace until 2026-12-27 (5 days left)",
			},
			wantTextNotContain: []string{"AI:"},
		},
		{
			name: "BYOK AI source printed in status text and JSON",
			claims: LicenseClaims{
				ID: "lic-byok", Customer: "acme", InstallID: "install-a", Plan: "enterprise",
				NotBefore: now.AddDate(-1, 0, 0), ExpiresAt: now.AddDate(0, 0, 90), GraceDays: 14,
				Connectivity: "connected", Region: "eu", AISource: "byok",
			},
			wantState:        licenseStateActive,
			wantHumanState:   "State:        active",
			wantConnectivity: "connected",
			wantAISource:     "byok",
			wantDaysExpiry:   90,
			wantDaysGraceEnd: 104,
			wantTextContains: []string{
				"Connectivity: connected",
				"Region:       eu",
				"AI:           byok",
			},
		},
		{
			name: "Nullify gateway AI source printed in status text and JSON",
			claims: LicenseClaims{
				ID: "lic-gw", Customer: "acme", InstallID: "install-a", Plan: "enterprise",
				NotBefore: now.AddDate(-1, 0, 0), ExpiresAt: now.AddDate(0, 0, 90), GraceDays: 14,
				Deployment: func() *LicenseDeployment {
					d := &LicenseDeployment{Connectivity: "connected", Region: "us"}
					d.AI.Source = "nullify-gateway"
					return d
				}(),
			},
			wantState:        licenseStateActive,
			wantHumanState:   "State:        active",
			wantConnectivity: "connected",
			wantAISource:     "nullify-gateway",
			wantDaysExpiry:   90,
			wantDaysGraceEnd: 104,
			wantTextContains: []string{
				"Connectivity: connected",
				"Region:       us",
				"AI:           nullify-gateway",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			var showArgs, statusArgs []string
			switch {
			case tt.fromCluster:
				fakeTools(t, []response{
					{match: "helm*list*", out: "[]"},
					{match: "helm*get values*", out: "{}"},
					{match: "kubectl*get secret nullify-license*", out: licensedSecretJSON(t, tt.claims)},
				})
				showArgs = []string{"license", "show", "--kube-context", "fixture"}
				statusArgs = []string{"license", "status", "--kube-context", "fixture"}
			case tt.useFlag:
				file, _ := licenseBundleFile(t, tt.claims, "cred")
				showArgs = []string{"license", "show", "--license", file}
				statusArgs = []string{"license", "status", "--license", file}
			default:
				file, _ := licenseBundleFile(t, tt.claims, "cred")
				showArgs = []string{"license", "show", file}
				statusArgs = []string{"license", "status", file}
			}

			// Verify license show keeps its JSON contract and includes computed summary fields.
			showOut, _, err := runSelfhosted(t, opts, showArgs...)
			require.NoError(t, err)
			var decoded map[string]any
			require.NoError(t, json.Unmarshal([]byte(showOut), &decoded))
			require.Equal(t, false, decoded["verified"])
			require.Equal(t, true, decoded["hasCredential"])
			require.Equal(t, tt.wantState, decoded["state"])
			require.Equal(t, tt.wantConnectivity, decoded["connectivity"])
			require.Equal(t, float64(tt.wantDaysExpiry), decoded["daysUntilExpiry"])
			require.Equal(t, float64(tt.wantDaysGraceEnd), decoded["daysUntilGraceEnd"])
			require.NotNil(t, decoded["license"])
			if !tt.claims.ExpiresAt.IsZero() && tt.claims.GraceDays > 0 {
				require.NotEmpty(t, decoded["graceEndsAt"])
			} else {
				require.NotContains(t, decoded, "graceEndsAt")
			}
			if tt.wantWarning {
				require.NotEmpty(t, decoded["warning"])
			} else {
				require.NotContains(t, decoded, "warning")
			}
			if tt.wantNextStep {
				require.Equal(t, strings.Replace(licenseRenewNextStep, "nullify selfhosted", "nullify selfhosted"+tt.wantTarget, 1), decoded["nextStep"])
			} else {
				require.NotContains(t, decoded, "nextStep")
			}

			// Verify license status prints human-readable output.
			statusOut, _, err := runSelfhosted(t, opts, statusArgs...)
			require.NoError(t, err)
			require.Contains(t, statusOut, tt.wantHumanState)
			for _, want := range tt.wantTextContains {
				require.Contains(t, statusOut, want)
			}
			for _, absent := range tt.wantTextNotContain {
				require.NotContains(t, statusOut, absent)
			}

			// Verify license status --output json emits typed LicenseStatus in the envelope.
			jsonOut, _, err := runSelfhosted(t, opts, append(statusArgs, "--output", "json")...)
			require.NoError(t, err)
			var statusData LicenseStatus
			dataOf(t, decodeEnvelope(t, jsonOut), &statusData)
			require.Equal(t, tt.claims.ID, statusData.ID)
			require.Equal(t, tt.wantState, statusData.State)
			require.Equal(t, tt.wantConnectivity, statusData.Connectivity)
			require.Equal(t, tt.wantAISource, statusData.AISource)
			require.Equal(t, tt.wantDaysExpiry, statusData.DaysUntilExpiry)
			require.Equal(t, tt.wantDaysGraceEnd, statusData.DaysUntilGraceEnd)
			require.GreaterOrEqual(t, statusData.GraceDays, 0)
		})
	}
}

func TestLicenseInstallFlagErgonomics(t *testing.T) {
	claims := LicenseClaims{ID: "lic-1", Customer: "acme", InstallID: "install-a", Plan: "enterprise"}

	tests := []struct {
		name        string
		withProfile bool
		args        func(file string) []string
		wantOut     string
		wantErr     error
		wantErrMsg  string
	}{
		{
			name: "positional file preview",
			args: func(file string) []string {
				return []string{"license", "install", file, "--kube-context", "fixture", "--namespace", "nullify", "--release", "nullify"}
			},
			wantOut: "dry run: would verify licence lic-1",
		},
		{
			name: "--license flag preview",
			args: func(file string) []string {
				return []string{"license", "install", "--license", file, "--kube-context", "fixture", "--namespace", "nullify", "--release", "nullify"}
			},
			wantOut: "dry run: would verify licence lic-1",
		},
		{
			name: "both positional file and --license flag are refused",
			args: func(file string) []string {
				return []string{"license", "install", file, "--license", file, "--kube-context", "fixture"}
			},
			wantErr:    ErrInvalidOption,
			wantErrMsg: "not both",
		},
		{
			name: "both --pending and --license flag are refused",
			args: func(file string) []string {
				return []string{"license", "install", "--pending", "--license", file, "--kube-context", "fixture"}
			},
			wantErr:    ErrInvalidOption,
			wantErrMsg: "not both",
		},
		{
			name: "both --pending and positional file are refused",
			args: func(file string) []string {
				return []string{"license", "install", file, "--pending", "--kube-context", "fixture"}
			},
			wantErr:    ErrInvalidOption,
			wantErrMsg: "not both",
		},
		{
			name: "neither file nor --pending is refused",
			args: func(string) []string {
				return []string{"license", "install", "--kube-context", "fixture"}
			},
			wantErr:    ErrInvalidOption,
			wantErrMsg: "give the licence file",
		},
		{
			name:        "profile license is not silently reused without explicit file or --license",
			withProfile: true,
			args: func(string) []string {
				return []string{"license", "install", "--apply"}
			},
			wantErr:    ErrInvalidOption,
			wantErrMsg: "give the licence file",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			fakeTools(t, []response{
				{match: "helm*list*", out: "[]"},
				{match: "kubectl*get secret nullify-generated*", out: generatedSecretJSON("install-a")},
			})
			file, _ := licenseBundleFile(t, claims, "credential")
			if tt.withProfile {
				_, _, err := runSelfhosted(t, Options{}, "install", "add", "airgap", "--kube-context", "fixture", "--license", file, "--use")
				require.NoError(t, err)
			}

			out, _, err := runSelfhosted(t, Options{License: &fakeAuthority{}}, tt.args(file)...)

			require.ErrorIs(t, err, tt.wantErr)
			if tt.wantErrMsg != "" {
				require.ErrorContains(t, err, tt.wantErrMsg)
			}
			if tt.wantOut != "" {
				require.Contains(t, out, tt.wantOut)
			}
		})
	}
}

func TestCheckInstalledLicenseRefusedIncludesDates(t *testing.T) {
	claims := LicenseClaims{
		ID:        "lic-old",
		InstallID: "install-a",
		ExpiresAt: time.Date(2025, 1, 10, 0, 0, 0, 0, time.UTC),
		GraceDays: 14,
	}
	doc := licenseDocument(t, claims)
	bundle, err := LicenseBundle{License: doc, Credential: "cred"}.encode()
	require.NoError(t, err)
	secret, err := json.Marshal(map[string]any{"data": encodeData(map[string][]byte{licenseSecretKey: bundle})})
	require.NoError(t, err)
	generated, err := json.Marshal(map[string]any{"data": encodeData(map[string][]byte{"install-id": []byte("install-a")})})
	require.NoError(t, err)

	fakeTools(t, []response{
		{match: "kubectl * get secret nullify-license *", out: string(secret)},
		{match: "kubectl * get secret nullify-generated *", out: string(generated)},
	})
	authority := &fakeAuthority{err: fmt.Errorf("%w: licence lic-old is past its grace period", ErrLicenseRefused)}
	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}, opts: Options{License: authority}}
	r := &report{table: true}

	_, ok := checkInstalledLicense(t.Context(), k, &chartValues{}, r)

	require.False(t, ok)
	require.Len(t, r.results, 1)
	require.Equal(t, statusFail, r.results[0].status)
	require.Contains(t, r.results[0].detail, "expired 2025-01-10, grace ended 2025-01-24")
	require.Contains(t, r.results[0].detail, readOnlyInstall)
	require.Equal(t, licenseRenewFix, r.results[0].fix)
}
