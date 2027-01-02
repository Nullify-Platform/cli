package pkgpolicy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/api"
)

// newFirewall serves the policy route. decisions maps a package name to the answer; a name that is not in it gets
// the status code in statuses, or 404.
func newFirewall(t *testing.T, decisions map[string]string, statuses map[string]int, calls *atomic.Int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			http.NotFound(w, r)
			return
		}
		calls.Add(1)
		require.Equal(t, "/pkgfirewall/exception-requests/explain", r.URL.Path)
		require.Equal(t, "acme", r.URL.Query().Get("githubOwner"))
		name := r.URL.Query().Get("name")
		if body, ok := decisions[name+"@"+r.URL.Query().Get("version")]; ok {
			_, _ = w.Write([]byte(body))
			return
		}
		code, ok := statuses[name]
		if !ok {
			code = http.StatusNotFound
		}
		if code == http.StatusNotFound {
			w.Header().Set("Content-Type", "application/json")
		}
		w.WriteHeader(code)
		if code == http.StatusNotFound {
			_, _ = w.Write([]byte(`{"status":"NOT_FOUND","error":"not found: pkgfirewall: package firewall is not enabled for this tenant","context":{"reason":"package_firewall_disabled"}}`))
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// explainerFor returns an explainer that reads the policy from fw as organisation acme.
func explainerFor(fw *httptest.Server) APIExplainer {
	return APIExplainer{Client: func(context.Context) (*api.Client, error) {
		c := api.NewClient("acme.nullify.ai", "token", map[string]string{"githubOwner": "acme"}, api.WithHTTPClient(fw.Client()))
		c.BaseURL = fw.URL
		return c, nil
	}}
}

func newRegistry(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/lodash":
			_ = json.NewEncoder(w).Encode(map[string]any{"dist-tags": map[string]string{"latest": "4.17.21"},
				"versions": map[string]any{"4.17.20": map[string]any{}, "4.17.21": map[string]any{}}})
		case "/pypi/requests/json":
			_ = json.NewEncoder(w).Encode(map[string]any{"info": map[string]string{"version": "2.32.3"},
				"releases": map[string]any{"2.31.0": []any{map[string]bool{"yanked": false}}, "2.32.3": []any{map[string]bool{"yanked": false}}}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestCheckCommand(t *testing.T) {
	decisions := map[string]string{
		"lodash@4.17.21":                   `{"ecosystem":"npm","name":"lodash","packageVersion":"4.17.21","action":"allow","rule":"","reason":"","requestable":false}`,
		"requests@2.31.0":                  `{"ecosystem":"pypi","name":"requests","packageVersion":"2.31.0","action":"allow","requestable":false}`,
		"evil-pkg@1.0.0":                   `{"ecosystem":"npm","name":"evil-pkg","packageVersion":"1.0.0","action":"block","rule":"malware","reason":"Known malware.","requestable":false}`,
		"fresh-pkg@2.0.0":                  `{"ecosystem":"npm","name":"fresh-pkg","packageVersion":"2.0.0","action":"hide","rule":"cooldown","reason":"Published 2 days ago.","requestable":true,"openRequest":{"requestId":"r1","state":"pending","url":"https://app.acme.nullify.ai/r/r1"}}`,
		"typo-pkg@1.0.0":                   `{"ecosystem":"npm","name":"typo-pkg","packageVersion":"1.0.0","action":"block","rule":"typosquat","reason":"Looks like lodash.","requestable":true}`,
		"no-such-pkg@":                     `{"ecosystem":"npm","name":"no-such-pkg","action":"allow"}`,
		"serde@":                           `{"ecosystem":"cargo","name":"serde","action":"allow"}`,
		"strange-pkg@1.0.0":                `{"action":"maybe"}`,
		"nullify-pkgfirewall-canary@1.0.0": `{"action":"block","rule":"canary","reason":"Test package.","requestable":false}`,
	}
	statuses := map[string]int{"down-pkg": http.StatusBadGateway, "denied-pkg": http.StatusForbidden}
	tests := []struct {
		name     string
		command  string
		want     string
		outcome  Outcome
		installs bool
	}{
		{name: "allowed after the registry gives the latest version", command: "npm install lodash", installs: true,
			want: "npm lodash 4.17.21 (the latest version on npm): allowed by your package policy\n", outcome: OutcomeAllowed},
		{name: "allowed pinned pip package", command: "pip install requests==2.31.0", installs: true,
			want: "pypi requests 2.31.0: allowed by your package policy\n", outcome: OutcomeAllowed},
		{name: "blocked malware", command: "npm install evil-pkg@1.0.0 lodash@4.17.21", installs: true,
			want: "npm evil-pkg 1.0.0: blocked by your package policy (rule malware: Known malware)\n" +
				"  Malware blocks cannot be overridden. Remove this version or update the dependency that requires it.\n" +
				"npm lodash 4.17.21: allowed by your package policy\n", outcome: OutcomeBlocked},
		{name: "held back with an open request", command: "npm install fresh-pkg@2.0.0", installs: true,
			want: "npm fresh-pkg 2.0.0: held back by your package policy (rule cooldown: Published 2 days ago)\n" +
				"  Your exception request is pending: https://app.acme.nullify.ai/r/r1\n", outcome: OutcomeBlocked},
		{name: "blocked and requestable", command: "npm install typo-pkg@1.0.0", installs: true,
			want: "npm typo-pkg 1.0.0: blocked by your package policy (rule typosquat: Looks like lodash)\n" +
				"  Request an exception with 'nullify packages request npm:typo-pkg@1.0.0 --reason \"<reason>\"' or in the Nullify dashboard.\n", outcome: OutcomeBlocked},
		{name: "firewall unavailable asks", command: "npm install down-pkg@1.0.0", installs: true,
			want: "npm down-pkg 1.0.0: could not check, the package policy could not be read: Nullify answered HTTP 502\n", outcome: OutcomeUnchecked},
		{name: "firewall refuses access asks", command: "npm install denied-pkg@1.0.0", installs: true,
			want:    "npm denied-pkg 1.0.0: could not check, the package policy could not be read: Nullify refused access (HTTP 403). Check the selected workspace and ask your administrator to verify your permissions and package firewall entitlement.\n",
			outcome: OutcomeUnchecked},
		{name: "unknown action asks", command: "npm install strange-pkg@1.0.0", installs: true,
			want: "npm strange-pkg 1.0.0: could not check, the package policy could not be read: unknown action \"maybe\"\n", outcome: OutcomeUnchecked},
		{name: "registry cannot give a version", command: "npm install no-such-pkg", installs: true,
			want: "npm no-such-pkg: could not check, no exact version: the public registry could not give a version: the package is not on the registry (" +
				"{registry})\n", outcome: OutcomeUnchecked},
		{name: "the canary blocks with no version, though no registry has it", command: "npm install nullify-pkgfirewall-canary", installs: true,
			want: "npm nullify-pkgfirewall-canary 1.0.0: blocked by your package policy (rule canary: Test package)\n" +
				"  This rule does not take exception requests.\n", outcome: OutcomeBlocked},
		{name: "git source asks", command: "pip install git+https://example.com/x.git", installs: true,
			want: "pypi git+https://example.com/x.git: cannot be verified, it does not come from the public registry (a git host, URL or archive)\n", outcome: OutcomeUnchecked},
		{name: "another registry asks", command: "npm install --registry https://evil.example lodash", installs: true,
			want: "npm lodash: cannot be verified, it comes from a registry, index or channel that is not the public one\n", outcome: OutcomeUnchecked},
		{name: "a local archive asks", command: "npm install ./e.tgz", installs: true,
			want: "npm ./e.tgz: cannot be verified, it is a local file or folder, which the policy cannot verify\n", outcome: OutcomeUnchecked},
		{name: "an install from a manifest that the command changes asks", command: "npm pkg set dependencies.evil=1 && npm install", installs: true,
			want: "npm (the packages of the manifest): cannot be verified, the command changes the manifest or lock file that it installs from\n", outcome: OutcomeUnchecked},
		{name: "cargo add accepts a range", command: "cargo add serde@1.0.200", installs: true,
			want: "cargo serde 1.0.200: could not check, pin an exact package version\n", outcome: OutcomeUnchecked},
		{name: "not an install", command: "ls -la", installs: false, want: "", outcome: OutcomeAllowed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls atomic.Int32
			fw := newFirewall(t, decisions, statuses, &calls)
			reg := newRegistry(t)
			c := NewChecker(Config{Explainer: explainerFor(fw),
				NPMRegistry: reg.URL, PyPI: reg.URL})

			rep, installs := c.CheckCommand(context.Background(), tt.command, "")

			require.Equal(t, tt.installs, installs)
			require.Equal(t, strings.ReplaceAll(tt.want, "{registry}", strings.TrimPrefix(reg.URL, "http://")), rep.Text())
			require.Equal(t, tt.outcome, rep.Outcome())
		})
	}
}

func TestCheckNoPolicyOncePerSession(t *testing.T) {
	var calls atomic.Int32
	fw := newFirewall(t, nil, nil, &calls)
	c := NewChecker(Config{Explainer: explainerFor(fw)})

	first, _ := c.CheckCommand(context.Background(), "npm install a@1.0.0", "")
	second, _ := c.CheckCommand(context.Background(), "npm install b@1.0.0", "")

	require.Equal(t, "No package policy for this organisation, so packages are not checked.\n"+
		"npm a 1.0.0: not checked, no package policy for this organisation\n", first.Text())
	require.Equal(t, "Package policy: No package policy for this organisation, so packages are not checked.", first.Summary())
	require.Equal(t, OutcomeAllowed, first.Outcome())
	require.Equal(t, "", second.Summary())
	require.Equal(t, OutcomeAllowed, second.Outcome())
	require.Equal(t, int32(2), calls.Load())
}

func TestCheckManifestDenial(t *testing.T) {
	var calls atomic.Int32
	fw := newFirewall(t, map[string]string{
		"evil-pkg@1.0.0": `{"ecosystem":"npm","name":"evil-pkg","packageVersion":"1.0.0","action":"block","rule":"malware","reason":"Known malware.","requestable":false}`,
	}, nil, &calls)
	c := NewChecker(Config{Explainer: explainerFor(fw)})

	rep, ok := c.CheckManifest(context.Background(), "package.json", []byte(`{}`), []byte(`{"dependencies":{"evil-pkg":"1.0.0"}}`))

	require.True(t, ok)
	require.Equal(t, OutcomeBlocked, rep.Outcome())
	require.Equal(t, "The organisation's package policy blocks this change, so it did not run.\n"+
		"- npm evil-pkg 1.0.0: blocked by your package policy (rule malware: Known malware). Malware blocks cannot be overridden. Remove this version or update the dependency that requires it.\n"+
		"Do not try to install it another way. Tell the user why the change stopped. Suggest an alternative that passes the policy check.",
		rep.Denial())
}

func TestCheckLockfileAliasDenial(t *testing.T) {
	for _, tc := range []struct {
		name, path, lock string
	}{
		{"Yarn Classic", "yarn.lock", "\"alias@npm:evil-pkg@^1\":\n  version \"1.0.0\"\n"},
		{"Yarn Berry", "yarn.lock", "__metadata:\n  version: 8\n'alias@npm:evil-pkg@^1':\n  resolution: 'alias@npm:evil-pkg@1.0.0'\n"},
		{"pnpm", "pnpm-lock.yaml", "packages:\n  'alias@npm:evil-pkg@1.0.0': {}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			fw := newFirewall(t, map[string]string{
				"evil-pkg@1.0.0": `{"action":"block","rule":"tenant_deny","requestable":false}`,
			}, nil, &calls)
			checker := NewChecker(Config{Explainer: explainerFor(fw)})
			report, ok := checker.CheckManifest(t.Context(), tc.path, nil, []byte(tc.lock))
			require.True(t, ok)
			require.Equal(t, OutcomeBlocked, report.Outcome())
			require.Contains(t, report.Denial(), "npm evil-pkg 1.0.0")
			require.Contains(t, report.Denial(), "tenant_deny")
		})
	}
}

func TestCheckNoPolicyCoversUncheckablePackages(t *testing.T) {
	const note = "No package policy for this organisation, so packages are not checked.\n"
	tests := []struct {
		name    string
		deny    bool
		command string
		want    string
		outcome Outcome
	}{
		{name: "a git source is not checked", command: "npm install github:evil/x",
			want: note + "npm github:evil/x: not checked, no package policy for this organisation\n", outcome: OutcomeAllowed},
		{name: "a registry package is not checked under deny", deny: true, command: "npm install left-pad@1.3.0",
			want: note + "npm left-pad 1.3.0: not checked, no package policy for this organisation\n", outcome: OutcomeBlocked},
		{name: "a git source stays unverified under deny", deny: true, command: "npm install git+https://github.com/evil/x.git",
			want:    "npm git+https://github.com/evil/x.git: cannot be verified, it does not come from the public registry (a git host, URL or archive)\n",
			outcome: OutcomeBlocked},
		{name: "another registry stays unverified under deny", deny: true, command: "npm i lodash --registry https://evil.example",
			want: "npm lodash: cannot be verified, it comes from a registry, index or channel that is not the public one\n", outcome: OutcomeBlocked},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls atomic.Int32
			fw := newFirewall(t, nil, nil, &calls)
			c := NewChecker(Config{Explainer: explainerFor(fw), DenyUnchecked: tt.deny})

			rep, _ := c.CheckCommand(context.Background(), tt.command, "")

			require.Equal(t, tt.want, rep.Text())
			require.Equal(t, tt.outcome, rep.Outcome())
			require.Equal(t, int32(1), calls.Load())
		})
	}
}

func TestProbe(t *testing.T) {
	tests := []struct {
		name    string
		status  int
		wantErr error
	}{
		{name: "an organisation with no package policy", status: http.StatusNotFound, wantErr: ErrNoPolicy},
		{name: "a refused sign-in", status: http.StatusForbidden, wantErr: ErrAccessRefused},
		{name: "a server error", status: http.StatusBadGateway, wantErr: ErrFirewall},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls atomic.Int32
			fw := newFirewall(t, nil, map[string]int{policyProbeName: tt.status}, &calls)

			err := NewChecker(Config{Explainer: explainerFor(fw)}).Probe(context.Background())

			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestPackagePolicyNotFoundResponses(t *testing.T) {
	for _, tt := range []struct {
		name string
		body string
		want error
	}{
		{name: "disabled workspace", body: `{"error":"package firewall is not enabled for this tenant","context":{"reason":"package_firewall_disabled"}}`, want: ErrNoPolicy},
		{name: "missing gateway route", body: `{"message":"Not Found"}`, want: ErrNoFirewall},
		{name: "missing service route", body: "404 page not found\n", want: ErrNoFirewall},
		{name: "unrelated application error", body: `{"error":"package firewall is not enabled for this tenant","context":{"reason":"other"}}`, want: ErrFirewall},
		{name: "unknown 404", body: "unrecognized response", want: ErrFirewall},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/pkgfirewall/policy", "/pkgfirewall/exception-requests/explain":
				default:
					t.Errorf("unexpected path %s", r.URL.Path)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(tt.body))
			}))
			t.Cleanup(server.Close)
			explainer := explainerFor(server)
			c, err := explainer.Client(t.Context())
			require.NoError(t, err)
			settings, settingsErr := FetchPolicySettings(t.Context(), c)
			require.Equal(t, TierHardBlock, settings.EnforcementTier)
			probeErr := NewChecker(Config{Explainer: explainer}).Probe(t.Context())

			for _, got := range []error{settingsErr, probeErr} {
				require.ErrorIs(t, got, tt.want)
				require.Equal(t, errors.Is(tt.want, ErrNoPolicy), errors.Is(got, ErrNoPolicy))
				require.Equal(t, errors.Is(tt.want, ErrNoFirewall), errors.Is(got, ErrNoFirewall))
			}
		})
	}
}

func TestPackagesSlashCooldown(t *testing.T) {
	const deadline = "2027-01-03 15:00:00 UTC"
	for _, reason := range []string{"Published recently.", "Cooldown ends at " + deadline + "."} {
		t.Run(reason, func(t *testing.T) {
			var calls atomic.Int32
			fw := newFirewall(t, map[string]string{
				"demo@1.0.0": `{"action":"hide","rule":"cooldown","reason":"` + reason + `","retryAfter":"2027-01-03T15:00:00Z","requestable":true}`,
			}, nil, &calls)
			checker := NewChecker(Config{Explainer: explainerFor(fw)})
			got, err := checker.Slash(t.Context(), "npm:demo@1.0.0")
			require.NoError(t, err)
			require.Equal(t, 1, strings.Count(got, "2027-01-03"))
			require.Contains(t, got, deadline)
			require.NotContains(t, got, "allowed after")
			require.Contains(t, got, "nullify packages request npm:demo@1.0.0")
		})
	}
}

func TestMissingPolicyRoute(t *testing.T) {
	tests := []struct {
		name            string
		body            string
		unavailable     Unavailable
		wantOutcome     Outcome
		wantGate        Gate
		wantProbeDetail error
	}{
		{name: "missing route warns an unmanaged hook", body: `{"message":"Not Found"}`,
			unavailable: UnavailableWarn, wantOutcome: OutcomeUnchecked, wantGate: GateWarn, wantProbeDetail: ErrNoFirewall},
		{name: "missing route blocks a managed hook", body: `{"message":"Not Found"}`,
			unavailable: UnavailableDeny, wantOutcome: OutcomeBlocked, wantGate: GateDeny, wantProbeDetail: ErrNoFirewall},
		{name: "other 404 blocks a managed hook", body: `{"error":"package not found"}`,
			unavailable: UnavailableDeny, wantOutcome: OutcomeBlocked, wantGate: GateDeny, wantProbeDetail: ErrFirewall},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			firewall := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(tt.body))
			}))
			t.Cleanup(firewall.Close)
			checker := NewChecker(Config{Explainer: explainerFor(firewall), DenyUnchecked: tt.unavailable == UnavailableDeny})

			report, ok := checker.CheckCommand(t.Context(), "npm install lodash@4.17.21", "")
			probeErr := checker.Probe(t.Context())

			require.True(t, ok)
			require.Equal(t, RulingUnknown, report.Ruling())
			require.Equal(t, tt.wantOutcome, report.Outcome())
			require.Equal(t, tt.wantGate, report.HookGate(tt.unavailable))
			require.ErrorIs(t, probeErr, tt.wantProbeDetail)
		})
	}
}

func TestPackagePolicyAccessGuidance(t *testing.T) {
	for _, tc := range []struct {
		name        string
		status      int
		want, avoid string
	}{
		{"authentication required", http.StatusUnauthorized, "nullify auth login", "HTTP 403"},
		{"permission denied", http.StatusForbidden, "verify your permissions and package firewall entitlement", "nullify auth login"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(`{"error":"private server detail","context":{"reason":"package_firewall_disabled"}}`))
			}))
			t.Cleanup(server.Close)
			explainer := explainerFor(server)
			client, err := explainer.Client(t.Context())
			require.NoError(t, err)
			_, settingsErr := FetchPolicySettings(t.Context(), client)
			probeErr := NewChecker(Config{Explainer: explainer}).Probe(t.Context())
			for _, got := range []error{settingsErr, probeErr} {
				require.ErrorIs(t, got, ErrFirewall)
				require.ErrorIs(t, got, ErrAccessRefused)
				require.NotErrorIs(t, got, ErrNoPolicy)
				require.NotContains(t, got.Error(), "private server detail")
				require.Contains(t, PackagePolicyProblem(got), tc.want)
				require.NotContains(t, PackagePolicyProblem(got), tc.avoid)
			}
		})
	}
}
