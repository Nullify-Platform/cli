package gitfirewall

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
)

func dependencyClient(t *testing.T, fn http.HandlerFunc) *api.Client {
	t.Helper()
	srv := httptest.NewServer(fn)
	t.Cleanup(srv.Close)
	return &api.Client{BaseURL: srv.URL, HTTPClient: srv.Client()}
}

func testLock(digest byte) []byte {
	return fmt.Appendf(nil, `{"lockfileVersion":3,"packages":{
		"":{"dependencies":{"alpha":"^1.0.0"}},
		"node_modules/alpha":{"version":"1.1.0","integrity":"sha256-%s","resolved":"https://registry.npmjs.org/alpha/-/alpha-1.1.0.tgz","dependencies":{"beta":"^2"}},
		"node_modules/alpha/node_modules/beta":{"version":"2.1.0","resolved":"https://registry.npmjs.org/beta/-/beta-2.1.0.tgz"},
		"node_modules/beta":{"version":"3.4.5","resolved":"https://registry.npmjs.org/beta/-/beta-3.4.5.tgz"}
	}}`, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{digest}, 32)))
}

func TestDependencyGitHistory(t *testing.T) {
	first, second := strings.Repeat("a", 40), strings.Repeat("b", 40)
	changes := []Change{
		{Commit: first, Path: "a/package-lock.json", NewOID: "new", After: testLock(1)},
		{Commit: first, Path: "a/package.json", NewOID: "new", After: []byte(`{"dependencies":{"alpha":"^1.0.0"}}`)},
		{Commit: second, Path: "a/package-lock.json", OldOID: "old", NewOID: "new", Before: testLock(1), After: testLock(2)},
		{Commit: first, Path: "b/package-lock.json", NewOID: "new", After: testLock(1)},
		{Commit: strings.Repeat("c", 40), Path: "a/package-lock.json", OldOID: "old", NewOID: "new", Before: testLock(2), After: testLock(1)},
	}
	var queries atomic.Int32
	c := dependencyClient(t, func(w http.ResponseWriter, r *http.Request) {
		var q api.CreateScpmDependenciesQueryBatchInput
		if r.URL.Path != "/scpm/dependencies/query/batch" || json.NewDecoder(r.Body).Decode(&q) != nil {
			t.Error("expected a dependency batch")
			http.Error(w, "bad request", 400)
			return
		}
		queries.Add(int32(len(q.Packages)))
		var rows []map[string]any
		for _, a := range q.Packages {
			if a.RegistryHost == nil || *a.RegistryHost != "registry.npmjs.org" || a.ResolvedURL == nil {
				t.Error("missing source evidence")
			}
			rows = append(rows, map[string]any{"ecosystem": a.Ecosystem, "name": a.Name, "version": a.Version, "found": true, "analysisStatus": "complete", "isMalicious": a.Version == "2.1.0", "vulnerabilities": []any{}, "integrityVerified": true})
		}
		if err := json.NewEncoder(w).Encode(map[string]any{"results": rows}); err != nil {
			t.Error(err)
		}
	})
	found, err := DependencyCheck(c, Policy{Dependencies: Block}, "")(t.Context(), changes)
	if err != nil || len(found) != 2 || queries.Load() != 4 {
		t.Fatalf("findings %v, err %v, queried %d", found, err, queries.Load())
	}
	for i, f := range found {
		if f.Rule != "dependencies" || !strings.Contains(f.Message, []string{"a/package-lock.json", "b/package-lock.json"}[i]) || !strings.Contains(f.Message, "beta@2.1.0") {
			t.Errorf("unexpected finding %#v", f)
		}
	}
}

func TestDependencyIntegrity(t *testing.T) {
	var batches atomic.Int32
	c := dependencyClient(t, func(w http.ResponseWriter, r *http.Request) {
		var q api.CreateScpmDependenciesQueryBatchInput
		if json.NewDecoder(r.Body).Decode(&q) != nil || len(q.Packages) != 1 || q.Packages[0].Integrity == nil {
			t.Error("expected exactly one changed digest")
			http.Error(w, "bad request", 400)
			return
		}
		batches.Add(1)
		fmt.Fprint(w, `{"results":[{"name":"alpha","version":"1.1.0","ecosystem":"npm","integrityVerified":true,"identityMismatch":true}]}`)
	})
	found, err := DependencyCheck(c, Policy{Integrity: Block}, "")(t.Context(), []Change{
		{Path: "package-lock.json", OldOID: "old", NewOID: "new", Before: testLock(1), After: testLock(2)},
	})
	if err != nil || len(found) != 1 || found[0].Rule != "integrity" || batches.Load() != 1 {
		t.Fatalf("findings %v, err %v", found, err)
	}
}

func TestDependencyPackageDecision(t *testing.T) {
	for _, tt := range []struct{ action, rule, name, want string }{
		{"allow", "", "demo", ""},
		{"allow", "exception", "demo", ""},
		{"allow", "tenant_allow", "demo", ""},
		{"allow", "cooldown", "demo", ""},
		{"allow", "not_approved", "demo", ""},
		{"audit", "cooldown", "demo", ""},
		{"warn", "cooldown", "demo", ""},
		{"allow", "cooldown_unknown", "demo", "incomplete"},
		{"allow", "", "other", "incomplete"},
		{"block", "cooldown", "demo", "packages"},
		{"hide", "tenant_deny", "demo", mandatoryPackageBlock},
		{"audit", "malware", "demo", mandatoryPackageBlock},
		{"warn", "canary", "demo", mandatoryPackageBlock},
	} {
		t.Run(tt.action+"_"+tt.rule+"_"+tt.name, func(t *testing.T) {
			c := dependencyClient(t, func(w http.ResponseWriter, r *http.Request) {
				q := r.URL.Query()
				if r.Method != http.MethodGet || r.URL.Path != "/pkgfirewall/exception-requests/explain" {
					t.Error("unexpected package endpoint")
					http.Error(w, "bad request", 400)
					return
				}
				if (tt.rule == "cooldown_unknown" || tt.name == "other") && q.Get("ecosystem") == "npm" && q.Get("name") == "nullify-pkgfirewall-canary" && q.Get("version") == "1.0.0" {
					fmt.Fprint(w, `{"action":"allow","name":"nullify-pkgfirewall-canary","ecosystem":"npm","packageVersion":"1.0.0"}`)
					return
				}
				if q.Get("ecosystem") != "pypi" || q.Get("name") != "demo" || q.Get("version") != "2.1.0" {
					t.Error("unexpected package query")
				}
				fmt.Fprintf(w, `{"action":%q,"rule":%q,"name":%q,"ecosystem":"pypi","packageVersion":"2.1.0","reason":"secret-token"}`, tt.action, tt.rule, tt.name)
			})
			found, err := DependencyCheck(c, Policy{Packages: Block}, "")(t.Context(), []Change{{Path: "lib/requirements.txt", NewOID: "new", After: []byte("Demo==2.1.0\n")}})
			if err != nil || (tt.want == "" && len(found) > 0) || (tt.want != "" && (len(found) != 1 || found[0].Rule != tt.want || strings.Contains(found[0].Message, "secret-token"))) {
				t.Fatalf("findings %v, err %v", found, err)
			}
		})
	}
}

func TestDependencyCoverage(t *testing.T) {
	for _, change := range []Change{
		{Path: "package-lock.json", OldOID: "old", Before: testLock(1)},
		{Path: "package-lock.json", NewOID: "new", After: []byte(`{"lockfileVersion":1}`)},
		{Path: "package.json", NewOID: "new", After: []byte(`{"dependencies":{"alpha":"^1"}}`)},
		{Path: "package.json", NewOID: "new", After: []byte(`{"dependencies":{"alpha":"1.0.0"},"dependencies":{}}`)},
		{Path: "package.json", OldOID: "old", NewOID: "new", Before: []byte("{"), After: []byte("{}")},
		{Path: "requirements.txt", NewOID: "new", After: []byte("-r secondary.txt\n")},
		{Path: "yarn.lock", NewOID: "new"},
		{Path: "go.sum", NewOID: "new", After: []byte("invalid")},
		{Path: "package-lock.json", NewOID: "new", After: bytes.ReplaceAll(testLock(1), []byte("registry.npmjs.org"), []byte("user:secret-token@example.org"))},
		{Path: "foo\nsecret-token/.npmrc", NewOID: "new", After: []byte("token=secret-token")},
	} {
		found, err := DependencyCheck(nil, Policy{Integrity: Block}, "")(t.Context(), []Change{change})
		if err != nil || !slices.ContainsFunc(found, func(f Finding) bool { return f.Rule == "incomplete" }) || strings.Contains(fmt.Sprint(found), "secret-token") {
			t.Errorf("%q findings %v, err %v", change.Path, found, err)
		}
	}
}

func TestDependencyIncompleteResults(t *testing.T) {
	for _, response := range []string{
		`{"results":[]}`,
		`{"results":[{"name":"demo","version":"2.0","ecosystem":"pypi","found":true,"isMalicious":false,"analysisStatus":"complete","vulnerabilities":[]}]}`,
		`{"results":[{"name":"demo","version":"1.0","ecosystem":"pypi","found":true,"analysisStatus":"queued","vulnerabilities":[]}]}`,
		`{"results":[{"name":"demo","version":"1.0","ecosystem":"pypi","found":true,"isMalicious":false,"analysisStatus":"complete","advisoriesUnavailable":true,"vulnerabilities":[]}]}`,
	} {
		c := dependencyClient(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, response) })
		found, err := DependencyCheck(c, Policy{Dependencies: Block}, "")(t.Context(), []Change{{Path: "requirements.txt", NewOID: "new", After: []byte("demo==1.0")}})
		if err != nil || len(found) != 1 || found[0].Rule != "incomplete" {
			t.Fatalf("response %s, findings %v, err %v", response, found, err)
		}
	}
}

func TestDependencyBatchLimits(t *testing.T) {
	for _, tt := range []struct {
		policy       Policy
		limit, calls int32
	}{{Policy{Dependencies: Block}, 1000, 2}, {Policy{Integrity: Block}, 200, 6}} {
		var calls atomic.Int32
		c := dependencyClient(t, func(w http.ResponseWriter, r *http.Request) {
			var in models.EndpointsBatchQueryDependenciesInput
			if json.NewDecoder(r.Body).Decode(&in) != nil || len(in.Packages) > int(tt.limit) {
				t.Error("invalid dependency batch")
			}
			calls.Add(1)
			fmt.Fprint(w, `{"results":[]}`)
		})
		var data strings.Builder
		for i := range 1001 {
			fmt.Fprintf(&data, "demo%d==1.0\n", i)
		}
		found, err := DependencyCheck(c, tt.policy, "")(t.Context(), []Change{{Path: "requirements.txt", NewOID: "new", After: []byte(data.String())}})
		if err != nil || len(found) != 1001 || calls.Load() != tt.calls {
			t.Fatalf("got %d findings across %d calls, err %v", len(found), calls.Load(), err)
		}
	}
}

func TestDependencyVulnMinSeverity(t *testing.T) {
	tests := []struct {
		name        string
		minSeverity string
		vulnsJSON   string
		wantCount   int
	}{
		{
			name:        "empty threshold blocks on low",
			minSeverity: "",
			vulnsJSON:   `[{"advisoryId":"GHSA-1","severity":"LOW"}]`,
			wantCount:   1,
		},
		{
			name:        "high threshold ignores low and medium",
			minSeverity: "high",
			vulnsJSON:   `[{"advisoryId":"GHSA-1","severity":"LOW"},{"advisoryId":"GHSA-2","severity":"MEDIUM"}]`,
			wantCount:   0,
		},
		{
			name:        "high threshold blocks on high",
			minSeverity: "high",
			vulnsJSON:   `[{"advisoryId":"GHSA-1","severity":"LOW"},{"advisoryId":"GHSA-2","severity":"HIGH"}]`,
			wantCount:   1,
		},
		{
			name:        "critical threshold ignores high and blocks critical",
			minSeverity: "critical",
			vulnsJSON:   `[{"advisoryId":"GHSA-1","severity":"HIGH"}]`,
			wantCount:   0,
		},
		{
			name:        "critical threshold blocks critical",
			minSeverity: "critical",
			vulnsJSON:   `[{"advisoryId":"GHSA-1","severity":"CRITICAL"}]`,
			wantCount:   1,
		},
		{
			name:        "cvss fallback respects threshold",
			minSeverity: "high",
			vulnsJSON:   `[{"advisoryId":"GHSA-1","cvssScore":8.1}]`,
			wantCount:   1,
		},
		{
			name:        "malware advisory always blocks regardless of threshold",
			minSeverity: "critical",
			vulnsJSON:   `[{"advisoryId":"GHSA-1","severity":"LOW","isMalware":true}]`,
			wantCount:   1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := dependencyClient(t, func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprintf(w, `{"results":[{"ecosystem":"pypi","name":"demo","version":"2.1.0","found":true,"isMalicious":false,"analysisStatus":"complete","vulnerabilities":%s}]}`, tt.vulnsJSON)
			})
			found, err := DependencyCheck(c, Policy{Dependencies: Block, VulnMinSeverity: tt.minSeverity}, "")(
				t.Context(),
				[]Change{{Path: "requirements.txt", NewOID: "new", After: []byte("demo==2.1.0\n")}},
			)
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if len(found) != tt.wantCount {
				t.Fatalf("got %d findings (%v), want %d", len(found), found, tt.wantCount)
			}
		})
	}
}

func TestMandatoryPackageBlocksCannotBeApproved(t *testing.T) {
	for _, mode := range []Mode{Audit, Warn, BlockWithOverride, Block} {
		for _, approval := range []bool{false, true} {
			b := newDecisionBuilder(Policy{Packages: mode}, approval)
			b.add(Finding{Rule: mandatoryPackageBlock}, Off)
			d := b.finish()
			if !d.Blocked || d.OverridableOnly || len(d.ApprovalRules()) != 0 || !slices.Equal(d.BlockedRules, []string{"packages"}) {
				t.Fatalf("mode %s, approval %t: %+v", mode, approval, d)
			}
		}
	}
}
