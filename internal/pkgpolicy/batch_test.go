package pkgpolicy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/stretchr/testify/require"
)

func TestCheckManagerAsksForAllPackagesAtOnce(t *testing.T) {
	pkgs := []Package{
		{Ecosystem: EcosystemNPM, Name: "lodash", Version: "4.17.21"},
		{Ecosystem: EcosystemNPM, Name: "evil", Version: "1.0.0"},
		{Ecosystem: EcosystemGo, Name: "example.org/evil"},
		{Ecosystem: EcosystemGo, Name: "example.org/fine"},
		{Ecosystem: EcosystemNPM, Name: "git", Problem: problemNotRegistry},
	}
	const single = "GET /pkgfirewall/exception-requests/explain"
	const batch = "POST /pkgfirewall/exception-requests/explain-batch"
	for _, tc := range []struct {
		name        string
		batchStatus int
		wantBatch   int32
		wantSingle  int32
		want        map[string]Status
	}{
		{name: "one request", batchStatus: http.StatusOK, wantBatch: 1,
			want: map[string]Status{"lodash": StatusAllowed, "evil": StatusBlocked, "example.org/evil": StatusBlocked, "example.org/fine": StatusUnchecked, "git": StatusUnverified}},
		{name: "a server with no batch route", batchStatus: http.StatusNotFound, wantBatch: 1, wantSingle: 4,
			want: map[string]Status{"lodash": StatusAllowed, "evil": StatusBlocked, "example.org/evil": StatusBlocked, "example.org/fine": StatusUnchecked, "git": StatusUnverified}},
		{name: "a server in trouble gets one more try and one probe, not a request for each package", batchStatus: http.StatusInternalServerError, wantBatch: 2, wantSingle: 1,
			want: map[string]Status{"lodash": StatusUnchecked, "evil": StatusUnchecked, "example.org/evil": StatusUnchecked, "example.org/fine": StatusUnchecked, "git": StatusUnverified}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var batches, singles atomic.Int32
			actions := map[string]string{"lodash": "allow", "evil": "block", "example.org/evil": "block", "example.org/fine": "allow"}
			mux := http.NewServeMux()
			mux.HandleFunc(batch, func(w http.ResponseWriter, r *http.Request) {
				batches.Add(1)
				var in struct {
					Packages []struct{ Ecosystem, Name, Version string }
				}
				require.NoError(t, json.NewDecoder(r.Body).Decode(&in))
				results := make([]map[string]any, len(in.Packages))
				for i, p := range in.Packages {
					results[i] = map[string]any{"decision": map[string]any{"ecosystem": p.Ecosystem, "name": p.Name, "packageVersion": p.Version, "action": actions[p.Name]}}
				}
				w.WriteHeader(tc.batchStatus)
				_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
			})
			mux.HandleFunc(single, func(w http.ResponseWriter, r *http.Request) {
				singles.Add(1)
				q := r.URL.Query()
				_ = json.NewEncoder(w).Encode(map[string]any{"ecosystem": q.Get("ecosystem"), "name": q.Get("name"), "packageVersion": q.Get("version"), "action": actions[q.Get("name")]})
			})
			srv := httptest.NewServer(mux)
			defer srv.Close()
			client := &api.Client{BaseURL: srv.URL, HTTPClient: srv.Client()}
			checker := NewChecker(Config{Explainer: APIExplainer{Client: func(context.Context) (*api.Client, error) { return client, nil }}})

			report := checker.CheckManager(t.Context(), pkgs, "npm")

			got := map[string]Status{}
			for _, v := range report.Verdicts {
				got[v.Package.Name] = v.Status
			}
			require.Equal(t, tc.want, got)
			require.Equal(t, tc.wantBatch, batches.Load())
			require.Equal(t, tc.wantSingle, singles.Load())
		})
	}
}

func TestBatchAnswersMustMatchThePackages(t *testing.T) {
	lodash := Package{Ecosystem: EcosystemNPM, Name: "lodash", Version: "4.17.21"}
	match := Decision{Ecosystem: "npm", Name: "lodash", PackageVersion: "4.17.21", Action: "allow"}
	other := match
	other.Name = "zod"
	unknown := match
	unknown.Action = "maybe"
	for _, tc := range []struct {
		name    string
		answer  BatchAnswer
		want    Decision
		wantErr error
	}{
		{name: "the package", answer: BatchAnswer{Decision: match}, want: match},
		{name: "another package", answer: BatchAnswer{Decision: other}, wantErr: ErrFirewall},
		{name: "an unknown action", answer: BatchAnswer{Decision: unknown}, wantErr: ErrFirewall},
		{name: "a problem", answer: BatchAnswer{Problem: "not valid"}, wantErr: ErrFirewall},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := checkedDecision(lodash, tc.answer)

			require.ErrorIs(t, err, tc.wantErr)
			require.Equal(t, tc.want, got)
		})
	}
}
