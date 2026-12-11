package review

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestContextReadsTheFindingsOfTheRepositoryOnly(t *testing.T) {
	const repositories = `{"repositories":[
		{"id":"r1","owner":"acme","repository":"payments","repositoryId":"101","isEnrolled":true},
		{"id":"r2","owner":"other","repository":"payments","repositoryId":"202","isEnrolled":true}],"nextToken":""}`
	findings := map[string]string{
		"101": `{"findings":[{"id":"f1","filePath":"src/app.js","startLine":3,"severity":"high","title":"SQL injection","repository":"payments"}]}`,
		"202": `{"findings":[{"id":"f2","filePath":"src/app.js","startLine":9,"severity":"low","title":"Other owner's finding","repository":"payments"}]}`,
		"":    `{"findings":[{"id":"f1","filePath":"src/app.js","startLine":3,"severity":"high","title":"SQL injection","repository":"payments"},{"id":"f2","filePath":"src/app.js","startLine":9,"severity":"low","title":"Other owner's finding","repository":"payments"}]}`,
	}
	tests := []struct {
		name         string
		repo         string
		want         []ExistingFinding
		wantRequests []string
	}{
		{name: "a monitored repository", repo: "github.com/acme/payments",
			want: []ExistingFinding{{Type: findingTypeSAST, ID: "f1", Severity: "HIGH", File: "src/app.js", Line: 3, Title: "SQL injection"}},
			wantRequests: []string{"/admin/repositories search=payments", "/sast/findings/detailed repositoryId=101",
				"/secrets/credentials/findings/detailed repositoryId=101"}},
		{name: "a fork with the same name that the organisation does not monitor", repo: "github.com/evil/payments",
			wantRequests: []string{"/admin/repositories search=payments"}},
		{name: "a change with no repository"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var mu sync.Mutex
			var requests []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				q := r.URL.Query()
				mu.Lock()
				defer mu.Unlock()
				switch r.URL.Path {
				case "/admin/repositories":
					requests = append(requests, r.URL.Path+" search="+q.Get("search"))
					_, _ = w.Write([]byte(repositories))
				case "/sast/findings/detailed":
					requests = append(requests, r.URL.Path+" repositoryId="+q.Get("repositoryId"))
					_, _ = w.Write([]byte(findings[q.Get("repositoryId")]))
				default:
					requests = append(requests, r.URL.Path+" repositoryId="+q.Get("repositoryId"))
					_, _ = w.Write([]byte(`{"findings":[]}`))
				}
			}))
			t.Cleanup(srv.Close)
			src := NewAPIContextSource(srv.Client(), srv.URL, map[string]string{"githubOwner": "acme"})

			got, err := src.Context(context.Background(), Scope{Repo: tt.repo, Files: []ChangedFile{{Path: "src/app.js", Status: "M"}}})

			require.ErrorIs(t, err, nil)
			require.Equal(t, tt.want, got.Findings)
			require.ElementsMatch(t, tt.wantRequests, requests)
		})
	}
}
