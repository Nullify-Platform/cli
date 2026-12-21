package agentlink

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCredentialsRenewAtHalfLife(t *testing.T) {
	issued := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	life := 30 * 24 * time.Hour
	tests := []struct {
		name        string
		now         time.Time
		renewStatus int
		wantErr     error
		wantToken   string
		wantRenews  int
	}{
		{name: "young token is kept", now: issued.Add(life / 4), renewStatus: http.StatusOK, wantErr: nil, wantToken: "host-token", wantRenews: 0},
		{name: "token past half-life rotates", now: issued.Add(life/2 + time.Hour), renewStatus: http.StatusOK, wantErr: nil, wantToken: "host-token-2", wantRenews: 1},
		{name: "revoked host stops", now: issued.Add(life/2 + time.Hour), renewStatus: http.StatusUnauthorized, wantErr: ErrRevoked, wantToken: "host-token", wantRenews: 1},
		{name: "expired token is not sent", now: issued.Add(life + time.Second), renewStatus: http.StatusOK, wantErr: ErrExpired, wantToken: "host-token", wantRenews: 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			renews := 0
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				require.Equal(t, "/manager/agent-hosts/renew", r.URL.Path)
				require.Equal(t, "Bearer host-token", r.Header.Get("Authorization"))
				renews++
				w.WriteHeader(tc.renewStatus)
				_ = json.NewEncoder(w).Encode(HostToken{HostID: "host-1", HostToken: "host-token-2", ExpiresAt: tc.now.Add(life)})
			}))
			defer srv.Close()
			host := strings.TrimPrefix(srv.URL, "https://")
			store := Store{Dir: t.TempDir()}
			e := Enrolment{Instance: host, HostID: "host-1", Kind: KindServer, Token: "host-token", IssuedAt: issued, ExpiresAt: issued.Add(life)}
			require.NoError(t, store.Save(e))

			creds := NewCredentials(store, &API{Host: host, HTTP: srv.Client()}, e)
			creds.now = func() time.Time { return tc.now }

			require.ErrorIs(t, creds.MaybeRenew(context.Background()), tc.wantErr)
			require.Equal(t, tc.wantRenews, renews)
			saved, err := store.Load(host)
			require.NoError(t, err)
			require.Equal(t, tc.wantToken, saved.Token)
			require.Equal(t, tc.wantToken, creds.Enrolment().Token)
		})
	}
}

func TestStoreKeepsHostTokensPrivate(t *testing.T) {
	store := Store{Dir: filepath.Join(t.TempDir(), "agent")}
	require.NoError(t, store.Save(Enrolment{Instance: "acme.nullify.ai", HostID: "host-1", Kind: KindLaptop, Token: "secret"}))

	dir, err := os.Stat(store.Dir)
	require.NoError(t, err)
	file, err := os.Stat(filepath.Join(store.Dir, "host.json"))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o700), dir.Mode().Perm())
	require.Equal(t, os.FileMode(0o600), file.Mode().Perm())
}

func TestAllowedRoot(t *testing.T) {
	base := t.TempDir()
	base, err := filepath.EvalSymlinks(base)
	require.NoError(t, err)
	repos := filepath.Join(base, "repos")
	repo := filepath.Join(repos, "app")
	other := filepath.Join(base, "secrets")
	require.NoError(t, os.MkdirAll(repo, 0o755))
	require.NoError(t, os.MkdirAll(other, 0o755))
	require.NoError(t, os.Symlink(other, filepath.Join(repo, "escape")))

	tests := []struct {
		name  string
		roots []string
		dir   string
		want  string
	}{
		{name: "no roots refuse everything", roots: nil, dir: repo, want: ""},
		{name: "directory under a root", roots: []string{repos}, dir: repo, want: repos},
		{name: "the root itself", roots: []string{repo}, dir: repo, want: repo},
		{name: "the deepest of two roots", roots: []string{repos, repo, base}, dir: repo, want: repo},
		{name: "sibling with a shared prefix", roots: []string{filepath.Join(repos, "ap")}, dir: repo, want: ""},
		{name: "symbolic link out of the root", roots: []string{repo}, dir: filepath.Join(repo, "escape"), want: ""},
		{name: "dot dot out of the root", roots: []string{repo}, dir: filepath.Join(repo, "..", "..", "secrets"), want: ""},
		{name: "relative directory", roots: []string{repo}, dir: "repos/app", want: ""},
		{name: "missing directory", roots: []string{repo}, dir: filepath.Join(repo, "missing"), want: ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, AllowedRoot(tc.roots, tc.dir))
			require.Equal(t, tc.want != "", RootAllowed(tc.roots, tc.dir))
		})
	}
}

func TestCredentialsRenewOnceWhenManyCallersRenewAtOnce(t *testing.T) {
	issued := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	life := 30 * 24 * time.Hour
	now := issued.Add(life/2 + time.Hour)
	tests := []struct {
		name       string
		callers    int
		wantRenews int32
	}{
		{name: "one caller", callers: 1, wantRenews: 1},
		{name: "eight callers at once", callers: 8, wantRenews: 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var renews atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := renews.Add(1)
				time.Sleep(50 * time.Millisecond)
				_ = json.NewEncoder(w).Encode(HostToken{HostID: "host-1", HostToken: "host-token-" + strconv.Itoa(int(n)+1), ExpiresAt: now.Add(life)})
			}))
			defer srv.Close()
			host := strings.TrimPrefix(srv.URL, "https://")
			store := Store{Dir: t.TempDir()}
			e := Enrolment{Instance: host, HostID: "host-1", Kind: KindServer, Token: "host-token", IssuedAt: issued, ExpiresAt: issued.Add(life)}
			require.NoError(t, store.Save(e))
			creds := NewCredentials(store, &API{Host: host, HTTP: srv.Client()}, e)
			creds.now = func() time.Time { return now }

			var wg sync.WaitGroup
			for range tc.callers {
				wg.Go(func() { require.NoError(t, creds.MaybeRenew(context.Background())) })
			}
			wg.Wait()

			saved, err := store.Load(host)
			require.NoError(t, err)
			require.Equal(t, tc.wantRenews, renews.Load())
			require.Equal(t, "host-token-2", saved.Token)
			require.Equal(t, "host-token-2", creds.Enrolment().Token)
		})
	}
}

func TestCredentialsSaveARenewedTokenAgainAfterAFailedSave(t *testing.T) {
	issued := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	life := 30 * 24 * time.Hour
	now := issued.Add(life/2 + time.Hour)
	type store struct {
		before, after func(t *testing.T, dir string)
	}
	nothing := func(*testing.T, string) {}
	stores := map[string]store{
		"works": {before: nothing, after: nothing},
		"fails": {
			before: func(t *testing.T, dir string) {
				require.NoError(t, os.Rename(filepath.Join(dir, "host.json"), filepath.Join(dir, "host.json.kept")))
				require.NoError(t, os.MkdirAll(filepath.Join(dir, "host.json", "block"), 0o700))
			},
			after: func(t *testing.T, dir string) {
				require.NoError(t, os.RemoveAll(filepath.Join(dir, "host.json")))
				require.NoError(t, os.Rename(filepath.Join(dir, "host.json.kept"), filepath.Join(dir, "host.json")))
			},
		},
	}
	tests := []struct {
		name         string
		steps        []string
		wantErrs     []bool
		wantRenews   int32
		wantSaved    string
		wantInMemory string
	}{
		{name: "the save works", steps: []string{"works"}, wantErrs: []bool{false}, wantRenews: 1, wantSaved: "host-token-2", wantInMemory: "host-token-2"},
		{name: "the save fails and the new token stays in use", steps: []string{"fails"}, wantErrs: []bool{true}, wantRenews: 1, wantSaved: "host-token", wantInMemory: "host-token-2"},
		{name: "the next call saves the token", steps: []string{"fails", "works"}, wantErrs: []bool{true, false}, wantRenews: 1, wantSaved: "host-token-2", wantInMemory: "host-token-2"},
		{name: "a later call saves the token", steps: []string{"fails", "fails", "works"}, wantErrs: []bool{true, true, false}, wantRenews: 1, wantSaved: "host-token-2", wantInMemory: "host-token-2"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var renews atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				renews.Add(1)
				_ = json.NewEncoder(w).Encode(HostToken{HostID: "host-1", HostToken: "host-token-2", ExpiresAt: now.Add(life)})
			}))
			defer srv.Close()
			host := strings.TrimPrefix(srv.URL, "https://")
			st := Store{Dir: t.TempDir()}
			e := Enrolment{Instance: host, HostID: "host-1", Kind: KindServer, Token: "host-token", IssuedAt: issued, ExpiresAt: issued.Add(life)}
			require.NoError(t, st.Save(e))
			creds := NewCredentials(st, &API{Host: host, HTTP: srv.Client()}, e)
			creds.now = func() time.Time { return now }

			gotErrs := []bool{}
			for _, step := range tc.steps {
				stores[step].before(t, st.Dir)
				gotErrs = append(gotErrs, creds.MaybeRenew(context.Background()) != nil)
				stores[step].after(t, st.Dir)
			}

			saved, err := st.Load(host)
			require.NoError(t, err)
			require.Equal(t, tc.wantErrs, gotErrs)
			require.Equal(t, tc.wantRenews, renews.Load())
			require.Equal(t, tc.wantSaved, saved.Token)
			require.Equal(t, tc.wantInMemory, creds.Enrolment().Token)
		})
	}
}

func TestDefaultInstanceGetsTheSessionsStartedOnThisMachine(t *testing.T) {
	acme := Enrolment{Instance: "acme.nullify.ai"}
	other := Enrolment{Instance: "other.nullify.ai"}
	tests := []struct {
		name       string
		chosen     string
		enrolments []Enrolment
		want       string
	}{
		{name: "the chosen instance", chosen: "other.nullify.ai", enrolments: []Enrolment{acme, other}, want: "other.nullify.ai"},
		{name: "the only enrolment when none is chosen", chosen: "", enrolments: []Enrolment{acme}, want: "acme.nullify.ai"},
		{name: "the only enrolment left after the chosen one is removed", chosen: "other.nullify.ai", enrolments: []Enrolment{acme}, want: "acme.nullify.ai"},
		{name: "no instance of several when none is chosen", chosen: "", enrolments: []Enrolment{acme, other}, want: ""},
		{name: "no instance of several when the chosen one is removed", chosen: "gone.nullify.ai", enrolments: []Enrolment{acme, other}, want: ""},
		{name: "no instance when nothing is enrolled", chosen: "acme.nullify.ai", enrolments: nil, want: ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, DefaultInstance(Config{DefaultInstance: tc.chosen}, tc.enrolments))
		})
	}
}
