package bundle

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/release"
)

// loginRegistry is a registry whose logins live one hour, with the token
// service that issues them. Each blob that it serves takes ten minutes.
type loginRegistry struct {
	mu      sync.Mutex
	now     time.Time
	issued  int
	expires time.Time
	refused int
	// status is the answer to a login that ended.
	status int
	// hideExpiry leaves the end of the login out of the answer.
	hideExpiry bool
	// logins is the number of logins that the service issues.
	logins int
}

func (l *loginRegistry) time() time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.now
}

func (l *loginRegistry) registry(next http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		_, password, ok := r.BasicAuth()
		valid := password == fmt.Sprintf("login-%d", l.issued) && l.now.Before(l.expires)
		switch {
		case ok && !valid:
			l.refused++
		case ok && strings.Contains(r.URL.Path, "/blobs/"):
			l.now = l.now.Add(10 * time.Minute)
		}
		l.mu.Unlock()

		switch {
		case !ok:
			w.Header().Set("WWW-Authenticate", `Basic realm="registry"`)
			w.WriteHeader(http.StatusUnauthorized)
		case !valid:
			w.WriteHeader(l.status)
		default:
			next.ServeHTTP(w, r)
		}
	}
}

func (l *loginRegistry) token(host string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.issued == l.logins {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		l.issued++
		l.expires = l.now.Add(time.Hour)
		answer := map[string]any{"registry": host, "username": "user", "password": fmt.Sprintf("login-%d", l.issued)}
		if !l.hideExpiry {
			answer["expires_at"] = l.expires
		}
		_ = json.NewEncoder(w).Encode(answer)
	}
}

func TestMirrorReleaseOutlivesTheRegistryLogin(t *testing.T) {
	m := &release.Manifest{Version: "1.3.0", Chart: release.Chart{Reference: "oci://registry.example.com/nullify/charts/nullify"}}
	backend := registry.New()
	open := httptest.NewServer(backend)
	t.Cleanup(open.Close)
	for i := range 12 {
		image, err := random.Image(64, 1)
		require.NoError(t, err)
		name := fmt.Sprintf("service-%d", i)
		push(t, release.Registry{Host: strings.TrimPrefix(open.URL, "http://"), Insecure: true}, "nullify/"+name+":1.3.0", image)
		m.Images = append(m.Images, release.Image{Name: name, Digest: digestOf(t, image)})
	}
	chart, err := random.Image(64, 1)
	require.NoError(t, err)
	push(t, release.Registry{Host: strings.TrimPrefix(open.URL, "http://"), Insecure: true}, "nullify/charts/nullify:1.3.0", chart)
	m.Chart.Digest = digestOf(t, chart)

	tests := []struct {
		name    string
		service *loginRegistry
		// wantAll is true when the copy has every image and the chart.
		wantAll bool
		wantErr error
		// wantRefused is true when the registry refuses at least one read.
		wantRefused bool
	}{
		{name: "a login that names its end is renewed before it ends", service: &loginRegistry{logins: 20, status: http.StatusUnauthorized}, wantAll: true},
		{name: "a login refused with 401 is renewed once", service: &loginRegistry{logins: 20, status: http.StatusUnauthorized, hideExpiry: true}, wantAll: true, wantRefused: true},
		{name: "a login refused with 403 is renewed once", service: &loginRegistry{logins: 20, status: http.StatusForbidden, hideExpiry: true}, wantAll: true, wantRefused: true},
		{name: "a licence that gets no new login stops the copy", service: &loginRegistry{logins: 1, status: http.StatusForbidden}, wantErr: release.ErrForbidden},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			service := tt.service
			service.now = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
			source := httptest.NewServer(service.registry(backend))
			t.Cleanup(source.Close)
			tokens := httptest.NewTLSServer(service.token(strings.TrimPrefix(source.URL, "http://")))
			t.Cleanup(tokens.Close)
			client, err := release.NewClient(tokens.URL, release.Credentials{Credential: "credential"}, tokens.Client())
			require.NoError(t, err)
			channel := &release.Channel{Client: client, Now: service.time, Registry: func(token release.RegistryToken) release.Registry {
				from := release.RegistryFromToken(token)
				from.Insecure = true
				return from
			}}
			m.Registries.Distribution = strings.TrimPrefix(source.URL, "http://")
			from, err := channel.SourceRegistry(t.Context(), m)
			require.NoError(t, err)

			mirrored, err := MirrorRelease(context.Background(), m, from, Target{Registry: newRegistry(t)})

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantAll, len(mirrored) == len(m.Images)+1)
			require.Equal(t, tt.wantRefused, service.refused > 0)
		})
	}
}
