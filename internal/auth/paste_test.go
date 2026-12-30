package auth

import (
	"context"
	"io"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

var testSecret = strings.Repeat("ab", 32)

func TestParsePastedCallback(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		want    cliCallback
		wantErr error
	}{
		{name: "the callback address", raw: "http://127.0.0.1:4321/callback?session_id=sid&redemption_secret=" + testSecret + "\n",
			want: cliCallback{SessionID: "sid", RedemptionSecret: testSecret}},
		{name: "localhost", raw: "  http://localhost:4321/callback?redemption_secret=" + testSecret + "&session_id=sid",
			want: cliCallback{SessionID: "sid", RedemptionSecret: testSecret}},
		{name: "a refusal", raw: "http://127.0.0.1:4321/callback?session_id=sid&error=licence_expired", want: cliCallback{SessionID: "sid", Error: "licence_expired"}},
		{name: "another session", raw: "http://127.0.0.1:4321/callback?session_id=other&redemption_secret=" + testSecret, wantErr: errNotCallback},
		{name: "another port", raw: "http://127.0.0.1:9999/callback?session_id=sid&redemption_secret=" + testSecret, wantErr: errNotCallback},
		{name: "another host", raw: "http://evil.example:4321/callback?session_id=sid&redemption_secret=" + testSecret, wantErr: errNotCallback},
		{name: "https", raw: "https://127.0.0.1:4321/callback?session_id=sid&redemption_secret=" + testSecret, wantErr: errNotCallback},
		{name: "another path", raw: "http://127.0.0.1:4321/other?session_id=sid&redemption_secret=" + testSecret, wantErr: errNotCallback},
		{name: "a short secret", raw: "http://127.0.0.1:4321/callback?session_id=sid&redemption_secret=abc", wantErr: errNotCallback},
		{name: "two session ids", raw: "http://127.0.0.1:4321/callback?session_id=sid&session_id=sid&redemption_secret=" + testSecret, wantErr: errNotCallback},
		{name: "not an address", raw: "yes", wantErr: errNotCallback},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parsePastedCallback(tt.raw, "sid", 4321)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestRunOpener(t *testing.T) {
	tests := []struct {
		name    string
		command []string
		wantErr bool
	}{
		{name: "an opener that ends well", command: []string{"true"}},
		{name: "an opener that fails at once", command: []string{"false"}, wantErr: true},
		{name: "an opener that keeps running", command: []string{"sleep", "2"}},
		{name: "an opener that is not installed", command: []string{"no-such-opener-x"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := runOpener(exec.Command(tt.command[0], tt.command[1:]...), 300*time.Millisecond)
			require.Equal(t, tt.wantErr, err != nil, "%v", err)
		})
	}
}

func TestRemoteSession(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
		goos string
		want bool
	}{
		{name: "ssh", env: map[string]string{"SSH_CONNECTION": "10.0.0.1 22 10.0.0.2 22"}, goos: "darwin", want: true},
		{name: "ssh tty", env: map[string]string{"SSH_TTY": "/dev/pts/1"}, goos: "linux", want: true},
		{name: "linux without a display", env: map[string]string{}, goos: "linux", want: true},
		{name: "linux desktop", env: map[string]string{"DISPLAY": ":0"}, goos: "linux", want: false},
		{name: "wayland desktop", env: map[string]string{"WAYLAND_DISPLAY": "wayland-0"}, goos: "linux", want: false},
		{name: "a mac", env: map[string]string{}, goos: "darwin", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, RemoteSession(func(k string) string { return tt.env[k] }, tt.goos))
		})
	}
}

// TestLoginWithNoBrowserTakesAPastedAddress signs in with no browser: the user pastes the callback address, which
// the browser could not load, and then chooses the second organization at the prompt on the same input.
func TestLoginWithNoBrowserTakesAPastedAddress(t *testing.T) {
	user, typed := io.Pipe()
	t.Cleanup(func() { _ = typed.Close() })
	router := fakeRouterLogin(t)
	newRoutedAuthServer(t, func(w http.ResponseWriter, r *http.Request, host, path string) {
		switch path {
		case "/admin/installations":
			_, _ = w.Write([]byte(`{"installations":[` +
				`{"name":"acme-web","provider":{"id":"GitHub","github":{}},"nullifyBaseUrl":"https://` + tenantAPI + `","queryParameters":{"githubOwnerId":"1001001"}},` +
				`{"name":"acme-api","provider":{"id":"GitHub","github":{}},"nullifyBaseUrl":"https://` + tenantAPI + `","queryParameters":{"githubOwnerId":"1001002"}}]}`))
		case "/auth/cli/session":
			rec := &portRecorder{ResponseWriter: w}
			router(rec, r, host, path)
			go func() {
				_, _ = io.WriteString(typed, "not the address\nhttp://127.0.0.1:"+strconv.Itoa(rec.port())+"/callback?session_id=sid&redemption_secret="+testSecret+"\n2\n")
			}()
		default:
			router(w, r, host, path)
		}
	})
	oldVerify, oldOpen := verifyAuthURL, openBrowser
	verifyAuthURL = func(string, string) error { return nil }
	openBrowser = func(string) error { t.Error("the browser opened with NoBrowser set"); return nil }
	t.Cleanup(func() { verifyAuthURL, openBrowser = oldVerify, oldOpen })

	err := LoginWith(context.Background(), tenantHost, InstallationPicker{Interactive: true, Out: io.Discard}, LoginOptions{NoBrowser: true, In: user})

	require.NoError(t, err)
	creds, err := LoadCredentials()
	require.NoError(t, err)
	require.Equal(t, "router-access", creds[CredentialKey(routerAPI)].AccessToken)
	require.Equal(t, map[string]string{"githubOwnerId": "1001002"}, creds[CredentialKey(routerAPI)].QueryParameters)
}

// portRecorder keeps the body that the fake session endpoint writes, to read the callback port from it.
type portRecorder struct {
	http.ResponseWriter
	body strings.Builder
}

func (p *portRecorder) Write(b []byte) (int, error) {
	p.body.Write(b)
	return p.ResponseWriter.Write(b)
}

func (p *portRecorder) port() int {
	_, rest, _ := strings.Cut(p.body.String(), "127.0.0.1:")
	digits, _, _ := strings.Cut(rest, "/")
	n, _ := strconv.Atoi(digits)
	return n
}
