package registrycred

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	registry    = "registry.example.com"
	licenseFile = `{"license":{"license_id":"lic-1"},"signature":"c2ln"}`
)

var now = time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)

func TestNewRefusesATokenServiceURLThatIsNotHTTPS(t *testing.T) {
	tests := []struct {
		name    string
		url     string
		wantErr error
	}{
		{name: "https", url: "https://tokens.example.com/", wantErr: nil},
		{name: "http", url: "http://tokens.example.com", wantErr: ErrInvalidTokenServiceURL},
		{name: "user", url: "https://user@tokens.example.com", wantErr: ErrInvalidTokenServiceURL},
		{name: "query", url: "https://tokens.example.com?a=b", wantErr: ErrInvalidTokenServiceURL},
		{name: "empty", url: "", wantErr: ErrInvalidTokenServiceURL},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := New(tt.url)
			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestExchange(t *testing.T) {
	config := `{"auths":{"` + registry + `":{"username":"AWS","password":"token"}}}`
	base64Config := `{"auths":{"` + registry + `":{"auth":"QVdTOnRvaw=="}}}`
	base64RawConfig := `{"auths":{"` + registry + `":{"auth":"QVdTOnRvaw"}}}`
	const other = "other.example.com"
	otherConfig := `{"auths":{"` + other + `":{"username":"AWS","password":"token"}}}`
	receipt := func(host, config string) string {
		return `{"registry":` + quote(host) + `,"expires_at":"2026-12-05T11:00:00Z","docker_config_json":` + quote(config) + `}`
	}
	tests := []struct {
		name             string
		status           int
		body             string
		license          string
		expectedRegistry string
		want             Credential
		wantErr          error
	}{
		{
			name:    "issued",
			status:  http.StatusOK,
			body:    `{"registry":"` + registry + `","username":"AWS","password":"token","expires_at":"2026-12-05T11:00:00Z","docker_config_json":` + quote(config) + `}`,
			license: licenseFile,
			want:    Credential{Registry: registry, ExpiresAt: now.Add(time.Hour), DockerConfigJSON: []byte(config)},
		},
		{name: "a newer licence exists", status: http.StatusOK,
			body:    `{"registry":"` + registry + `","expires_at":"2026-12-05T11:00:00Z","docker_config_json":` + quote(config) + `,"newer_license_id":"lic-2"}`,
			license: licenseFile,
			want:    Credential{Registry: registry, ExpiresAt: now.Add(time.Hour), DockerConfigJSON: []byte(config), NewerLicenseID: "lic-2"}},
		{name: "padded base64 auth", status: http.StatusOK, body: receipt(registry, base64Config), license: licenseFile, expectedRegistry: registry,
			want: Credential{Registry: registry, ExpiresAt: now.Add(time.Hour), DockerConfigJSON: []byte(base64Config)}},
		{name: "unpadded base64 auth", status: http.StatusOK, body: receipt(registry, base64RawConfig), license: licenseFile,
			want: Credential{Registry: registry, ExpiresAt: now.Add(time.Hour), DockerConfigJSON: []byte(base64RawConfig)}},
		{name: "a different registry may be selected when no host is pinned", status: http.StatusOK, body: receipt(other, otherConfig), license: licenseFile,
			want: Credential{Registry: other, ExpiresAt: now.Add(time.Hour), DockerConfigJSON: []byte(otherConfig)}},
		{name: "licence refused", status: http.StatusForbidden, body: `{"error":"the licence has no access to releases; contact Nullify support"}`, license: licenseFile, wantErr: ErrRefused},
		{name: "quota", status: http.StatusTooManyRequests, body: `{"error":"the daily request limit of the licence is reached"}`, license: licenseFile, wantErr: ErrRefused},
		{name: "token service error", status: http.StatusInternalServerError, body: `{"error":"internal"}`, license: licenseFile, wantErr: ErrTokenService},
		{name: "expired credential", status: http.StatusOK, body: `{"registry":"` + registry + `","expires_at":"2026-12-05T09:00:00Z","docker_config_json":` + quote(config) + `}`, license: licenseFile, wantErr: ErrTokenService},
		{name: "login of another registry", status: http.StatusOK, body: `{"registry":"other.example.com","expires_at":"2026-12-05T11:00:00Z","docker_config_json":` + quote(config) + `}`, license: licenseFile, wantErr: ErrTokenService},
		{name: "response registry differs from the configured host", status: http.StatusOK, body: receipt(other, otherConfig), license: licenseFile, expectedRegistry: registry, wantErr: ErrTokenService},
		{name: "registry with a path", status: http.StatusOK, body: receipt(registry+"/nullify", config), license: licenseFile, wantErr: ErrTokenService},
		{name: "null login", status: http.StatusOK, body: receipt(registry, `{"auths":{"`+registry+`":null}}`), license: licenseFile, wantErr: ErrTokenService},
		{name: "empty login", status: http.StatusOK, body: receipt(registry, `{"auths":{"`+registry+`":{}}}`), license: licenseFile, wantErr: ErrTokenService},
		{name: "missing password", status: http.StatusOK, body: receipt(registry, `{"auths":{"`+registry+`":{"username":"AWS"}}}`), license: licenseFile, wantErr: ErrTokenService},
		{name: "malformed auth overrides username and password", status: http.StatusOK, body: receipt(registry, `{"auths":{"`+registry+`":{"auth":"fixture","username":"AWS","password":"token"}}}`), license: licenseFile, wantErr: ErrTokenService},
		{name: "unrelated login also present", status: http.StatusOK, body: receipt(registry, `{"auths":{"`+registry+`":{"username":"AWS","password":"token"},"other.example.com":{}}}`), license: licenseFile, wantErr: ErrTokenService},
		{name: "licence file not JSON", status: http.StatusOK, body: `{}`, license: "not json", wantErr: ErrInvalidLicenseFile},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req tokenRequest
				assert.NoError(t, json.NewDecoder(r.Body).Decode(&req))
				assert.JSONEq(t, licenseFile, string(req.License))
				assert.Equal(t, TokenPath, r.URL.Path)
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			}))
			t.Cleanup(server.Close)
			client := Client{HTTP: server.Client(), BaseURL: server.URL, ExpectedRegistry: tt.expectedRegistry, Now: func() time.Time { return now }}

			got, err := client.Exchange(t.Context(), []byte(tt.license))
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestExchangeSendsTheCredentialAsABearerToken(t *testing.T) {
	config := `{"auths":{"` + registry + `":{"username":"AWS","password":"token"}}}`
	tests := []struct {
		name       string
		credential string
		want       string
	}{
		{name: "credential", credential: "install-credential", want: "Bearer install-credential"},
		{name: "no credential"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got string
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = r.Header.Get("Authorization")
				_, _ = w.Write([]byte(`{"registry":"` + registry + `","expires_at":"2026-12-05T11:00:00Z","docker_config_json":` + quote(config) + `}`))
			}))
			t.Cleanup(server.Close)
			client := Client{HTTP: server.Client(), BaseURL: server.URL, Now: func() time.Time { return now }, Credential: tt.credential}

			_, err := client.Exchange(t.Context(), []byte(licenseFile))
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestExchangeDoesNotFollowARedirect(t *testing.T) {
	tests := []struct {
		name   string
		status int
	}{
		{name: "moved permanently", status: http.StatusMovedPermanently},
		{name: "found", status: http.StatusFound},
		{name: "temporary redirect resends the licence", status: http.StatusTemporaryRedirect},
		{name: "permanent redirect resends the licence", status: http.StatusPermanentRedirect},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var reached atomic.Int32
			elsewhere := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				reached.Add(1)
				_, _ = w.Write([]byte(`{}`))
			}))
			t.Cleanup(elsewhere.Close)
			server := httptest.NewTLSServer(http.RedirectHandler(elsewhere.URL+TokenPath, tt.status))
			t.Cleanup(server.Close)
			client := Client{HTTP: server.Client(), BaseURL: server.URL, Now: func() time.Time { return now }}

			_, err := client.Exchange(t.Context(), []byte(licenseFile))

			require.ErrorIs(t, err, ErrTokenService)
			require.Equal(t, int32(0), reached.Load())
		})
	}
}

func TestExchangeRequestsRegionalRegistryReplica(t *testing.T) {
	const (
		euRegistry = "123456789012.dkr.ecr.eu-central-1.amazonaws.com"
		usRegistry = "123456789012.dkr.ecr.us-east-1.amazonaws.com"
		auRegistry = "123456789012.dkr.ecr.ap-southeast-2.amazonaws.com"
	)
	for _, tt := range []struct {
		name             string
		baseURL          string
		expectedRegistry string
		wantReplica      bool
	}{
		{name: "eu expected registry", baseURL: "https://distribution.nullify.ai", expectedRegistry: euRegistry, wantReplica: true},
		{name: "us expected registry", baseURL: "https://distribution.nullify.ai", expectedRegistry: usRegistry, wantReplica: true},
		{name: "primary expected registry overrides eu base URL", baseURL: "https://distribution.eu.nullify.ai", expectedRegistry: auRegistry, wantReplica: false},
		{name: "eu base URL without expected registry", baseURL: "https://distribution.eu.nullify.ai", wantReplica: true},
		{name: "us base URL without expected registry", baseURL: "https://distribution.us.nullify.ai", wantReplica: true},
		{name: "au base URL without expected registry", baseURL: "https://distribution.au.nullify.ai", wantReplica: false},
		{name: "default base URL without expected registry", baseURL: "https://distribution.nullify.ai", wantReplica: false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client := Client{BaseURL: tt.baseURL, ExpectedRegistry: tt.expectedRegistry}
			require.Equal(t, tt.wantReplica, client.preferRegistryReplica())
		})
	}

	for _, tt := range []struct {
		name             string
		expectedRegistry string
		wantReplica      bool
	}{
		{name: "eu replica sends registry_replica true", expectedRegistry: euRegistry, wantReplica: true},
		{name: "us replica sends registry_replica true", expectedRegistry: usRegistry, wantReplica: true},
		{name: "primary registry omits registry_replica", expectedRegistry: auRegistry, wantReplica: false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var gotBody map[string]any
			config := `{"auths":{"` + tt.expectedRegistry + `":{"username":"AWS","password":"token"}}}`
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.NoError(t, json.NewDecoder(r.Body).Decode(&gotBody))
				_, _ = w.Write([]byte(`{"registry":` + quote(tt.expectedRegistry) + `,"expires_at":"2026-12-05T11:00:00Z","docker_config_json":` + quote(config) + `}`))
			}))
			t.Cleanup(server.Close)
			client := Client{HTTP: server.Client(), BaseURL: server.URL, ExpectedRegistry: tt.expectedRegistry, Now: func() time.Time { return now }}

			cred, err := client.Exchange(t.Context(), []byte(licenseFile))
			require.NoError(t, err)
			require.Equal(t, tt.expectedRegistry, cred.Registry)
			if tt.wantReplica {
				require.Equal(t, true, gotBody["registry_replica"])
			} else {
				_, exists := gotBody["registry_replica"]
				require.False(t, exists)
			}
		})
	}
}

func quote(s string) string {
	raw, _ := json.Marshal(s)
	return string(raw)
}
