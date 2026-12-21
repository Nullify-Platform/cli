package instance

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHostForms(t *testing.T) {
	tests := []struct {
		name         string
		host         string
		selfHosted   bool
		apiHost      string
		key          string
		baseURL      string
		authority    string
		dashboardURL string
	}{
		{
			name:         "nullify.ai instance",
			host:         "acme.nullify.ai",
			apiHost:      "api.acme.nullify.ai",
			key:          "acme.nullify.ai",
			baseURL:      "https://api.acme.nullify.ai",
			authority:    "api.acme.nullify.ai",
			dashboardURL: "https://app.acme.nullify.ai",
		},
		{
			name:         "nullify.ai instance in api form",
			host:         "api.acme.nullify.ai",
			apiHost:      "api.acme.nullify.ai",
			key:          "acme.nullify.ai",
			baseURL:      "https://api.acme.nullify.ai",
			authority:    "api.acme.nullify.ai",
			dashboardURL: "https://app.acme.nullify.ai",
		},
		{
			name:         "router",
			host:         "nullify.ai",
			apiHost:      "api.nullify.ai",
			key:          "nullify.ai",
			baseURL:      "https://api.nullify.ai",
			authority:    "api.nullify.ai",
			dashboardURL: "https://app.nullify.ai",
		},
		{
			name:         "self-hosted API beside the web app",
			host:         "nullify.example.com/api",
			selfHosted:   true,
			apiHost:      "nullify.example.com/api",
			key:          "nullify.example.com/api",
			baseURL:      "https://nullify.example.com/api",
			authority:    "nullify.example.com",
			dashboardURL: "https://nullify.example.com",
		},
		{
			name:         "self-hosted API on its own host",
			host:         "api.nullify.example.com/",
			selfHosted:   true,
			apiHost:      "api.nullify.example.com/",
			key:          "api.nullify.example.com/",
			baseURL:      "https://api.nullify.example.com",
			authority:    "api.nullify.example.com",
			dashboardURL: "https://nullify.example.com",
		},
		{
			name:         "self-hosted API at the root of an in-cluster host",
			host:         "nullify-api:8443/",
			selfHosted:   true,
			apiHost:      "nullify-api:8443/",
			key:          "nullify-api:8443/",
			baseURL:      "https://nullify-api:8443",
			authority:    "nullify-api:8443",
			dashboardURL: "https://nullify-api:8443",
		},
		{
			name:         "self-hosted API under a proxy prefix on a port",
			host:         "tools.example.com:8443/nullify/api",
			selfHosted:   true,
			apiHost:      "tools.example.com:8443/nullify/api",
			key:          "tools.example.com:8443/nullify/api",
			baseURL:      "https://tools.example.com:8443/nullify/api",
			authority:    "tools.example.com:8443",
			dashboardURL: "https://tools.example.com:8443/nullify",
		},
		{
			name:         "self-hosted API path on a nullify.ai name",
			host:         "install.acme.nullify.ai/api",
			selfHosted:   true,
			apiHost:      "install.acme.nullify.ai/api",
			key:          "install.acme.nullify.ai/api",
			baseURL:      "https://install.acme.nullify.ai/api",
			authority:    "install.acme.nullify.ai",
			dashboardURL: "https://install.acme.nullify.ai",
		},
		{
			name:         "self-hosted API path on a nullify.ai api name",
			host:         "api.install.acme.nullify.ai/api",
			selfHosted:   true,
			apiHost:      "api.install.acme.nullify.ai/api",
			key:          "api.install.acme.nullify.ai/api",
			baseURL:      "https://api.install.acme.nullify.ai/api",
			authority:    "api.install.acme.nullify.ai",
			dashboardURL: "https://api.install.acme.nullify.ai",
		},
		{
			name:         "lookalike of nullify.ai is self-hosted",
			host:         "acme.nullify.ai.example.com/api",
			selfHosted:   true,
			apiHost:      "acme.nullify.ai.example.com/api",
			key:          "acme.nullify.ai.example.com/api",
			baseURL:      "https://acme.nullify.ai.example.com/api",
			authority:    "acme.nullify.ai.example.com",
			dashboardURL: "https://acme.nullify.ai.example.com",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.selfHosted, IsSelfHosted(tt.host))
			require.Equal(t, tt.apiHost, APIHost(tt.host))
			require.Equal(t, tt.key, Key(tt.host))
			require.Equal(t, tt.baseURL, BaseURL(tt.host))
			require.Equal(t, tt.authority, Authority(tt.host))
			require.Equal(t, tt.dashboardURL, DashboardURL(tt.host))
		})
	}
}

func TestIsAPIOrigin(t *testing.T) {
	tests := []struct {
		name string
		host string
		url  string
		want bool
	}{
		{name: "nullify.ai API", host: "acme.nullify.ai", url: "https://api.acme.nullify.ai/sast/findings", want: true},
		{name: "nullify.ai API with port 443", host: "acme.nullify.ai", url: "https://api.acme.nullify.ai:443/x", want: true},
		{name: "nullify.ai API in upper case", host: "acme.nullify.ai", url: "https://API.Acme.Nullify.AI/x", want: true},
		{name: "nullify.ai dashboard", host: "acme.nullify.ai", url: "https://app.acme.nullify.ai/x"},
		{name: "nullify.ai API on another port", host: "acme.nullify.ai", url: "https://api.acme.nullify.ai:8443/x"},
		{name: "nullify.ai API over http", host: "acme.nullify.ai", url: "http://api.acme.nullify.ai/x"},
		{name: "nullify.ai API with userinfo", host: "acme.nullify.ai", url: "https://u@api.acme.nullify.ai/x"},
		{name: "self-hosted API path", host: "nullify.example.com/api", url: "https://nullify.example.com/api/sast/findings", want: true},
		{name: "self-hosted API path itself", host: "nullify.example.com/api", url: "https://nullify.example.com/api", want: true},
		{name: "self-hosted web app path", host: "nullify.example.com/api", url: "https://nullify.example.com/settings.json"},
		{name: "self-hosted path that only starts like the API path", host: "nullify.example.com/api", url: "https://nullify.example.com/apiary/x"},
		{name: "self-hosted API host root", host: "api.nullify.example.com/", url: "https://api.nullify.example.com/sast/findings", want: true},
		{name: "self-hosted port", host: "nullify.example.com:8443/api", url: "https://nullify.example.com:8443/api/x", want: true},
		{name: "self-hosted without its port", host: "nullify.example.com:8443/api", url: "https://nullify.example.com/api/x"},
		{name: "self-hosted another host", host: "nullify.example.com/api", url: "https://evil.example.com/api/x"},
		{name: "self-hosted over http", host: "nullify.example.com/api", url: "http://nullify.example.com/api/x"},
		{name: "self-hosted dot-dot out of the API path", host: "nullify.example.com/api", url: "https://nullify.example.com/api/../settings.json"},
		{name: "self-hosted escaped dot-dot out of the API path", host: "nullify.example.com/api", url: "https://nullify.example.com/api/%2e%2e/settings.json"},
		{name: "self-hosted dot segment", host: "nullify.example.com/api", url: "https://nullify.example.com/api/./x"},
		{name: "self-hosted nullify.ai name API path", host: "install.acme.nullify.ai/api", url: "https://install.acme.nullify.ai/api/sast/findings", want: true},
		{name: "self-hosted nullify.ai name web app path", host: "api.install.acme.nullify.ai/api", url: "https://api.install.acme.nullify.ai/settings.json"},
		{name: "self-hosted nullify.ai name api sibling", host: "install.acme.nullify.ai/api", url: "https://api.install.acme.nullify.ai/api/x"},
		{name: "self-hosted dot-dot on an API host root", host: "api.nullify.example.com/", url: "https://api.nullify.example.com/a/../b"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, err := url.Parse(tt.url)
			require.ErrorIs(t, err, nil)
			require.Equal(t, tt.want, IsAPIOrigin(tt.host, u))
		})
	}
}
