package lib

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseCustomerDomain(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{
			name:  "just customer name",
			input: "acme",
			want:  "api.acme.nullify.ai",
		},
		{
			name:  "customer.nullify.ai",
			input: "acme.nullify.ai",
			want:  "api.acme.nullify.ai",
		},
		{
			name:  "full api host",
			input: "api.acme.nullify.ai",
			want:  "api.acme.nullify.ai",
		},
		{
			name:  "with https scheme",
			input: "https://api.acme.nullify.ai",
			want:  "api.acme.nullify.ai",
		},
		{
			name:    "empty input",
			input:   "",
			wantErr: true,
		},
		{
			name:  "self-hosted host without a path is the API root",
			input: "acme.example.com",
			want:  "acme.example.com/",
		},
		{
			name:  "self-hosted URL with scheme",
			input: "https://Nullify.Example.com",
			want:  "nullify.example.com/",
		},
		{
			name:  "self-hosted API base URL",
			input: "https://nullify.example.com/api/",
			want:  "nullify.example.com/api",
		},
		{
			name:  "self-hosted API under a proxy prefix",
			input: "https://tools.example.com/nullify/api",
			want:  "tools.example.com/nullify/api",
		},
		{
			name:  "self-hosted API on its own host",
			input: "api.nullify.example.com",
			want:  "api.nullify.example.com/",
		},
		{
			name:  "self-hosted API at the root of another host",
			input: "https://nullify-api.example.com/",
			want:  "nullify-api.example.com/",
		},
		{
			name:  "self-hosted with a port",
			input: "https://nullify.example.com:8443",
			want:  "nullify.example.com:8443/",
		},
		{
			name:  "self-hosted with the default port",
			input: "https://nullify.example.com:443/api",
			want:  "nullify.example.com/api",
		},
		{
			name:  "self-hosted canonical form is kept",
			input: "nullify.example.com:8443/api",
			want:  "nullify.example.com:8443/api",
		},
		{
			name:    "self-hosted over http",
			input:   "http://nullify.example.com",
			wantErr: true,
		},
		{
			name:    "self-hosted dashboard URL is not an API base URL",
			input:   "https://nullify.example.com/findings",
			wantErr: true,
		},
		{
			name:    "self-hosted with a query",
			input:   "https://nullify.example.com/api?x=1",
			wantErr: true,
		},
		{
			name:    "self-hosted with a dot-dot segment",
			input:   "https://nullify.example.com/../api",
			wantErr: true,
		},
		{
			name:    "self-hosted with an invalid port",
			input:   "https://nullify.example.com:70000",
			wantErr: true,
		},
		{
			name:  "in-cluster host name with a port and path",
			input: "https://nullify-internal:8443/api",
			want:  "nullify-internal:8443/api",
		},
		{
			name:  "in-cluster host name with an API path",
			input: "https://nullify-api/api/",
			want:  "nullify-api/api",
		},
		{
			name:  "API path on a nullify.ai name is self-hosted",
			input: "https://install.acme.nullify.ai/api",
			want:  "install.acme.nullify.ai/api",
		},
		{
			name:  "API path with a trailing slash on a nullify.ai api name",
			input: "https://api.install.acme.nullify.ai/api/",
			want:  "api.install.acme.nullify.ai/api",
		},
		{
			name:  "stored API path on a nullify.ai name reads back the same",
			input: "install.acme.nullify.ai/api",
			want:  "install.acme.nullify.ai/api",
		},
		{
			name:  "API path on a router name is self-hosted",
			input: "https://router.dev.nullify.ai/api",
			want:  "router.dev.nullify.ai/api",
		},
		{
			name:    "API path on a nullify.ai name over http",
			input:   "http://install.acme.nullify.ai/api",
			wantErr: true,
		},
		{
			name:  "customer name with the root path",
			input: "https://acme/",
			want:  "api.acme.nullify.ai",
		},
		{
			name:  "customer name with a dashboard path",
			input: "acme/dashboard",
			want:  "api.acme.nullify.ai",
		},
		{
			name:  "customer name over http",
			input: "http://acme/",
			want:  "api.acme.nullify.ai",
		},
		{
			name:    "customer name with the default port",
			input:   "acme:443",
			wantErr: true,
		},
		{
			name:  "in-cluster host name with a port",
			input: "nullify-api:8443",
			want:  "nullify-api:8443/",
		},
		{
			name:  "customer name with a scheme",
			input: "https://acme",
			want:  "api.acme.nullify.ai",
		},
		{
			name:    "in-cluster host name over http",
			input:   "http://nullify-api:8443",
			wantErr: true,
		},
		{
			name:    "nullify.ai instance with a port",
			input:   "acme.nullify.ai:8443",
			wantErr: true,
		},
		{
			name:  "router bare host",
			input: "nullify.ai",
			want:  "api.nullify.ai",
		},
		{
			name:  "router app host",
			input: "app.nullify.ai",
			want:  "api.nullify.ai",
		},
		{
			name:  "router api host",
			input: "api.nullify.ai",
			want:  "api.nullify.ai",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseCustomerDomain(tt.input)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestSanitizeNullifyHost(t *testing.T) {
	tests := []struct {
		name         string
		inputHost    string
		expectedHost string
		wantErr      bool
	}{
		{
			name:         "valid input host",
			inputHost:    "api.example.nullify.ai",
			expectedHost: "example.nullify.ai",
			wantErr:      false,
		},
		{
			name:         "input host with scheme, path and query params",
			inputHost:    "https://api.example.nullify.ai/path?query=param",
			expectedHost: "example.nullify.ai",
			wantErr:      false,
		},
		{
			name:         "input host with invalid scheme",
			inputHost:    "random://api.example.nullify.ai",
			expectedHost: "example.nullify.ai",
			wantErr:      false,
		},
		{
			name:         "bare host without api prefix",
			inputHost:    "acme.nullify.ai",
			expectedHost: "acme.nullify.ai",
			wantErr:      false,
		},
		{
			name:         "bare host with scheme",
			inputHost:    "https://acme.nullify.ai",
			expectedHost: "acme.nullify.ai",
			wantErr:      false,
		},
		{
			name:         "router bare host",
			inputHost:    "nullify.ai",
			expectedHost: "nullify.ai",
		},
		{
			name:         "router api host",
			inputHost:    "api.nullify.ai",
			expectedHost: "nullify.ai",
		},
		{
			name:         "router app host with scheme and path",
			inputHost:    "https://app.nullify.ai/dashboard?tab=1",
			expectedHost: "nullify.ai",
		},
		{
			name:         "router host in upper case",
			inputHost:    "HTTPS://API.NULLIFY.AI",
			expectedHost: "nullify.ai",
		},
		{
			name:         "tenant dashboard host is not the router",
			inputHost:    "app.acme.nullify.ai",
			expectedHost: "acme.nullify.ai",
		},
		{
			name:         "pasted tenant dashboard URL",
			inputHost:    "https://app.acme.nullify.ai/findings?tab=open",
			expectedHost: "acme.nullify.ai",
		},
		{
			name:         "self-hosted install keeps its api host",
			inputHost:    "https://api.nullify.example.com",
			expectedHost: "api.nullify.example.com/",
		},
		{
			name:         "self-hosted install keeps its API path",
			inputHost:    "https://tools.example.com/nullify/api/",
			expectedHost: "tools.example.com/nullify/api",
		},
		{
			name:         "self-hosted install on a nullify.ai name keeps its API path",
			inputHost:    "https://install.acme.nullify.ai/api",
			expectedHost: "install.acme.nullify.ai/api",
		},
		{
			name:         "input host with invalid scheme delimiter",
			inputHost:    "random:/|api.example.nullify.ai",
			expectedHost: "",
			wantErr:      true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			actualHost, err := SanitizeNullifyHost(tt.inputHost)
			require.Equal(t, tt.wantErr, err != nil, tt.name)
			require.Equal(t, tt.expectedHost, actualHost, tt.name)
		})
	}
}
