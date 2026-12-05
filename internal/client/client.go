package client

import (
	"net/http"
	"time"

	"github.com/nullify-platform/cli/internal/instance"
)

// HTTPClient defines the interface for making HTTP requests.
type HTTPClient interface {
	Do(req *http.Request) (*http.Response, error)
}

// NullifyClient wraps an HTTP client configured for the Nullify API.
type NullifyClient struct {
	Host       string
	BaseURL    string
	Token      string
	HttpClient HTTPClient
}

// NewNullifyClient creates a client for the given host with bearer token auth.
func NewNullifyClient(nullifyHost string, token string) *NullifyClient {
	httpClient := &http.Client{
		Timeout: 30 * time.Second,
		Transport: NewRetryTransport(&authTransport{
			nullifyHost: nullifyHost,
			token:       token,
			transport:   http.DefaultTransport,
		}),
	}

	return &NullifyClient{
		Host:       nullifyHost,
		BaseURL:    instance.BaseURL(nullifyHost),
		Token:      token,
		HttpClient: httpClient,
	}
}
