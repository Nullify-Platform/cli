package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/nullify-platform/cli/internal/apierror"
	"github.com/nullify-platform/cli/internal/client"
)

func TestClientDo_Success(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Errorf("expected Authorization header, got %q", r.Header.Get("Authorization"))
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer server.Close()

	// The token goes only to the client's own API host, so the request is
	// made there and delivered to the test server underneath.
	client := NewClient("acme.nullify.ai", "test-token", nil)
	client.HTTPClient = &http.Client{Transport: deliverTo(server)}

	result, err := client.do(context.Background(), "GET", client.BaseURL+"/test", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(result) != `{"status":"ok"}` {
		t.Errorf("result = %q, want %q", string(result), `{"status":"ok"}`)
	}
}

func TestClientDo_4xxError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"not found"}`))
	}))
	defer server.Close()

	client := &Client{
		BaseURL:    server.URL,
		Token:      "test-token",
		HTTPClient: server.Client(),
	}

	_, err := client.do(context.Background(), "GET", server.URL+"/missing", nil)
	if err == nil {
		t.Fatal("expected error for 404")
	}

	var apiErr *apierror.APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected *apierror.APIError, got %T: %v", err, err)
	}
	if apiErr.StatusCode != http.StatusNotFound {
		t.Errorf("StatusCode = %d, want %d", apiErr.StatusCode, http.StatusNotFound)
	}
	if !apiErr.IsNotFound() {
		t.Error("expected IsNotFound() to be true")
	}
	if apiErr.Message != "not found" {
		t.Errorf("Message = %q, want %q", apiErr.Message, "not found")
	}
}

func TestClientDo_5xxError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"internal error"}`))
	}))
	defer server.Close()

	client := &Client{
		BaseURL:    server.URL,
		Token:      "test-token",
		HTTPClient: server.Client(),
	}

	_, err := client.do(context.Background(), "GET", server.URL+"/error", nil)
	if err == nil {
		t.Fatal("expected error for 500")
	}

	var apiErr *apierror.APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected *apierror.APIError, got %T: %v", err, err)
	}
	if apiErr.StatusCode != http.StatusInternalServerError {
		t.Errorf("StatusCode = %d, want %d", apiErr.StatusCode, http.StatusInternalServerError)
	}
}

func TestNewClient_DefaultsToRetryingClient(t *testing.T) {
	c := NewClient("acme.nullify.ai", "tok", nil)
	if c.HTTPClient == nil {
		t.Fatal("expected default HTTPClient to be non-nil")
	}
	if c.HTTPClient.Transport == nil {
		t.Fatal("expected default HTTPClient.Transport to be non-nil (retry transport)")
	}
	if c.HTTPClient.Timeout != client.DefaultHTTPTimeout {
		t.Errorf("Timeout = %v, want %v", c.HTTPClient.Timeout, client.DefaultHTTPTimeout)
	}
	if c.BaseURL != "https://api.acme.nullify.ai" {
		t.Errorf("BaseURL = %q, want %q", c.BaseURL, "https://api.acme.nullify.ai")
	}
}

func TestNewClient_WithHTTPClientOverride(t *testing.T) {
	custom := &http.Client{}
	c := NewClient("example.com", "tok", nil, WithHTTPClient(custom))
	if c.HTTPClient != custom {
		t.Error("expected WithHTTPClient to override the default client")
	}
}

// deliverTo sends every request to server, whatever host it names.
func deliverTo(server *httptest.Server) http.RoundTripper {
	return roundTripFunc(func(r *http.Request) (*http.Response, error) {
		out := r.Clone(r.Context())
		target, _ := url.Parse(server.URL)
		out.URL.Scheme, out.URL.Host, out.Host = target.Scheme, target.Host, ""
		return http.DefaultTransport.RoundTrip(out)
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestClientDoRawAndDoJSON_QueryAndAuthSafety(t *testing.T) {
	var (
		gotAuth  string
		gotTags  []string
		gotOrgID []string
		gotCT    string
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotTags = r.URL.Query()["tag"]
		gotOrgID = r.URL.Query()["orgId"]
		gotCT = r.Header.Get("Content-Type")
		w.Header().Set("X-Trace", "trace-1")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	c := NewClient("acme.nullify.ai", "secret-tok", map[string]string{"orgId": "org-default"})
	c.HTTPClient = &http.Client{Transport: deliverTo(server)}

	q := url.Values{}
	q.Add("tag", "alpha")
	q.Add("tag", "beta")
	q.Add("orgId", "org-override-attempt")

	var out struct {
		OK bool `json:"ok"`
	}
	err := c.DoJSON(context.Background(), http.MethodPost, "/manager/sandboxes", q, map[string]string{"a": "b"}, &out)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !out.OK {
		t.Fatal("expected decoded ok=true")
	}
	if gotAuth != "Bearer secret-tok" {
		t.Errorf("Authorization = %q, want Bearer secret-tok", gotAuth)
	}
	if len(gotTags) != 2 || gotTags[0] != "alpha" || gotTags[1] != "beta" {
		t.Errorf("tag query = %v, want [alpha beta]", gotTags)
	}
	if len(gotOrgID) != 1 || gotOrgID[0] != "org-default" {
		t.Errorf("orgId query = %v, want [org-default]", gotOrgID)
	}
	if gotCT != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", gotCT)
	}

	// Plain HTTP base URL must NOT receive bearer token.
	gotAuth = ""
	plainClient := &Client{
		BaseURL:    server.URL,
		Token:      "secret-tok",
		HTTPClient: server.Client(),
	}
	status, body, hdr, err := plainClient.DoRaw(context.Background(), http.MethodGet, "/test", nil, nil, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if status != http.StatusCreated || string(body) != `{"ok":true}` || hdr.Get("X-Trace") != "trace-1" {
		t.Fatalf("unexpected DoRaw response: status=%d body=%q trace=%q", status, string(body), hdr.Get("X-Trace"))
	}
	if gotAuth != "" {
		t.Errorf("plain HTTP request leaked Authorization header: %q", gotAuth)
	}
}

func TestClientDoRaw_DoesNotFollowRedirects(t *testing.T) {
	redirectHits := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/landed", http.StatusFound)
			return
		}
		redirectHits++
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	c := NewClient("acme.nullify.ai", "secret-tok", nil)
	c.HTTPClient = &http.Client{Transport: deliverTo(server)}

	status, _, hdr, err := c.DoRaw(context.Background(), http.MethodGet, "/start", nil, nil, "")
	if err == nil {
		t.Fatal("expected error for 302 redirect")
	}
	if status != http.StatusFound {
		t.Errorf("status = %d, want 302", status)
	}
	if hdr.Get("Location") != "/landed" {
		t.Errorf("Location = %q, want /landed", hdr.Get("Location"))
	}
	if redirectHits != 0 {
		t.Errorf("redirect target was hit %d times, want 0", redirectHits)
	}
	var apiErr *apierror.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusFound {
		t.Fatalf("expected *apierror.APIError(302), got %T: %v", err, err)
	}
}
