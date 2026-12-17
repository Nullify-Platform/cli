package apierror

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestIsGatewayForbidden(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		want   bool
	}{
		{name: "authorizer deny", status: http.StatusForbidden, body: `{"message":"Forbidden"}`, want: true},
		{name: "authorizer deny with newline", status: http.StatusForbidden, body: "{\"message\":\"Forbidden\"}\n", want: true},
		{name: "handler permission error", status: http.StatusForbidden, body: `{"error":"missing permission finding:write"}`},
		{name: "other message", status: http.StatusForbidden, body: `{"message":"not hosted on this instance"}`},
		{name: "extra fields", status: http.StatusForbidden, body: `{"message":"Forbidden","code":"x"}`},
		{name: "not json", status: http.StatusForbidden, body: `Forbidden`},
		{name: "401", status: http.StatusUnauthorized, body: `{"message":"Forbidden"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsGatewayForbidden(tt.status, []byte(tt.body)); got != tt.want {
				t.Errorf("IsGatewayForbidden(%d, %q) = %v, want %v", tt.status, tt.body, got, tt.want)
			}
		})
	}
}

func TestIsGatewayRouteMissing(t *testing.T) {
	tests := []struct {
		name string
		err  *APIError
		want bool
	}{
		{name: "no such route", err: &APIError{StatusCode: http.StatusNotFound, Message: `{"message":"Not Found"}`}, want: true},
		{name: "no such route with newline", err: &APIError{StatusCode: http.StatusNotFound, Message: "{\"message\":\"Not Found\"}\n"}, want: true},
		{name: "handler not found", err: &APIError{StatusCode: http.StatusNotFound, Message: "pkgfirewall: package firewall is not enabled for this tenant"}},
		{name: "other message", err: &APIError{StatusCode: http.StatusNotFound, Message: `{"message":"Missing"}`}},
		{name: "extra fields", err: &APIError{StatusCode: http.StatusNotFound, Message: `{"message":"Not Found","code":"x"}`}},
		{name: "403", err: &APIError{StatusCode: http.StatusForbidden, Message: `{"message":"Not Found"}`}},
		{name: "service router no such route", err: &APIError{StatusCode: http.StatusNotFound, Message: "404 page not found\n"}, want: true},
		{name: "service router body on 405", err: &APIError{StatusCode: http.StatusMethodNotAllowed, Message: "404 page not found"}},
		{name: "service router body with more text", err: &APIError{StatusCode: http.StatusNotFound, Message: "404 page not found: policy"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, tt.err.IsRouteMissing())
		})
	}
}
