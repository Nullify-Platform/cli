package apierror

import (
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHandleErrorBoundsTheMessage(t *testing.T) {
	long := strings.Repeat("a", 5000)
	tests := []struct {
		name        string
		contentType string
		body        string
		want        string
	}{
		{name: "short json error", contentType: "application/json", body: `{"error":"not found"}`, want: "not found"},
		{name: "short text body", contentType: "text/plain", body: "bad gateway", want: "bad gateway"},
		{name: "long html page", contentType: "text/html", body: long, want: strings.Repeat("a", 2048) + "... [cut at 2048 of 5000 bytes]"},
		{name: "long json error", contentType: "application/json", body: `{"error":"` + long + `"}`, want: strings.Repeat("a", 2048) + "... [cut at 2048 of 5000 bytes]"},
		{name: "cut on a character boundary", contentType: "text/plain", body: strings.Repeat("a", 2047) + "\u00e9\u00e9", want: strings.Repeat("a", 2047) + "... [cut at 2047 of 2051 bytes]"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &http.Response{
				StatusCode: http.StatusBadGateway,
				Header:     http.Header{"Content-Type": []string{tt.contentType}},
				Body:       io.NopCloser(strings.NewReader(tt.body)),
				Request:    &http.Request{URL: &url.URL{Path: "/admin/findings"}},
			}

			var apiErr *APIError
			require.True(t, errors.As(HandleError(resp), &apiErr))
			require.Equal(t, tt.want, apiErr.Message)
		})
	}
}
