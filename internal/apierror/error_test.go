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

func TestHandleErrorReadsTheCode(t *testing.T) {
	tests := []struct {
		name        string
		body        string
		wantCode    string
		wantMessage string
		wantRetryAt string
		wantReason  string
	}{
		{name: "code, message and time", body: `{"code":"user_limit","message":"Your limit is used.","retryAt":"2026-12-25T00:00:00Z"}`, wantCode: "user_limit", wantMessage: "Your limit is used.", wantRetryAt: "2026-12-25T00:00:00Z"},
		{name: "no time", body: `{"code":"not_found","message":"No such session."}`, wantCode: "not_found", wantMessage: "No such session."},
		{name: "an error with no code", body: `{"error":"bad"}`, wantMessage: "bad"},
		{name: "wrong fields", body: `{"code":"invalid","message":"The request is not valid.","fields":[{"path":"prompt","code":"required","message":"Say what to do."}]}`, wantCode: "invalid", wantMessage: "The request is not valid. prompt: Say what to do."},
		{name: "answered by another person", body: `{"code":"already_resolved","message":"This was already answered.","answered":{"actionItemId":"q1","status":"RESOLVED","via":"slack","by":{"id":"u1","name":"Ada","email":"ada@example.com"},"answer":{"optionId":"no"}}}`, wantCode: "already_resolved", wantMessage: "This was already answered. Answered by Ada. Answered from: slack."},
		{name: "answered by a person with no name", body: `{"code":"already_resolved","message":"This was already answered.","answered":{"actionItemId":"q1","status":"RESOLVED","by":{"id":"u1","email":"ada@example.com"}}}`, wantCode: "already_resolved", wantMessage: "This was already answered. Answered by ada@example.com."},
		{name: "closed by no person", body: `{"code":"already_resolved","message":"This was already answered.","answered":{"actionItemId":"q1","status":"DISMISSED","via":"host"}}`, wantCode: "already_resolved", wantMessage: "This was already answered."},
		{name: "a number as the code", body: `{"code":1,"error":"bad","context":{"reason":"why"}}`, wantMessage: "bad", wantReason: "why"},
		{name: "a code with no message", body: `{"code":"x"}`, wantMessage: `{"code":"x"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &http.Response{
				StatusCode: http.StatusConflict,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(tt.body)),
				Request:    &http.Request{URL: &url.URL{Path: "/manager/agent-sessions"}},
			}

			var apiErr *APIError
			require.ErrorAs(t, HandleError(resp), &apiErr)
			require.Equal(t, tt.wantCode, apiErr.Code)
			require.Equal(t, tt.wantMessage, apiErr.Message)
			require.Equal(t, tt.wantRetryAt, apiErr.RetryAt)
			require.Equal(t, tt.wantReason, apiErr.ContextReason())
		})
	}
}
