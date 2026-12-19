package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/stretchr/testify/require"
)

func TestUsageStatusCommand(t *testing.T) {
	payload := `{
		"userId": "user-42",
		"dailySpentCents": 3750,
		"dailyLimitCents": 5000,
		"monthlySpentCents": 42000,
		"monthlyLimitCents": 100000,
		"softWarningPct": 75,
		"enforcementMode": "block",
		"softWarningActive": true,
		"hardBlocked": false,
		"isBlocked": false,
		"allowedModels": ["claude-sonnet-4-6", "gpt-5.2"],
		"hasOverride": true,
		"overrideUntil": "2026-12-20T00:00:00Z",
		"dailyResetAt": "2026-12-20T00:00:00Z",
		"monthlyResetAt": "2027-01-01T00:00:00Z",
		"bySource": [
			{"source": "cli_chat", "dailyCents": 1500, "monthlyCents": 15000},
			{"source": "ai_gateway", "dailyCents": 1250, "monthlyCents": 12000},
			{"source": "cloud_sandbox", "dailyCents": 750, "monthlyCents": 10000},
			{"source": "cli_proxy", "dailyCents": 250, "monthlyCents": 5000}
		]
	}`

	var capturedPath string
	origFactory := usageClientFactory
	t.Cleanup(func() { usageClientFactory = origFactory })
	usageClientFactory = func(context.Context) (*api.Client, error) {
		return api.NewClient("acme.nullify.ai", "tok", map[string]string{"githubOwnerId": "1"}, api.WithHTTPClient(&http.Client{
			Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
				capturedPath = r.URL.Path
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(payload)),
					Request:    r,
				}, nil
			}),
		})), nil
	}

	t.Run("human output with progress bars and breakdown", func(t *testing.T) {
		cmd := newUsageCmd()
		var buf bytes.Buffer
		cmd.SetOut(&buf)
		cmd.SetArgs([]string{"status"})
		require.NoError(t, cmd.Execute())

		out := buf.String()
		require.Equal(t, "/admin/ai-limits/me", capturedPath)
		require.Contains(t, out, "SOFT WARNING")
		require.Contains(t, out, "$37.50 / $50.00")
		require.Contains(t, out, "75%")
		require.Contains(t, out, "$420.00 / $1000.00")
		require.Contains(t, out, "42%")
		require.Contains(t, out, "2026-12-20T00:00:00Z")
		require.Contains(t, out, "claude-sonnet-4-6")
		require.Contains(t, out, "cli_chat")
		require.Contains(t, out, "ai_gateway")
		require.Contains(t, out, "cloud_sandbox")
		require.Contains(t, out, "cli_proxy")
	})

	t.Run("json flag outputs valid JSON", func(t *testing.T) {
		cmd := newUsageCmd()
		var buf bytes.Buffer
		cmd.SetOut(&buf)
		cmd.SetArgs([]string{"status", "--json"})
		require.NoError(t, cmd.Execute())

		var decoded aiLimitsStatus
		require.NoError(t, json.Unmarshal(buf.Bytes(), &decoded))
		require.Equal(t, "user-42", decoded.UserID)
		require.Equal(t, int64(3750), decoded.DailySpentCents)
		require.Len(t, decoded.BySource, 4)
	})
}

func TestUsageProgressBarEdgeCases(t *testing.T) {
	require.Contains(t, usageProgressBar(0, 0, 10), "n/a")
	require.Equal(t, "[##########] 100%", usageProgressBar(100, 100, 10))
	require.Equal(t, "[##########] 150%", usageProgressBar(150, 100, 10))
	require.Equal(t, "[----------]   0%", usageProgressBar(0, 100, 10))
}
