package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/gateway"
	"github.com/nullify-platform/cli/internal/output"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func attachOutputFlag(cmd *cobra.Command) {
	cmd.PersistentFlags().StringP("output", "o", "json", "Output format")
}

func TestUsageStatusCommand(t *testing.T) {
	payload := `{
		"userId": "user-42",
		"dailySpentMicrocredits": 37500000,
		"dailyLimitMicrocredits": 50000000,
		"monthlySpentMicrocredits": 420000000,
		"monthlyLimitMicrocredits": 1000000000,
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
			{"source": "cli_chat", "dailyMicrocredits": 15000000, "monthlyMicrocredits": 150000000},
			{"source": "ai_gateway", "dailyMicrocredits": 12500000, "monthlyMicrocredits": 120000000},
			{"source": "cloud_sandbox", "dailyMicrocredits": 7500000, "monthlyMicrocredits": 100000000},
			{"source": "cli_proxy", "dailyMicrocredits": 2500000, "monthlyMicrocredits": 50000000}
		],
		"personalUsage": {"measured": true}
	}`

	origNow := usageNow
	t.Cleanup(func() { usageNow = origNow })
	usageNow = func() time.Time { return time.Date(2026, 12, 19, 19, 48, 0, 0, time.UTC) }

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

	t.Run("human table output with progress bars, relative reset countdown, and breakdown", func(t *testing.T) {
		cmd := newUsageCmd()
		attachOutputFlag(cmd)
		var buf bytes.Buffer
		cmd.SetOut(&buf)
		cmd.SetArgs([]string{"status", "-o", "table"})
		require.NoError(t, cmd.Execute())

		out := buf.String()
		require.Equal(t, "/admin/ai-limits/me", capturedPath)
		require.Contains(t, out, "SOFT WARNING")
		require.Contains(t, out, "37.5 credits / 50 credits")
		require.Contains(t, out, "75%")
		require.Contains(t, out, "420 credits / 1,000 credits")
		require.Contains(t, out, "42%")
		require.Contains(t, out, "2026-12-20T00:00:00Z (resets in 4h 12m)")
		require.Contains(t, out, "2027-01-01T00:00:00Z (resets in 12d 4h)")
		require.Contains(t, out, "claude-sonnet-4-6")
		require.Contains(t, out, "cli_chat")
		require.Contains(t, out, "ai_gateway")
		require.Contains(t, out, "cloud_sandbox")
		require.Contains(t, out, "cli_proxy")
	})

	t.Run("bare nullify usage defaults to status", func(t *testing.T) {
		capturedPath = ""
		cmd := newUsageCmd()
		attachOutputFlag(cmd)
		var buf bytes.Buffer
		cmd.SetOut(&buf)
		cmd.SetArgs([]string{"-o", "table"})
		require.NoError(t, cmd.Execute())

		require.Equal(t, "/admin/ai-limits/me", capturedPath)
		require.Contains(t, buf.String(), "AI Usage & Limits")
	})

	t.Run("json flag outputs valid JSON", func(t *testing.T) {
		cmd := newUsageCmd()
		attachOutputFlag(cmd)
		var buf bytes.Buffer
		cmd.SetOut(&buf)
		cmd.SetArgs([]string{"status", "--json"})
		require.NoError(t, cmd.Execute())

		var decoded aiLimitsStatus
		require.NoError(t, json.Unmarshal(buf.Bytes(), &decoded))
		require.Equal(t, "user-42", decoded.UserID)
		require.Equal(t, int64(37_500_000), decoded.DailySpentMicrocredits)
		require.Equal(t, new(int64(50_000_000)), decoded.DailyLimitMicrocredits)
		require.Len(t, decoded.BySource, 4)
	})

	t.Run("yaml output format supported", func(t *testing.T) {
		cmd := newUsageCmd()
		attachOutputFlag(cmd)
		var buf bytes.Buffer
		cmd.SetOut(&buf)
		cmd.SetArgs([]string{"status", "-o", "yaml"})
		require.NoError(t, cmd.Execute())

		var status struct {
			UserID                 string `yaml:"userId"`
			DailySpentMicrocredits int64  `yaml:"dailySpentMicrocredits"`
		}
		require.NoError(t, yaml.Unmarshal(buf.Bytes(), &status))
		require.Equal(t, "user-42", status.UserID)
		require.Equal(t, int64(37_500_000), status.DailySpentMicrocredits)
	})
}

func TestUsageZeroHardCapVsUnlimited(t *testing.T) {
	payload := `{
		"userId": "user-cap",
		"dailySpentMicrocredits": 0,
		"dailyLimitMicrocredits": 0,
		"monthlySpentMicrocredits": 12000000,
		"monthlyLimitMicrocredits": null,
		"enforcementMode": "hard_block",
		"hardBlocked": true,
		"personalUsage": {"measured": true}
	}`

	origFactory := usageClientFactory
	t.Cleanup(func() { usageClientFactory = origFactory })
	usageClientFactory = func(context.Context) (*api.Client, error) {
		return api.NewClient("acme.nullify.ai", "tok", nil, api.WithHTTPClient(&http.Client{
			Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(payload)),
					Request:    r,
				}, nil
			}),
		})), nil
	}

	cmd := newUsageCmd()
	attachOutputFlag(cmd)
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetArgs([]string{"-o", "table"})
	require.NoError(t, cmd.Execute())

	out := buf.String()
	require.Contains(t, out, "0 credits / 0 credits")
	require.Contains(t, out, "12 credits / unlimited")
}

func TestUsageNotMeasured(t *testing.T) {
	const body = `{"dailySpentMicrocredits":0,"monthlySpentMicrocredits":0,"defaults":{"enabled":true},"users":[{"userId":"u-1"}],"personalUsage":{"measured":false,"reason":"not_metered"}}`
	origFactory := usageClientFactory
	t.Cleanup(func() { usageClientFactory = origFactory })
	usageClientFactory = func(context.Context) (*api.Client, error) {
		return api.NewClient("acme.nullify.ai", "tok", nil, api.WithHTTPClient(&http.Client{
			Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
			}),
		})), nil
	}

	for _, command := range []string{"status", "defaults", "users"} {
		t.Run(command, func(t *testing.T) {
			cmd := newUsageCmd()
			attachOutputFlag(cmd)
			var buf bytes.Buffer
			cmd.SetOut(&buf)
			cmd.SetArgs([]string{command, "-o", "table"})
			require.NoError(t, cmd.Execute())
			require.Equal(t, output.PersonalUsageNotMeasured+"\n", buf.String())
		})
	}
}

func TestUsageAmountUnits(t *testing.T) {
	const (
		cents   = `"dailySpentCents":400,"dailyLimitCents":5000,"monthlySpentCents":900,"monthlyLimitCents":100000`
		credits = `"dailySpentMicrocredits":4000000,"dailyLimitMicrocredits":50000000,"monthlySpentMicrocredits":9000000,"monthlyLimitMicrocredits":1000000000`
		sources = `"bySource":[{"source":"cli_chat","dailyCents":400,"monthlyCents":900,"dailyMicrocredits":4000000,"monthlyMicrocredits":9000000}]`
	)
	servers := []struct {
		name    string
		amounts string
		want    map[string][]string
	}{
		{name: "cents only", amounts: cents, want: map[string][]string{
			"status":   {"8%  $4.00 / $50.00", "1%  $9.00 / $1,000.00", "cli_chat  $4.00  $9.00"},
			"defaults": {"Daily limit:   $50.00", "Monthly limit: $1,000.00"},
			"users":    {"$4.00 / $50.00", "$9.00 / $1,000.00"},
		}},
		{name: "credits", amounts: `"creditPricingAvailable":true,` + cents + "," + credits, want: map[string][]string{
			"status":   {"8%  4 credits / 50 credits", "1%  9 credits / 1,000 credits", "cli_chat  4 credits  9 credits"},
			"defaults": {"Daily limit:   50 credits", "Monthly limit: 1,000 credits"},
			"users":    {"4 credits / 50 credits", "9 credits / 1,000 credits"},
		}},
		{name: "no credit prices", amounts: `"creditPricingAvailable":false,` + cents + `,"dailySpentMicrocredits":0,"monthlySpentMicrocredits":0`, want: map[string][]string{
			"status":   {"Daily:       unavailable\n", "Monthly:     unavailable\n", "cli_chat  unavailable  unavailable"},
			"defaults": {"Daily limit:   unavailable", "Monthly limit: unavailable"},
			"users":    {"unavailable / unavailable"},
		}},
	}

	for _, server := range servers {
		body := fmt.Sprintf(`{%[1]s,%[2]s,"defaults":{"enabled":true,%[1]s},"users":[{"userId":"u-1",%[1]s}]}`, server.amounts, sources)
		for command, want := range server.want {
			t.Run(server.name+" "+command, func(t *testing.T) {
				origFactory := usageClientFactory
				t.Cleanup(func() { usageClientFactory = origFactory })
				usageClientFactory = func(context.Context) (*api.Client, error) {
					return api.NewClient("acme.nullify.ai", "tok", nil, api.WithHTTPClient(&http.Client{
						Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
							return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
						}),
					})), nil
				}
				cmd := newUsageCmd()
				attachOutputFlag(cmd)
				var buf bytes.Buffer
				cmd.SetOut(&buf)
				cmd.SetArgs([]string{command, "-o", "table"})

				require.NoError(t, cmd.Execute())

				for _, text := range want {
					require.Contains(t, buf.String(), text)
				}
			})
		}
	}
}

func TestUsageAdminDefaultsAndUsersAndExitCodes(t *testing.T) {
	t.Run("defaults subcommand", func(t *testing.T) {
		var gotPath string
		origFactory := usageClientFactory
		t.Cleanup(func() { usageClientFactory = origFactory })
		usageClientFactory = func(context.Context) (*api.Client, error) {
			return api.NewClient("acme.nullify.ai", "tok", nil, api.WithHTTPClient(&http.Client{
				Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
					gotPath = r.URL.Path
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body: io.NopCloser(strings.NewReader(`{
							"defaults": {
								"enabled": true,
								"dailyLimitMicrocredits": 0,
								"monthlyLimitMicrocredits": null,
								"softWarningPct": 80,
								"enforcementMode": "hard_block",
								"allowedModels": ["claude-sonnet-4-6"],
								"updatedBy": "admin@acme.test",
								"updatedAt": "2026-12-19T10:00:00Z"
							},
							"personalUsage": {"measured": true}
						}`)),
						Request: r,
					}, nil
				}),
			})), nil
		}

		cmd := newUsageCmd()
		attachOutputFlag(cmd)
		var buf bytes.Buffer
		cmd.SetOut(&buf)
		cmd.SetArgs([]string{"defaults", "-o", "table"})
		require.NoError(t, cmd.Execute())

		out := buf.String()
		require.Equal(t, "/admin/settings/ai-limits/defaults", gotPath)
		require.Contains(t, out, "Organization AI Limit Defaults")
		require.Contains(t, out, "Daily limit:   0 credits")
		require.Contains(t, out, "Monthly limit: unlimited")
		require.Contains(t, out, "claude-sonnet-4-6")
	})

	t.Run("users subcommand with search and limit", func(t *testing.T) {
		var gotPath, gotQuery string
		origFactory := usageClientFactory
		t.Cleanup(func() { usageClientFactory = origFactory })
		usageClientFactory = func(context.Context) (*api.Client, error) {
			return api.NewClient("acme.nullify.ai", "tok", nil, api.WithHTTPClient(&http.Client{
				Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
					gotPath = r.URL.Path
					gotQuery = r.URL.RawQuery
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body: io.NopCloser(strings.NewReader(`{
							"users": [
								{
									"userId": "u-1",
									"username": "alice",
									"dailySpentMicrocredits": 5000000,
									"dailyLimitMicrocredits": 0,
									"monthlySpentMicrocredits": 15000000,
									"monthlyLimitMicrocredits": null,
									"hardBlocked": true,
									"hasOverride": false
								}
							],
							"personalUsage": {"measured": true}
						}`)),
						Request: r,
					}, nil
				}),
			})), nil
		}

		cmd := newUsageCmd()
		attachOutputFlag(cmd)
		var buf bytes.Buffer
		cmd.SetOut(&buf)
		cmd.SetArgs([]string{"users", "--search", "alice", "--limit", "10", "-o", "table"})
		require.NoError(t, cmd.Execute())

		out := buf.String()
		require.Equal(t, "/admin/settings/ai-limits/users", gotPath)
		require.Contains(t, gotQuery, "search=alice")
		require.Contains(t, gotQuery, "limit=10")
		require.Contains(t, out, "alice")
		require.Contains(t, out, "HARD BLOCKED")
		require.Contains(t, out, "5 credits / 0 credits")
		require.Contains(t, out, "15 credits / unlimited")
	})

	t.Run("usage exit codes map 401/403 to authError (2) and 500/network to networkError (3)", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			status   int
			netErr   error
			wantCode int
		}{
			{"401 unauthorized", http.StatusUnauthorized, nil, ExitAuthError},
			{"403 forbidden", http.StatusForbidden, nil, ExitAuthError},
			{"500 internal error", http.StatusInternalServerError, nil, ExitNetworkError},
			{"network dial error", 0, errors.New("connection refused"), ExitNetworkError},
		} {
			t.Run(tc.name, func(t *testing.T) {
				origFactory := usageClientFactory
				t.Cleanup(func() { usageClientFactory = origFactory })
				usageClientFactory = func(context.Context) (*api.Client, error) {
					return api.NewClient("acme.nullify.ai", "tok", nil, api.WithHTTPClient(&http.Client{
						Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
							if tc.netErr != nil {
								return nil, tc.netErr
							}
							return &http.Response{
								StatusCode: tc.status,
								Header:     http.Header{"Content-Type": []string{"application/json"}},
								Body:       io.NopCloser(strings.NewReader(`{"error":"denied"}`)),
								Request:    r,
							}, nil
						}),
					})), nil
				}

				cmd := newUsageCmd()
				attachOutputFlag(cmd)
				cmd.SilenceErrors = true
				cmd.SilenceUsage = true
				cmd.SetArgs([]string{"status"})
				err := cmd.Execute()
				require.Error(t, err)
				require.Equal(t, tc.wantCode, ExitCodeForError(err))
			})
		}
	})
}

func TestGatewayStatusOutputFormatsAndExitCodes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Authorization") {
		case "Bearer forbidden":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"blocked by policy"}`))
		case "Bearer server-err":
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`{"message":"upstream down"}`))
		default:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(gateway.GatewayToken{
				Token:         "gw-jwt",
				ExpiresAt:     time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC),
				GatewayURL:    "https://gw.acme.test",
				UserID:        "u-1",
				TenantID:      "t-1",
				AllowedModels: []string{"claude-sonnet-4-5"},
			})
		}
	}))
	defer srv.Close()

	setFactory := func(authTok string) {
		orig := gatewayTokenManagerFactory
		t.Cleanup(func() { gatewayTokenManagerFactory = orig })
		gatewayTokenManagerFactory = func(context.Context) (*gateway.TokenManager, error) {
			return gateway.NewTokenManager(gateway.TokenManagerConfig{
				BaseURL:    srv.URL,
				AuthToken:  func(context.Context) (string, error) { return authTok, nil },
				HTTPClient: srv.Client(),
			})
		}
	}

	t.Run("table, json, and yaml formats", func(t *testing.T) {
		setFactory("ok")
		for _, tc := range []struct {
			args []string
			want string
		}{
			{[]string{"status", "-o", "table"}, "AI Gateway:     connected"},
			{[]string{"status", "--json"}, `"gatewayUrl": "https://gw.acme.test"`},
			{[]string{"status", "-o", "yaml"}, "gatewayUrl: https://gw.acme.test"},
		} {
			cmd := newGatewayCmd()
			attachOutputFlag(cmd)
			var buf bytes.Buffer
			cmd.SetOut(&buf)
			cmd.SetArgs(tc.args)
			require.NoError(t, cmd.Execute())
			require.Contains(t, buf.String(), tc.want)
		}
	})

	t.Run("403 maps to ExitAuthError and 502 maps to ExitNetworkError", func(t *testing.T) {
		setFactory("forbidden")
		cmd := newGatewayCmd()
		attachOutputFlag(cmd)
		cmd.SilenceErrors = true
		cmd.SilenceUsage = true
		cmd.SetArgs([]string{"status"})
		err := cmd.Execute()
		require.Error(t, err)
		require.Equal(t, ExitAuthError, ExitCodeForError(err))

		setFactory("server-err")
		cmd2 := newGatewayCmd()
		attachOutputFlag(cmd2)
		cmd2.SilenceErrors = true
		cmd2.SilenceUsage = true
		cmd2.SetArgs([]string{"status"})
		err = cmd2.Execute()
		require.Error(t, err)
		require.Equal(t, ExitNetworkError, ExitCodeForError(err))
	})
}

func TestUsageProgressBarEdgeCases(t *testing.T) {
	zero := int64(0)
	hundred := int64(100)
	require.Contains(t, usageProgressBar(0, nil, 10), "n/a")
	require.Equal(t, "[##########] 100%", usageProgressBar(0, &zero, 10))
	require.Equal(t, "[##########] 100%", usageProgressBar(100, &hundred, 10))
	require.Equal(t, "[##########] 150%", usageProgressBar(150, &hundred, 10))
	require.Equal(t, "[----------]   0%", usageProgressBar(0, &hundred, 10))
}
