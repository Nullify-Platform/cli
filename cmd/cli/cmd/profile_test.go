package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/auth"
)

func TestProfileCommandRegisteredUnderRootAndAuth(t *testing.T) {
	for _, path := range [][]string{{"profile"}, {"auth", "profile"}} {
		cmd, remaining, err := rootCmd.Find(path)
		require.NoError(t, err, "missing command %v", path)
		require.Empty(t, remaining)
		require.NotNil(t, cmd)
		require.NotNil(t, cmd.Flags().Lookup("set"))
	}
}

func TestProfileShowAndSet(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("NULLIFY_HOST", "acme.nullify.ai")
	t.Setenv("NULLIFY_TOKEN", "")
	t.Setenv("NULLIFY_MODE", "")
	resetCommandFlags(t)

	require.NoError(t, auth.SaveHostCredentials("acme.nullify.ai", auth.HostCredentials{
		AccessToken: "tok",
		ExpiresAt:   time.Now().Add(time.Hour).Unix(),
	}))

	currentUserType := "security_leader"
	var putBodies []string

	oldTransport := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = oldTransport })
	http.DefaultTransport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		resp := func(status int, body string) (*http.Response, error) {
			return &http.Response{
				StatusCode: status,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(body)),
				Request:    r,
			}, nil
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/admin/installations":
			return resp(http.StatusOK, `{"installations":[{"name":"acme","provider":{"id":"GitHub","github":{}},"queryParameters":{"githubOwnerId":"1001"}}]}`)
		case r.Method == http.MethodGet && r.URL.Path == "/admin/access/me":
			return resp(http.StatusOK, `{"userId":"u-1","userCanonicalId":"c-1","role":"admin","userType":"`+currentUserType+`","teamIds":["t-1","t-2"],"leadTeamIds":["t-1"],"teamScopeEnabled":true}`)
		case r.Method == http.MethodPut && r.URL.Path == "/admin/access/me/user-type":
			raw, err := io.ReadAll(r.Body)
			require.NoError(t, err)
			putBodies = append(putBodies, string(raw))
			var payload struct {
				UserType string `json:"userType"`
			}
			require.NoError(t, json.Unmarshal(raw, &payload))
			currentUserType = payload.UserType
			return resp(http.StatusOK, `{"userId":"u-1","userType":"`+currentUserType+`"}`)
		default:
			return resp(http.StatusNotFound, `{}`)
		}
	})

	// Show profile as JSON.
	out, err := runLeafCommand(t, "profile", "-o", "json")
	require.NoError(t, err)
	var got profileOutput
	require.NoError(t, json.Unmarshal([]byte(out), &got))
	require.Equal(t, "security_leader", got.UserType)
	require.Equal(t, "Security leader", got.UserTypeLabel)
	require.Equal(t, "sec", got.Mode)
	require.Equal(t, "admin", got.Role)
	require.Equal(t, []string{"t-1", "t-2"}, got.TeamIDs)
	require.Equal(t, []string{"t-1"}, got.LeadTeamIDs)
	require.True(t, got.TeamScopeEnabled)

	// Show profile as table.
	tableOut, err := runLeafCommand(t, "profile", "-o", "table")
	require.NoError(t, err)
	require.Contains(t, tableOut, "Security leader (security_leader)")
	require.Contains(t, tableOut, "Security Engineer (sec)")
	require.Contains(t, tableOut, "t-1, t-2")
	require.Contains(t, tableOut, "Lead teams:")

	// Show profile as YAML.
	yamlOut, err := runLeafCommand(t, "profile", "-o", "yaml")
	require.NoError(t, err)
	require.Contains(t, yamlOut, "userType: security_leader")
	require.Contains(t, yamlOut, "mode: sec")

	// Set userType via `auth profile --set employee`.
	setOut, err := runLeafCommand(t, "auth", "profile", "--set", "employee", "-o", "json")
	require.NoError(t, err)
	require.Len(t, putBodies, 1)
	require.JSONEq(t, `{"userType":"employee"}`, putBodies[0])

	var updated profileOutput
	require.NoError(t, json.Unmarshal([]byte(setOut), &updated))
	require.Equal(t, "employee", updated.UserType)
	require.Equal(t, "Employee", updated.UserTypeLabel)
	require.Equal(t, "workforce", updated.Mode)

	// Local cache and local mode must both be updated.
	cached, ok, err := auth.LoadCachedProfile("acme.nullify.ai", "1001")
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, auth.UserTypeEmployee, cached.UserType)
	savedMode, err := auth.LoadMode()
	require.NoError(t, err)
	require.Equal(t, auth.ModeWorkforce, savedMode)

	// Invalid userType returns usage error without sending PUT.
	_, err = runLeafCommand(t, "profile", "--set", "not_a_role")
	require.Error(t, err)
	require.Equal(t, ExitUsageError, ExitCodeForError(err))
	require.Len(t, putBodies, 1)
}

func TestEnsureUserTypeInteractive(t *testing.T) {
	setupEnv := func(t *testing.T, serverUserType string, onPut func(string)) {
		t.Helper()
		t.Setenv("HOME", t.TempDir())
		t.Setenv("NULLIFY_HOST", "acme.nullify.ai")
		t.Setenv("NULLIFY_TOKEN", "")
		resetCommandFlags(t)

		require.NoError(t, auth.SaveHostCredentials("acme.nullify.ai", auth.HostCredentials{
			AccessToken: "tok",
			ExpiresAt:   time.Now().Add(time.Hour).Unix(),
		}))

		oldInteractive := isInteractiveTerminal
		t.Cleanup(func() { isInteractiveTerminal = oldInteractive })
		isInteractiveTerminal = func() bool { return true }

		oldTransport := http.DefaultTransport
		t.Cleanup(func() { http.DefaultTransport = oldTransport })
		http.DefaultTransport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			resp := func(status int, body string) (*http.Response, error) {
				return &http.Response{
					StatusCode: status,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(body)),
					Request:    r,
				}, nil
			}
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/admin/installations":
				return resp(http.StatusOK, `{"installations":[{"name":"acme","provider":{"id":"GitHub","github":{}},"queryParameters":{"githubOwnerId":"1001"}}]}`)
			case r.Method == http.MethodGet && r.URL.Path == "/admin/access/me":
				return resp(http.StatusOK, `{"userId":"u-1","role":"member","userType":"`+serverUserType+`","leadTeamIds":["t-1"]}`)
			case r.Method == http.MethodPut && r.URL.Path == "/admin/access/me/user-type":
				var payload struct {
					UserType string `json:"userType"`
				}
				require.NoError(t, json.NewDecoder(r.Body).Decode(&payload))
				if onPut != nil {
					onPut(payload.UserType)
				}
				return resp(http.StatusOK, `{"userId":"u-1","userType":"`+payload.UserType+`"}`)
			default:
				return resp(http.StatusNotFound, `{}`)
			}
		})
	}

	t.Run("prompts when unset and saves numeric choice", func(t *testing.T) {
		var saved string
		setupEnv(t, "", func(ut string) { saved = ut })

		var out bytes.Buffer
		profile := ensureUserTypeInteractive(context.Background(), strings.NewReader("2\n"), &out)
		require.NotNil(t, profile)
		require.Equal(t, auth.UserTypeEngineeringLeader, saved)
		require.Equal(t, auth.UserTypeEngineeringLeader, profile.UserType)
		require.Contains(t, out.String(), "Security leader")
		require.Contains(t, out.String(), "Engineering leader")
		require.Contains(t, out.String(), "Security engineer")
		require.Contains(t, out.String(), "Software engineer")
		require.Contains(t, out.String(), "Employee")
		require.Contains(t, out.String(), "Saved role: Engineering leader")

		cached, ok, err := auth.LoadCachedProfile("acme.nullify.ai", "1001")
		require.NoError(t, err)
		require.True(t, ok)
		require.Equal(t, auth.UserTypeEngineeringLeader, cached.UserType)
	})

	t.Run("Enter skips cleanly without calling PUT", func(t *testing.T) {
		putCalled := false
		setupEnv(t, "", func(string) { putCalled = true })

		var out bytes.Buffer
		profile := ensureUserTypeInteractive(context.Background(), strings.NewReader("\n"), &out)
		require.NotNil(t, profile)
		require.False(t, putCalled)
		require.Equal(t, "", profile.UserType)
	})

	t.Run("does not prompt when userType is already set", func(t *testing.T) {
		putCalled := false
		setupEnv(t, "security_engineer", func(string) { putCalled = true })

		var out bytes.Buffer
		profile := ensureUserTypeInteractive(context.Background(), strings.NewReader("5\n"), &out)
		require.NotNil(t, profile)
		require.False(t, putCalled)
		require.Equal(t, auth.UserTypeSecurityEngineer, profile.UserType)
		require.Empty(t, out.String())
	})

	t.Run("skips when quiet or non-interactive", func(t *testing.T) {
		putCalled := false
		setupEnv(t, "", func(string) { putCalled = true })

		oldQuiet := quiet
		quiet = true
		t.Cleanup(func() { quiet = oldQuiet })

		var out bytes.Buffer
		_ = ensureUserTypeInteractive(context.Background(), strings.NewReader("1\n"), &out)
		require.False(t, putCalled)
		require.Empty(t, out.String())

		quiet = false
		isInteractiveTerminal = func() bool { return false }
		_ = ensureUserTypeInteractive(context.Background(), strings.NewReader("1\n"), &out)
		require.False(t, putCalled)
		require.Empty(t, out.String())
	})
}

func TestSaveTeamRulesPutAndFallback(t *testing.T) {
	for _, tt := range []struct {
		name        string
		putStatus   int
		wantPatch   bool
		wantErr     bool
		wantMethods []string
	}{
		{
			name:        "uses PUT /admin/teams/{id}/ground-rules when available",
			putStatus:   http.StatusOK,
			wantPatch:   false,
			wantMethods: []string{"PUT /admin/teams/t1/ground-rules"},
		},
		{
			name:        "falls back to PATCH on 404 for older servers",
			putStatus:   http.StatusNotFound,
			wantPatch:   true,
			wantMethods: []string{"PUT /admin/teams/t1/ground-rules", "PATCH /admin/teams/t1"},
		},
		{
			name:        "falls back to PATCH on 405 for older servers",
			putStatus:   http.StatusMethodNotAllowed,
			wantPatch:   true,
			wantMethods: []string{"PUT /admin/teams/t1/ground-rules", "PATCH /admin/teams/t1"},
		},
		{
			name:        "does not fall back on 403",
			putStatus:   http.StatusForbidden,
			wantPatch:   false,
			wantErr:     true,
			wantMethods: []string{"PUT /admin/teams/t1/ground-rules"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var calls []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls = append(calls, r.Method+" "+r.URL.Path)
				w.Header().Set("Content-Type", "application/json")
				if r.Method == http.MethodPut {
					w.WriteHeader(tt.putStatus)
					if tt.putStatus == http.StatusOK {
						_, _ = io.WriteString(w, `{"groundRules":[{"id":"r1","title":"Reviews","description":"Two approvals"}]}`)
					} else {
						_, _ = io.WriteString(w, `{"error":"nope"}`)
					}
					return
				}
				if r.Method == http.MethodPatch {
					_, _ = io.WriteString(w, `{"team":{"id":"t1","groundRules":[{"id":"r1","title":"Reviews","description":"Two approvals"}]}}`)
					return
				}
				w.WriteHeader(http.StatusNotFound)
			}))
			defer srv.Close()

			c := &api.Client{BaseURL: srv.URL, HTTPClient: srv.Client()}
			got, err := saveTeamRules(context.Background(), c, teamRules{
				TeamID: "t1",
				Team:   "Payments",
				Rules:  []models.ModelsGroundRule{{Title: "Reviews", Description: "Two approvals"}},
			})
			require.Equal(t, tt.wantMethods, calls)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Len(t, got.Rules, 1)
			require.Equal(t, "r1", got.Rules[0].ID)
		})
	}
}
