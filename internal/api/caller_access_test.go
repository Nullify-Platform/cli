package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/apierror"
)

func TestGetCallerAccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, http.MethodGet, r.Method)
		require.Equal(t, "/admin/access/me", r.URL.Path)
		require.Equal(t, "1001", r.URL.Query().Get("githubOwnerId"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{
			"userId": "u-1",
			"userCanonicalId": "canon-1",
			"role": "member",
			"userType": "engineering_leader",
			"permissions": ["team:read"],
			"teamIds": ["t-1", "t-2"],
			"leadTeamIds": ["t-1"],
			"teamScopeEnabled": true
		}`)
	}))
	defer srv.Close()

	c := &Client{
		BaseURL:       srv.URL,
		DefaultParams: map[string]string{"githubOwnerId": "1001"},
		HTTPClient:    srv.Client(),
	}
	got, err := c.GetCallerAccess(context.Background())
	require.NoError(t, err)
	require.Equal(t, &CallerAccess{
		UserID:           "u-1",
		UserCanonicalID:  "canon-1",
		Role:             "member",
		UserType:         "engineering_leader",
		Permissions:      []string{"team:read"},
		TeamIDs:          []string{"t-1", "t-2"},
		LeadTeamIDs:      []string{"t-1"},
		TeamScopeEnabled: true,
	}, got)
}

func TestSetCallerUserType(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, http.MethodPut, r.Method)
		require.Equal(t, "/admin/access/me/user-type", r.URL.Path)
		var body map[string]string
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		require.Equal(t, map[string]string{"userType": "security_leader"}, body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"userId":"u-1","userType":"security_leader"}`)
	}))
	defer srv.Close()

	c := &Client{BaseURL: srv.URL, HTTPClient: srv.Client()}
	got, err := c.SetCallerUserType(context.Background(), "security_leader")
	require.NoError(t, err)
	require.Equal(t, &SetCallerUserTypeOutput{
		UserID:   "u-1",
		UserType: "security_leader",
	}, got)
}

func TestPutTeamGroundRules(t *testing.T) {
	t.Run("replaces rules and escapes team ID", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			require.Equal(t, http.MethodPut, r.Method)
			require.Equal(t, "/admin/teams/team%2F1/ground-rules", r.URL.EscapedPath())
			raw, err := io.ReadAll(r.Body)
			require.NoError(t, err)
			require.JSONEq(t, `{"groundRules":[{"id":"r-1","title":"Reviews","description":"Two approvals"}]}`, string(raw))
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"groundRules":[{"id":"r-1","title":"Reviews","description":"Two approvals"}]}`)
		}))
		defer srv.Close()

		c := &Client{BaseURL: srv.URL, HTTPClient: srv.Client()}
		got, err := c.PutTeamGroundRules(context.Background(), "team/1", []models.ModelsGroundRule{
			{ID: "r-1", Title: "Reviews", Description: "Two approvals"},
		})
		require.NoError(t, err)
		require.Equal(t, []models.ModelsGroundRule{
			{ID: "r-1", Title: "Reviews", Description: "Two approvals"},
		}, got)
	})

	t.Run("encodes nil slice as empty JSON array", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, err := io.ReadAll(r.Body)
			require.NoError(t, err)
			require.Equal(t, `{"groundRules":[]}`, string(raw))
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"groundRules":[]}`)
		}))
		defer srv.Close()

		c := &Client{BaseURL: srv.URL, HTTPClient: srv.Client()}
		got, err := c.PutTeamGroundRules(context.Background(), "t-1", nil)
		require.NoError(t, err)
		require.Empty(t, got)
	})

	t.Run("propagates API errors", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"error":"forbidden"}`)
		}))
		defer srv.Close()

		c := &Client{BaseURL: srv.URL, HTTPClient: srv.Client()}
		_, err := c.PutTeamGroundRules(context.Background(), "t-1", nil)
		var apiErr *apierror.APIError
		require.ErrorAs(t, err, &apiErr)
		require.Equal(t, http.StatusForbidden, apiErr.StatusCode)
	})
}
