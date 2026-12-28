package commands

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDeployedAPICommands(t *testing.T) {
	tests := []struct {
		args   []string
		method string
		target string
		body   string
	}{
		{args: []string{"admin", "create-search", "--data", `{"query":"example"}`}, method: http.MethodPost, target: "/admin/search", body: `{"query":"example"}`},
		{args: []string{"manager", "list-action-items-count", "--audience", "me"}, method: http.MethodGet, target: "/manager/action-items/count?audience=me"},
		{args: []string{"manager", "list-agent-hosts", "--owner", "me"}, method: http.MethodGet, target: "/manager/agent-hosts?owner=me"},
		{args: []string{"manager", "create-agent-hosts", "--data", `{"label":"example","operators":[]}`}, method: http.MethodPost, target: "/manager/agent-hosts", body: `{"label":"example","operators":[]}`},
		{args: []string{"manager", "delete-agent-hosts", "host-1"}, method: http.MethodDelete, target: "/manager/agent-hosts/host-1"},
		{args: []string{"manager", "patch-agent-hosts", "host-1", "--data", `{"label":"example"}`}, method: http.MethodPatch, target: "/manager/agent-hosts/host-1", body: `{"label":"example"}`},
		{args: []string{"sca", "get-containers-findings-vulnerabilities", "finding-1", "--next-token", "next"}, method: http.MethodGet, target: "/sca/containers/findings/finding-1/vulnerabilities?nextToken=next"},
	}
	for _, tt := range tests {
		t.Run(tt.args[1], func(t *testing.T) {
			calls := make(chan struct{}, 1)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				select {
				case calls <- struct{}{}:
				default:
					t.Error("unexpected second request")
				}
				assert.Equal(t, tt.method, r.Method)
				assert.Equal(t, tt.target, r.URL.RequestURI())
				data, err := io.ReadAll(r.Body)
				assert.NoError(t, err)
				if tt.body == "" {
					assert.Empty(t, data)
				} else {
					assert.JSONEq(t, tt.body, string(data))
				}
				_, err = io.WriteString(w, "{}")
				assert.NoError(t, err)
			}))
			defer server.Close()

			root := &cobra.Command{Use: "api", SilenceErrors: true, SilenceUsage: true}
			root.SetOut(io.Discard)
			getClient := func(context.Context) (*api.Client, error) {
				return &api.Client{BaseURL: server.URL, HTTPClient: server.Client()}, nil
			}
			RegisterAdminCommands(root, getClient)
			RegisterManagerCommands(root, getClient)
			RegisterScaCommands(root, getClient)
			root.SetArgs(tt.args)

			require.NoError(t, root.ExecuteContext(t.Context()))
			require.Len(t, calls, 1)
		})
	}
}
