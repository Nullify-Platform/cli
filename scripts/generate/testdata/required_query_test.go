package commands

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestGeneratedRequiredQueryFlags(t *testing.T) {
	const projectID = " foo+bar/baz?x=y&z "
	newCommand := func(client *api.Client, args ...string) (*cobra.Command, *bytes.Buffer, *int) {
		root := &cobra.Command{Use: "nullify"}
		out := new(bytes.Buffer)
		root.SetOut(out)
		root.SetErr(out)
		root.SetArgs(append([]string{"queryfixture", "list-required-query-fixture"}, args...))
		calls := new(int)
		RegisterQueryfixtureCommands(root, func(context.Context) (*api.Client, error) {
			(*calls)++
			if client == nil {
				return nil, errors.New("unexpected API client initialization")
			}
			return client, nil
		})
		return root, out, calls
	}

	t.Run("help", func(t *testing.T) {
		root, out, calls := newCommand(nil, "--help")
		require.NoError(t, root.Execute())
		require.Zero(t, *calls)
		require.Regexp(t, `(?m)^.*--project-id .*\(required\)$`, out.String())
		require.Regexp(t, `(?m)^.*--include-archived .*\(required\)$`, out.String())
		require.Regexp(t, `(?m)^.*--limit .*\(required\)$`, out.String())
		require.Regexp(t, `(?m)^.*--label .*Filter by label$`, out.String())
		require.NotContains(t, out.String(), "--installation-id")
	})

	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{name: "missing string", args: []string{"--include-archived=false", "--limit=0"}, want: `required flag(s) "project-id" not set`},
		{name: "empty string", args: []string{"--project-id=", "--include-archived=false", "--limit=0"}, want: "--project-id requires a non-empty value"},
		{name: "missing boolean", args: []string{"--project-id=x", "--limit=0"}, want: `required flag(s) "include-archived" not set`},
		{name: "missing integer", args: []string{"--project-id=x", "--include-archived=false"}, want: `required flag(s) "limit" not set`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, _, calls := newCommand(nil, tc.args...)
			require.EqualError(t, root.Execute(), tc.want)
			require.Zero(t, *calls)
		})
	}

	t.Run("values in request", func(t *testing.T) {
		query := make(chan url.Values, 1)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case query <- r.URL.Query():
			default:
				t.Error("unexpected additional API request")
			}
			_, _ = w.Write([]byte("[]"))
		}))
		defer server.Close()

		client := &api.Client{
			BaseURL:       server.URL,
			HTTPClient:    server.Client(),
			DefaultParams: map[string]string{"installationId": "global-scope"},
		}
		root, _, calls := newCommand(client, "--project-id="+projectID, "--include-archived=false", "--limit=0")
		require.NoError(t, root.Execute())
		require.Equal(t, 1, *calls)
		require.Len(t, query, 1)
		require.Equal(t, url.Values{
			"projectId": {projectID}, "includeArchived": {"false"}, "limit": {"0"},
			"installationId": {"global-scope"},
		}, <-query)
	})
}
