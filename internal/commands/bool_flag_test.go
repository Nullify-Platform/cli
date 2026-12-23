package commands

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/api"
)

func TestGeneratedBoolOption(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want []string
	}{
		{name: "omitted", want: []string{""}},
		{name: "empty", args: []string{"--is-activated="}, want: []string{""}},
		{name: "true", args: []string{"--is-activated", "true"}, want: []string{"isActivated=true"}},
		{name: "capitalised true", args: []string{"--is-activated", "True"}, want: []string{"isActivated=true"}},
		{name: "one", args: []string{"--is-activated=1"}, want: []string{"isActivated=true"}},
		{name: "false", args: []string{"--is-activated", "false"}, want: []string{"isActivated=false"}},
		{name: "upper-case false", args: []string{"--is-activated", "FALSE"}, want: []string{"isActivated=false"}},
		{name: "zero", args: []string{"--is-activated=0"}, want: []string{"isActivated=false"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			queries, err := runListAccessUsers(t, tt.args)
			require.NoError(t, err)
			require.Equal(t, tt.want, queries)
		})
	}
}

func TestGeneratedBoolOptionRefusesOtherValues(t *testing.T) {
	for _, value := range []string{"yes", "on", "ture", " true", "2"} {
		t.Run(value, func(t *testing.T) {
			queries, err := runListAccessUsers(t, []string{"--is-activated", value})
			require.EqualError(t, err, `invalid value "`+value+`" for --is-activated: use true or false`)
			require.Empty(t, queries)
		})
	}
}

// runListAccessUsers runs the generated command against a test server and
// returns the raw query of each request that it sent.
func runListAccessUsers(t *testing.T, args []string) ([]string, error) {
	t.Helper()
	var queries []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queries = append(queries, r.URL.RawQuery)
		assert.Equal(t, "/admin/access/users", r.URL.Path)
		_, err := io.WriteString(w, `{}`)
		assert.NoError(t, err)
	}))
	defer server.Close()

	client := &api.Client{BaseURL: server.URL, HTTPClient: server.Client()}
	root := &cobra.Command{Use: "api", SilenceErrors: true, SilenceUsage: true}
	root.SetOut(io.Discard)
	RegisterAdminCommands(root, func(context.Context) (*api.Client, error) { return client, nil })
	root.SetArgs(append([]string{"admin", "list-access-users"}, args...))
	err := root.ExecuteContext(t.Context())

	return queries, err
}
