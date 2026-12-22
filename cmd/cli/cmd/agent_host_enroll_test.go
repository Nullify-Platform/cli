package cmd

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentlink"
)

func TestAgentEnrollOnAServerWithoutAgentHosts(t *testing.T) {
	tests := []struct {
		name      string
		args      []string
		wantRoute string
	}{
		{name: "laptop with a login", args: []string{"enroll"}, wantRoute: "/manager/agent-hosts/enroll"},
		{name: "server with a code", args: []string{"enroll", "--code", "TEST-CODE"}, wantRoute: "/manager/agent-hosts/redeem"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			loginEnv(t)
			t.Setenv("NULLIFY_HOST", "api.acme.nullify.ai")
			t.Setenv("NULLIFY_TOKEN", "test-token")

			var enrolCalls []string
			old := http.DefaultTransport
			http.DefaultTransport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
				if strings.HasPrefix(r.URL.Path, "/manager/agent-hosts/") {
					enrolCalls = append(enrolCalls, r.Method+" "+r.URL.Path)
				}
				return &http.Response{
					StatusCode: http.StatusNotFound,
					Header:     http.Header{},
					Body:       io.NopCloser(strings.NewReader(`{"message":"Not Found"}`)),
					Request:    r,
				}, nil
			})
			t.Cleanup(func() { http.DefaultTransport = old })

			cmd := newAgentCmd()
			cmd.SetArgs(tc.args)
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			err := cmd.ExecuteContext(t.Context())

			require.ErrorIs(t, err, agentlink.ErrUnsupported)
			require.Equal(t, 1, ExitCodeForError(err))
			require.Equal(t, []string{"POST " + tc.wantRoute}, enrolCalls)

			store, err := agentlink.DefaultStore()
			require.NoError(t, err)
			require.NoDirExists(t, store.Dir)
		})
	}
}
