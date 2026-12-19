package cmd

import (
	"bytes"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/nullify-platform/cli/internal/sandboxcli"
	"github.com/stretchr/testify/require"
)

func TestMergeGatewayExecEnvStripsAllNullifyVars(t *testing.T) {
	base := []string{
		"PATH=/usr/bin",
		"NULLIFY_TOKEN=secret",
		"NULLIFY_API_KEY=secret2",
		"nullify_refresh_token=secret3",
		"Nullify_Org=acme",
		"ANTHROPIC_BASE_URL=https://old.example",
		"HOME=/home/dev",
	}
	overrides := map[string]string{
		"ANTHROPIC_BASE_URL": "http://127.0.0.1:4321",
		"ANTHROPIC_API_KEY":  "ephemeral",
		"UNSET_ME":           "",
	}

	got := mergeGatewayExecEnv(base, overrides)
	values := make(map[string]string, len(got))
	for _, entry := range got {
		k, v, ok := strings.Cut(entry, "=")
		require.True(t, ok)
		values[k] = v
	}

	require.NotContains(t, values, "NULLIFY_TOKEN")
	require.NotContains(t, values, "NULLIFY_API_KEY")
	require.NotContains(t, values, "nullify_refresh_token")
	require.NotContains(t, values, "Nullify_Org")
	require.NotContains(t, values, "UNSET_ME")
	require.Equal(t, "http://127.0.0.1:4321", values["ANTHROPIC_BASE_URL"])
	require.Equal(t, "ephemeral", values["ANTHROPIC_API_KEY"])
	require.Equal(t, "/usr/bin", values["PATH"])
	require.Equal(t, "/home/dev", values["HOME"])
}

func TestSyncWriterConcurrentSandboxOutput(t *testing.T) {
	var buf bytes.Buffer
	var mu sync.Mutex
	out := &syncWriter{mu: &mu, w: &buf}
	errOut := &syncWriter{mu: &mu, w: &buf}

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(2)
		go func(n int) {
			defer wg.Done()
			formatSandboxEvent(out, sandboxcli.Event{Seq: uint64(n), Type: "output", Content: fmt.Sprintf("msg-%d", n)})
		}(i)
		go func(n int) {
			defer wg.Done()
			_, _ = fmt.Fprintf(errOut, "err-%d\n", n)
		}(i)
	}
	wg.Wait()
	require.NotEmpty(t, buf.String())
}
