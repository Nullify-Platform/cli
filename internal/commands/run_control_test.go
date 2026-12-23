package commands

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRunControlStopRequest(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "/orchestrator/runs/autofix/run-1/control", r.URL.Path)
		var body map[string]any
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		assert.Equal(t, "stop", body["action"])
		assert.Equal(t, "stop-key-123", body["idempotencyKey"])
		assert.Len(t, body, 2)
		w.Header().Set("Content-Type", "application/json")
		_, err := io.WriteString(w, `{"controlId":"stop-key-123","duplicate":false}`)
		assert.NoError(t, err)
	}))
	defer server.Close()
	client := &api.Client{BaseURL: server.URL, HTTPClient: server.Client()}
	root := &cobra.Command{Use: "api"}
	root.SetOut(io.Discard)
	RegisterOrchestratorCommands(root, func(context.Context) (*api.Client, error) { return client, nil })
	root.SetArgs([]string{"orchestrator", "create-control-by-id", "autofix", "run-1", "--data", `{"action":"stop","idempotencyKey":"stop-key-123"}`})
	require.NoError(t, root.ExecuteContext(t.Context()))
	require.Equal(t, 1, calls)

	for _, field := range []string{"approvalId", "message"} {
		root.SetArgs([]string{"orchestrator", "create-control-by-id", "autofix", "run-1", "--data", `{"action":"stop","idempotencyKey":"stop-key-123","` + field + `":"retired"}`})
		require.ErrorContains(t, root.ExecuteContext(t.Context()), field)
	}
	require.Equal(t, 1, calls)
}

func TestRunControlHelp(t *testing.T) {
	root := &cobra.Command{Use: "api"}
	RegisterOrchestratorCommands(root, func(context.Context) (*api.Client, error) {
		t.Fatal("help must not create an API client")
		return nil, nil
	})
	command, _, err := root.Find([]string{"orchestrator", "create-control-by-id"})
	require.NoError(t, err)
	require.Contains(t, command.Long, "Only stop is supported")
	require.Contains(t, command.Long, "approve, deny and steer are no longer supported")
	require.NotContains(t, command.Long, "approvalId")
	require.NotContains(t, command.Long, "message (string)")
}

func TestRunControlCapabilitiesContract(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		assert.Equal(t, http.MethodGet, r.Method)
		assert.Equal(t, "/orchestrator/runs/autofix/run-1/control/capabilities", r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_, err := io.WriteString(w, `{"stop":true,"stopVia":"control_row"}`)
		assert.NoError(t, err)
	}))
	defer server.Close()
	client := &api.Client{BaseURL: server.URL, HTTPClient: server.Client()}
	capabilities, err := client.ListOrchestratorRunsKindRunIdControlCapabilities(t.Context(), api.ListOrchestratorRunsKindRunIdControlCapabilitiesInput{Kind: "autofix", RunID: "run-1"})
	require.NoError(t, err)
	require.Equal(t, 1, calls)
	data, err := json.Marshal(capabilities)
	require.NoError(t, err)
	require.JSONEq(t, `{"stop":true,"stopVia":"control_row"}`, string(data))
}
