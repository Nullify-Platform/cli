package cmd

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/commands"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestRuntimeErrorsSuppressUsage(t *testing.T) {
	root := &cobra.Command{Use: "test"}
	root.AddCommand(&cobra.Command{
		Use: "run",
		RunE: func(cmd *cobra.Command, args []string) error {
			return errors.New("runtime failure")
		},
	})
	setRuntimeErrorBehavior(root)

	output := executeCommand(t, root, "run")

	require.Contains(t, output, "Error: runtime failure")
	require.NotContains(t, output, "Usage:")
}

func TestFrameworkErrorsIncludeUsage(t *testing.T) {
	root := &cobra.Command{Use: "test"}
	root.AddCommand(&cobra.Command{
		Use:  "run",
		RunE: func(cmd *cobra.Command, args []string) error { return nil },
	})
	setRuntimeErrorBehavior(root)

	output := executeCommand(t, root, "run", "--unknown")

	require.Contains(t, output, "unknown flag")
	require.Contains(t, output, "Usage:")
}

func TestStaticSilenceUsageSurvivesReset(t *testing.T) {
	root := &cobra.Command{Use: "test"}
	child := &cobra.Command{
		Use:          "run",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return nil
		},
	}
	root.AddCommand(child)
	defaults := captureCommandOutput(root)
	setRuntimeErrorBehavior(root)
	child.SilenceUsage = false
	resetCommandOutput(root, defaults)

	output := executeCommand(t, root, "run", "--unknown")

	require.Contains(t, output, "unknown flag")
	require.NotContains(t, output, "Usage:")
}

func TestGeneratedInputErrorsIncludeUsage(t *testing.T) {
	root := &cobra.Command{Use: "test"}
	commands.RegisterAdminCommands(
		root,
		func(context.Context) (*api.Client, error) {
			return &api.Client{}, nil
		},
	)
	setRuntimeErrorBehavior(root)

	output := executeCommand(
		t,
		root,
		"admin",
		"list-scan-coverage",
		"--type=sast",
		"--limit",
		"invalid",
	)

	require.Contains(t, output, "invalid syntax")
	require.Contains(t, output, "Usage:")
}

func TestGeneratedClientFactoryErrorsReturnThroughCobra(t *testing.T) {
	want := errors.New("authentication failed")
	root := &cobra.Command{Use: "test"}
	commands.RegisterAdminCommands(
		root,
		func(context.Context) (*api.Client, error) {
			return nil, want
		},
	)
	setRuntimeErrorBehavior(root)
	var output bytes.Buffer
	root.SetOut(&output)
	root.SetErr(&output)
	root.SetArgs([]string{"admin", "list-scan-coverage", "--type=sast"})

	err := root.Execute()

	require.ErrorIs(t, err, want)
	require.NotContains(t, output.String(), "Usage:")
}

func TestGeneratedRuntimeErrorsUsage(t *testing.T) {
	answer := func(status int, body string) roundTripperFunc {
		return func(r *http.Request) (*http.Response, error) {
			header := http.Header{"Content-Type": []string{"application/json"}}
			return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
		}
	}
	tests := []struct {
		name      string
		transport roundTripperFunc
		want      string
		wantUsage bool
	}{
		{
			name:      "a request that never reached the API keeps the usage",
			transport: func(*http.Request) (*http.Response, error) { return nil, errors.New("connection refused") },
			want:      "connection refused",
			wantUsage: true,
		},
		{
			name:      "a permission denial prints only the error",
			transport: answer(http.StatusForbidden, `{"error":"permission denied: insufficient permissions"}`),
			want:      "API error 403 on /admin/assessments/scan-coverage: permission denied: insufficient permissions",
		},
		{
			name:      "a missing route prints only the unavailable error",
			transport: answer(http.StatusNotFound, `{"message":"Not Found"}`),
			want:      "operation is unavailable on this server, which may run an older Nullify version than this CLI (API error 404 on /admin/assessments/scan-coverage)",
		},
		{
			name:      "a not found answer prints only the error",
			transport: answer(http.StatusNotFound, `{"error":"not found"}`),
			want:      "API error 404 on /admin/assessments/scan-coverage: not found",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := &cobra.Command{Use: "test"}
			commands.RegisterAdminCommands(
				root,
				func(context.Context) (*api.Client, error) {
					return &api.Client{BaseURL: "https://example.com", HTTPClient: &http.Client{Transport: tt.transport}}, nil
				},
			)
			setRuntimeErrorBehavior(root)

			output := executeCommand(t, root, "admin", "list-scan-coverage", "--type=sast")

			require.Contains(t, output, tt.want)
			require.Equal(t, tt.wantUsage, strings.Contains(output, "Usage:"))
		})
	}
}

func TestContextDefaultFactoryErrorsSuppressUsage(t *testing.T) {
	want := errors.New("authentication failed")
	root := &cobra.Command{Use: "test"}
	commands.RegisterContextCommands(
		root,
		func(context.Context) (*api.Client, error) {
			return nil, want
		},
	)
	commands.ApplyContextCommandDefaults(
		root,
		func(context.Context) (*api.Client, error) {
			return nil, want
		},
	)
	setRuntimeErrorBehavior(root)
	var output bytes.Buffer
	root.SetOut(&output)
	root.SetErr(&output)
	root.SetArgs([]string{"context", "get-project", "repo", "project"})

	err := root.Execute()

	require.ErrorIs(t, err, want)
	require.NotContains(t, output.String(), "Usage:")
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (fn roundTripperFunc) RoundTrip(
	req *http.Request,
) (*http.Response, error) {
	return fn(req)
}

func executeCommand(
	t *testing.T,
	root *cobra.Command,
	args ...string,
) string {
	t.Helper()

	var output bytes.Buffer
	root.SetOut(&output)
	root.SetErr(&output)
	root.SetArgs(args)
	require.Error(t, root.Execute())
	return output.String()
}
