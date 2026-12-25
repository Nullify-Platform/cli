package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/output"
	"github.com/spf13/cobra"
)

var errDryRun = errors.New("dry run: the request was not sent")

// plannedRequest is the request that a command sends without --dry-run.
type plannedRequest struct {
	Method string          `json:"method"`
	Path   string          `json:"path"`
	Body   json.RawMessage `json:"body,omitempty"`
}

// dryRunTransport sends reads and keeps the first write instead of sending it.
type dryRunTransport struct {
	next    http.RoundTripper
	planned *plannedRequest
}

func (t *dryRunTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method == http.MethodGet {
		return t.next.RoundTrip(req)
	}

	planned := &plannedRequest{Method: req.Method, Path: req.URL.Path}
	if req.Body != nil {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		planned.Body = body
	}
	t.planned = planned
	return nil, errDryRun
}

func addDryRunFlag(cmds ...*cobra.Command) {
	for _, cmd := range cmds {
		cmd.Flags().Bool("dry-run", false, "Show the request and do not send it")
	}
}

// runWrite signs in, makes a change and prints the response, or the line that
// done returns in the table format. With --dry-run it prints the request.
func runWrite[T any](cmd *cobra.Command, write func(context.Context, *api.Client) (T, error), done func(T) string) error {
	authCtx, err := resolveCommandAuth(cmd.Context())
	if err != nil {
		return err
	}
	return writeWith(cmd, authCtx.APIClient(), write, done)
}

func writeWith[T any](cmd *cobra.Command, c *api.Client, write func(context.Context, *api.Client) (T, error), done func(T) string) error {
	dryRun, _ := cmd.Flags().GetBool("dry-run")
	transport := &dryRunTransport{next: c.HTTPClient.Transport}
	if dryRun {
		httpClient := *c.HTTPClient
		httpClient.Transport = transport
		c.HTTPClient = &httpClient
	}

	result, err := write(cmd.Context(), c)
	if transport.planned != nil {
		return printPlanned(cmd, transport.planned)
	}
	if err != nil {
		return writeError(err)
	}

	data, err := json.Marshal(result)
	if err != nil {
		return err
	}
	return printView(cmd, data, func() (string, error) { return done(result), nil })
}

func printPlanned(cmd *cobra.Command, planned *plannedRequest) error {
	data, err := json.Marshal(planned)
	if err != nil {
		return err
	}
	return printView(cmd, data, func() (string, error) {
		return fmt.Sprintf("Dry run, nothing was sent.\n%s %s\n%s", planned.Method, planned.Path, planned.Body), nil
	})
}

// writeError keeps the exit code that err already has and reports any other error as an API failure.
func writeError(err error) error {
	var coded exitCoder
	if errors.As(err, &coded) {
		return err
	}
	return securityError(err)
}

// runRead signs in, reads a value and prints it, as a table in the table format.
func runRead[T any](cmd *cobra.Command, table output.Table, read func(context.Context, *api.Client) (T, error)) error {
	authCtx, err := resolveCommandAuth(cmd.Context())
	if err != nil {
		return err
	}
	return readWith(cmd, authCtx.APIClient(), table, read)
}

func readWith[T any](cmd *cobra.Command, c *api.Client, table output.Table, read func(context.Context, *api.Client) (T, error)) error {
	result, err := read(cmd.Context(), c)
	if err != nil {
		return writeError(err)
	}
	data, err := json.Marshal(result)
	if err != nil {
		return err
	}
	return output.PrintTable(cmd, data, table)
}
