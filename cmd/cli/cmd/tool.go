package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/gatewayclient"
	"github.com/nullify-platform/cli/internal/instance"
	"github.com/nullify-platform/cli/internal/output"
)

func init() {
	rootCmd.AddCommand(newToolCmd())
}

func newToolCmd() *cobra.Command {
	group := &cobra.Command{
		Use:   "tool",
		Short: "Discover and call Nullify Agent Gateway tools",
		Long: "List and invoke tools for a live session. Outside a session proxy, sign in and supply --session.\n\n" +
			"Inside a daemon-managed agent session (when NULLIFY_API_GATEWAY_SOCKET or NULLIFY_API_GATEWAY_URL is set), " +
			"calls route through the local gateway proxy without reading ~/.nullify/credentials.json.",
	}
	group.PersistentFlags().String("session", "", "Agent session ID for signed-in calls outside a session proxy")
	group.AddCommand(newToolListCmd(), newToolCallCmd())
	return group
}

func newToolListCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List available Agent Gateway tools",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			gc, err := resolveGatewayClient(cmd)
			if err != nil {
				return err
			}
			tools, raw, err := gc.ListTools(cmd.Context())
			if err != nil {
				return err
			}
			if asJSON || resolvedOutputFormat(cmd, false) == "json" {
				return writeToolJSON(cmd.OutOrStdout(), raw, map[string]any{"tools": tools})
			}
			if format := resolvedOutputFormat(cmd, false); format != "table" {
				return printStructuredData(cmd, format, map[string]any{"tools": tools})
			}
			if len(tools) == 0 {
				_, err := fmt.Fprintln(cmd.OutOrStdout(), "No gateway tools available.")
				return err
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "NAME\tDESCRIPTION")
			for _, t := range tools {
				_, _ = fmt.Fprintf(tw, "%s\t%s\n", t.Name, output.Cell(t.Description, 100))
			}
			return tw.Flush()
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output raw JSON")
	return cmd
}

func newToolCallCmd() *cobra.Command {
	var (
		inputFlag string
		asJSON    bool
	)
	cmd := &cobra.Command{
		Use:   "call <name>",
		Short: "Invoke an Agent Gateway tool by name",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			rawInput, err := readToolInput(inputFlag, cmd.InOrStdin())
			if err != nil {
				return usageError("%v", err)
			}
			gc, err := resolveGatewayClient(cmd)
			if err != nil {
				return err
			}
			res, raw, err := gc.CallTool(cmd.Context(), args[0], rawInput)
			if err != nil {
				return err
			}
			if asJSON || resolvedOutputFormat(cmd, false) == "json" {
				return writeToolJSON(cmd.OutOrStdout(), raw, res)
			}
			if format := resolvedOutputFormat(cmd, false); format != "table" {
				return printStructuredData(cmd, format, res)
			}
			return writeToolJSON(cmd.OutOrStdout(), raw, res)
		},
	}
	cmd.Flags().StringVar(&inputFlag, "input", "{}", "JSON object input for the tool (use '-' to read from stdin)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output JSON")
	return cmd
}

func readToolInput(flagVal string, stdin io.Reader) (json.RawMessage, error) {
	trimmed := strings.TrimSpace(flagVal)
	var data []byte
	if trimmed == "-" {
		var err error
		data, err = io.ReadAll(io.LimitReader(stdin, 4<<20))
		if err != nil {
			return nil, fmt.Errorf("read tool input from stdin: %w", err)
		}
	} else {
		data = []byte(trimmed)
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		data = []byte("{}")
	}
	if !json.Valid(data) {
		return nil, errors.New("--input must be valid JSON")
	}
	return json.RawMessage(data), nil
}

func writeToolJSON(w io.Writer, raw json.RawMessage, fallback any) error {
	if len(bytes.TrimSpace(raw)) > 0 && json.Valid(raw) {
		var pretty bytes.Buffer
		if err := json.Indent(&pretty, bytes.TrimSpace(raw), "", "  "); err == nil {
			pretty.WriteByte('\n')
			_, err = w.Write(pretty.Bytes())
			return err
		}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(fallback)
}

// resolveGatewayClient returns a Gateway Transport Mode client when
// NULLIFY_API_GATEWAY_SOCKET or NULLIFY_API_GATEWAY_URL is set (never reading
// ~/.nullify/credentials.json), or falls back to the authenticated tenant API.
func resolveGatewayClient(cmd *cobra.Command) (*gatewayclient.Client, error) {
	ctx := cmd.Context()
	sessionID, _ := cmd.Flags().GetString("session")
	sessionID = strings.TrimSpace(sessionID)
	if gatewayclient.Enabled() {
		if sessionID != "" {
			return nil, usageError("--session cannot override the session proxy")
		}
		return gatewayclient.NewFromEnv()
	}
	if sessionID == "" {
		return nil, usageError("provide --session or run inside a linked agent session")
	}
	authCtx, err := resolveCommandAuth(ctx)
	if err != nil {
		return nil, err
	}
	apiClient, err := newRefreshingAPIClient(ctx, authCtx, authCtx.QueryParams)
	if err != nil {
		return nil, authError("%w", err)
	}
	baseURL := instance.BaseURL(authCtx.DataHost)
	tenant, err := chat.TenantFromQuery(authCtx.QueryParams)
	if err != nil {
		return nil, err
	}
	return gatewayclient.NewSessionClient(baseURL, apiClient.HTTPClient, tenant.ID, sessionID, authCtx.QueryParams), nil
}
