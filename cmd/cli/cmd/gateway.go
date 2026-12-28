package cmd

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/nullify-platform/cli/internal/client"
	"github.com/nullify-platform/cli/internal/gateway"
	"github.com/nullify-platform/cli/internal/gatewayclient"
	"github.com/nullify-platform/cli/internal/instance"
	"github.com/nullify-platform/cli/internal/logger"
	"github.com/nullify-platform/cli/internal/output"
)

var gatewayTokenManagerFactory = resolveGatewayTokenManager

func newGatewayCmd() *cobra.Command {
	gwCmd := &cobra.Command{
		Use:   "gateway",
		Short: "Route AI requests and inspect the Nullify AI Gateway",
		Long: "Start a loopback AI Gateway proxy for external coding CLIs, execute commands with " +
			"ephemeral gateway credentials, or verify AI Gateway connectivity and the models that you can use.",
	}

	gwCmd.AddCommand(
		newGatewayProxyCmd(),
		newGatewayExecCmd(),
		newGatewayStatusCmd(),
	)
	return gwCmd
}

func newGatewayProxyCmd() *cobra.Command {
	var (
		port     int
		provider string
		asJSON   bool
	)

	c := &cobra.Command{
		Use:   "proxy",
		Short: "Start a local loopback AI Gateway proxy and print child environment variables",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if port < 0 || port > 65535 {
				return usageError("--port must be between 0 and 65535")
			}
			provider = strings.ToLower(strings.TrimSpace(provider))
			if err := validateGatewayProviderFlag(provider); err != nil {
				return err
			}

			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			mgr, err := gatewayTokenManagerFactory(ctx)
			if err != nil {
				return mapGatewayCLIError(err)
			}
			tok, err := mgr.Token(ctx)
			if err != nil {
				return mapGatewayCLIError(err)
			}

			proxy, err := gateway.StartProxy(ctx, gateway.ProxyConfig{
				Tokens:     mgr,
				ListenAddr: fmt.Sprintf("127.0.0.1:%d", port),
			})
			if err != nil {
				return fmt.Errorf("start gateway proxy: %w", err)
			}
			defer func() { _ = proxy.Close() }()

			env := proxy.EnvForChild(provider)
			payload := map[string]any{
				"addr":          proxy.Addr(),
				"baseUrl":       proxy.BaseURL(),
				"provider":      provider,
				"gatewayUrl":    tok.GatewayURL,
				"allowedModels": tok.AllowedModels,
				"servedModels":  tok.ServedModels,
				"env":           env,
			}
			raw, err := json.Marshal(payload)
			if err != nil {
				return err
			}

			renderShell := func(w io.Writer) error {
				keys := make([]string, 0, len(env))
				for k := range env {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					if env[k] == "" {
						fmt.Fprintf(w, "unset %s\n", k)
					} else {
						fmt.Fprintf(w, "export %s=%q\n", k, env[k])
					}
				}
				return nil
			}

			// Default to shell exports (even when piped to eval) unless --json or -o is explicitly set.
			if asJSON || cmd.Flags().Changed("output") {
				if err := writeStructuredOutput(cmd, asJSON, raw, renderShell); err != nil {
					return err
				}
			} else if err := renderShell(cmd.OutOrStdout()); err != nil {
				return err
			}

			<-ctx.Done()
			return nil
		},
	}

	c.Flags().IntVar(&port, "port", 0, "Loopback port to bind on 127.0.0.1 (0 picks an ephemeral port)")
	c.Flags().StringVar(&provider, "provider", "all", "Provider environment to export: anthropic, openai or all")
	c.Flags().BoolVar(&asJSON, "json", false, "Print proxy details and environment variables as JSON")
	return c
}

func newGatewayExecCmd() *cobra.Command {
	var provider string

	c := &cobra.Command{
		Use:   "exec [--provider anthropic|openai|all] -- <cmd> [args...]",
		Short: "Run an external CLI through an ephemeral loopback AI Gateway proxy",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			provider = strings.ToLower(strings.TrimSpace(provider))
			if err := validateGatewayProviderFlag(provider); err != nil {
				return err
			}

			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			mgr, err := gatewayTokenManagerFactory(ctx)
			if err != nil {
				return mapGatewayCLIError(err)
			}
			if _, err := mgr.Token(ctx); err != nil {
				return mapGatewayCLIError(err)
			}

			proxy, err := gateway.StartProxy(ctx, gateway.ProxyConfig{
				Tokens:     mgr,
				ListenAddr: "127.0.0.1:0",
			})
			if err != nil {
				return fmt.Errorf("start gateway proxy: %w", err)
			}
			defer func() { _ = proxy.Close() }()

			child := exec.CommandContext(ctx, args[0], args[1:]...)
			child.Stdin = cmd.InOrStdin()
			child.Stdout = cmd.OutOrStdout()
			child.Stderr = cmd.ErrOrStderr()
			child.Env = mergeGatewayExecEnv(os.Environ(), proxy.EnvForChild(provider))

			if err := child.Run(); err != nil {
				var exitErr *exec.ExitError
				if errors.As(err, &exitErr) {
					return withExitCode(exitErr.ExitCode(), exitErr)
				}
				return err
			}
			return nil
		},
	}

	c.Flags().StringVar(&provider, "provider", "all", "Provider environment to inject: anthropic, openai or all")
	return c
}

func newGatewayStatusCmd() *cobra.Command {
	var asJSON bool

	c := &cobra.Command{
		Use:   "status",
		Short: "Verify Nullify AI Gateway connectivity, token minting, and the models that you can use",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			mgr, err := gatewayTokenManagerFactory(ctx)
			if err != nil {
				return mapGatewayCLIError(err)
			}
			tok, err := mgr.Token(ctx)
			if err != nil {
				return mapGatewayCLIError(err)
			}

			payload := map[string]any{
				"status":        "ok",
				"gatewayUrl":    tok.GatewayURL,
				"expiresAt":     tok.ExpiresAt.UTC().Format(time.RFC3339),
				"userId":        tok.UserID,
				"tenantId":      tok.TenantID,
				"allowedModels": tok.AllowedModels,
				"servedModels":  tok.ServedModels,
			}
			raw, err := json.Marshal(payload)
			if err != nil {
				return err
			}

			return writeStructuredOutput(cmd, asJSON, raw, func(w io.Writer) error {
				fmt.Fprintf(w, "AI Gateway:     connected\n")
				fmt.Fprintf(w, "Gateway URL:    %s\n", output.Cell(tok.GatewayURL, 120))
				if tok.UserID != "" {
					fmt.Fprintf(w, "User ID:        %s\n", output.Cell(tok.UserID, 80))
				}
				if tok.TenantID != "" {
					fmt.Fprintf(w, "Tenant ID:      %s\n", output.Cell(tok.TenantID, 80))
				}
				if !tok.ExpiresAt.IsZero() {
					fmt.Fprintf(w, "Token expires:  %s\n", tok.ExpiresAt.UTC().Format(time.RFC3339))
				}
				if len(tok.ServedModels) > 0 {
					fmt.Fprintf(w, "Models:         %s\n", output.Cell(strings.Join(tok.ServedModels, ", "), 256))
				}
				return nil
			})
		},
	}

	c.Flags().BoolVar(&asJSON, "json", false, "Print status as JSON")
	return c
}

func mapGatewayCLIError(err error) error {
	if err == nil {
		return nil
	}
	var coded exitCoder
	if errors.As(err, &coded) {
		return err
	}
	if errors.Is(err, gateway.ErrUnauthorized) || errors.Is(err, gateway.ErrForbidden) {
		return authError("%w", err)
	}
	var budgetErr *gateway.BudgetError
	if errors.As(err, &budgetErr) || errors.Is(err, gateway.ErrUnavailable) {
		return err
	}
	var urlErr *url.Error
	var netErr net.Error
	if errors.As(err, &urlErr) || errors.As(err, &netErr) || strings.Contains(err.Error(), "HTTP 5") {
		return networkError("%w", err)
	}
	return err
}

func validateGatewayProviderFlag(provider string) error {
	switch provider {
	case "", "all", "anthropic", "openai":
		return nil
	default:
		return usageError("unknown --provider %q; choose anthropic, openai or all", provider)
	}
}

func mergeGatewayExecEnv(base []string, overrides map[string]string) []string {
	out := make([]string, 0, len(base)+len(overrides))
	for _, entry := range base {
		key, _, _ := strings.Cut(entry, "=")
		upper := strings.ToUpper(key)
		if strings.HasPrefix(upper, "NULLIFY_") && upper != gatewayclient.EnvSocket && upper != gatewayclient.EnvURL {
			continue
		}
		if _, replaced := overrides[key]; replaced {
			continue
		}
		out = append(out, entry)
	}
	keys := make([]string, 0, len(overrides))
	for k := range overrides {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if overrides[k] == "" {
			continue
		}
		out = append(out, k+"="+overrides[k])
	}
	return out
}

func resolveGatewayTokenManager(ctx context.Context) (*gateway.TokenManager, error) {
	authCtx, err := resolveCommandAuth(ctx)
	if err != nil {
		return nil, err
	}
	return tokenManagerForAuth(ctx, authCtx, authCtx.QueryParams)
}

func tokenManagerForAuth(ctx context.Context, authCtx *commandAuthContext, query map[string]string) (*gateway.TokenManager, error) {
	authHost := cmp.Or(strings.TrimSpace(authCtx.AuthHost), strings.TrimSpace(authCtx.DataHost))
	getToken, refreshToken := mcpTokenProviders(authHost)
	httpClient, err := client.NewRefreshingHTTPClientWithContext(ctx, authHost, getToken, refreshToken)
	if err != nil {
		return nil, authError("%w", err)
	}
	return gateway.NewTokenManager(gateway.TokenManagerConfig{
		BaseURL:     instance.BaseURL(authHost),
		AuthToken:   getToken,
		QueryParams: query,
		HTTPClient:  httpClient,
		UserAgent:   "Nullify-CLI/" + logger.Version,
	})
}
