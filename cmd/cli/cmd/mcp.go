package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/client"
	"github.com/nullify-platform/cli/internal/gatewayclient"
	"github.com/nullify-platform/cli/internal/lib"
	"github.com/nullify-platform/cli/internal/mcp"
	"github.com/nullify-platform/cli/internal/mcpremote"
	"github.com/nullify-platform/cli/internal/selfhostedtools"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

var mcpCmd = &cobra.Command{
	Use:   "mcp",
	Short: "MCP server for AI assistants",
	Long:  "Run Nullify as an MCP (Model Context Protocol) server for use with Claude Code, Cursor, and other AI tools.",
}

var mcpServeCmd = &cobra.Command{
	Use:   "serve",
	Short: "Start the MCP server",
	Long: "Start the Nullify MCP server over stdio. Configure your AI tool to run 'nullify mcp serve'. " +
		"When your login covers several organizations on this instance, tools take an optional org argument. " +
		"The default for calls that name none is fixed when the server starts: --org, NULLIFY_ORG, " +
		"NULLIFY_GITHUB_OWNER_ID, the git remote's owner, then your default ('nullify org use'). One server serves one instance. " +
		"The selfhosted and selfhosted-write tool sets operate a self-hosted install through your kubeconfig and need no login: " +
		"selfhosted reads it, and selfhosted-write also plans and applies changes such as an upgrade or a backup. " +
		"With --remote it runs no tools itself: it relays to the hosted Nullify MCP server, for AI tools that start MCP servers only over stdio. " +
		"The relay signs in to the hosted server in your browser as its own OAuth client ('nullify mcp login'), not with your 'nullify auth login' session. " +
		"For automation, set NULLIFY_MCP_TOKEN to a token for the hosted server: the relay then sends only that token and never signs in or stores it.",
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()

		repoFlag, _ := cmd.Flags().GetString("repo")
		toolsFlag, _ := cmd.Flags().GetString("tools")
		gatewayFlag, _ := cmd.Flags().GetBool("gateway")
		remote, remoteURL, err := mcpRemoteFlags(cmd.Flags())
		if err != nil {
			return err
		}
		if gatewayFlag {
			if remote {
				return errors.New("--gateway and --remote cannot be set together")
			}
			if cmd.Flags().Changed("tools") || cmd.Flags().Changed("repo") {
				return errors.New("--tools and --repo apply to the local server; --gateway uses the Agent Gateway MCP endpoint")
			}
			return serveGatewayMCP(ctx)
		}
		if remote {
			return serveRemoteRelay(ctx, remoteURL)
		}
		if set := mcp.ToolSet(toolsFlag); mcp.IsSelfhostedToolSet(set) {
			if err := mcp.ServeSelfhosted(ctx, set, selfhostedtools.NewRunner(selfhostedCommand)); err != nil {
				return fmt.Errorf("MCP server error: %w", err)
			}
			return nil
		}
		apiClient, toolSet, orgs, err := mcpServeConfig(ctx, toolsFlag)
		if err != nil {
			return err
		}

		defaults := mcpDefaults(repoFlag, lib.DetectRepoFullNameFromGit)
		if err := mcp.ServeWithClient(ctx, apiClient, toolSet, orgs, defaults); err != nil {
			return fmt.Errorf("MCP server error: %w", err)
		}
		return nil
	},
}

// mcpOrgCacheTTL is how long the server reuses its org list: every call
// needs it, and the router can be an ocean away from the data host.
var mcpOrgCacheTTL = 3 * time.Minute

type mcpOrgCache struct {
	mu    sync.Mutex
	list  auth.OrgList
	at    time.Time
	fetch func(ctx context.Context) (auth.OrgList, error)
}

func (c *mcpOrgCache) get(ctx context.Context, fresh bool) (auth.OrgList, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !fresh && !c.at.IsZero() && time.Since(c.at) < mcpOrgCacheTTL {
		return c.list, nil
	}
	list, err := c.fetch(ctx)
	if err != nil {
		return auth.OrgList{}, err
	}
	c.list, c.at = list, time.Now()
	return list, nil
}

func (c *mcpOrgCache) invalidate() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.at = time.Time{}
}

// mcpDefault is the org a call naming none runs as, settled once from the
// inputs the server started with, so 'nullify org use' in a terminal never
// changes a running server. A failure to reach the org list is not settled.
type mcpDefault struct {
	mu      sync.Mutex
	settled bool
	org     *auth.Org
	query   map[string]string
	label   string
	err     error
}

func (d *mcpDefault) availableOn(host string, list auth.OrgList) error {
	for _, org := range list.Orgs {
		if org.Key == d.org.Key && org.ID == d.org.ID {
			return nil
		}
	}

	for _, org := range list.Elsewhere {
		if org.Key == d.org.Key && org.ID == d.org.ID {
			return fmt.Errorf("default organization %s is served by %s; "+
				"restart the MCP server with --host %s", d.label, org.Host,
				org.DataHost())
		}
	}

	return fmt.Errorf("default organization %s is no longer available on %s; "+
		"pass an available org argument or restart the MCP server with --org",
		d.label, host)
}

// mcpServeConfig resolves the hosts and token, never an org: a login may
// cover several orgs, and each tool call picks one (its org argument, else
// the default the server started with).
func mcpServeConfig(ctx context.Context, toolsFlag string) (*api.Client, mcp.ToolSet, mcp.Orgs, error) {
	authCtx, err := resolveCommandToken(ctx)
	if err != nil {
		return nil, "", mcp.Orgs{}, err
	}
	dataHost := authCtx.DataHost

	toolSet := mcp.ToolSet(toolsFlag)
	if !slices.Contains(mcp.ValidToolSets(), toolsFlag) {
		return nil, "", mcp.Orgs{}, fmt.Errorf("invalid --tools value %q. Valid values: %s", toolsFlag, strings.Join(mcp.ValidToolSets(), ", "))
	}

	tokenProvider, refreshProvider := mcpTokenProviders(authCtx.AuthHost)

	listHost := dataHost
	if !usesMachineToken() {
		if listHost, err = auth.AuthHostFor(dataHost); err != nil {
			return nil, "", mcp.Orgs{}, err
		}
	}
	cache := &mcpOrgCache{fetch: func(ctx context.Context) (auth.OrgList, error) {
		token, err := tokenProvider(ctx)
		if err != nil {
			return auth.OrgList{}, err
		}
		list, _, err := listOrgsFresh(ctx, dataHost, listHost, token)
		return list, err
	}}

	// Drive the generated API client through a refreshing+retrying transport
	// so long-running MCP sessions keep working as the token rotates; the
	// token is refreshed wherever the login lives (the router, for a router
	// tenant). Each call's org scope is set by ScopeTransport.
	refreshing, err := client.NewRefreshingHTTPClientWithContext(ctx, dataHost, tokenProvider, refreshProvider)
	if err != nil {
		return nil, "", mcp.Orgs{}, fmt.Errorf("failed to create client: %w", err)
	}
	httpClient := &http.Client{
		Timeout:       refreshing.Timeout,
		Transport:     mcp.ScopeTransport(notHostedTransport{next: refreshing.Transport, refused: cache.invalidate}),
		CheckRedirect: refreshing.CheckRedirect,
	}
	// Empty token literal is intentional: the refreshing transport's
	// RoundTrip injects (and rotates) the Authorization header after
	// api.Client.do sets it, so the static value in api.Client is
	// overridden on every request.
	apiClient := api.NewClient(dataHost, "", map[string]string{}, api.WithHTTPClient(httpClient))

	startInputs := orgInputsFor(dataHost, orgFlag, "--org")
	def := &mcpDefault{}
	resolveDefault := func(ctx context.Context) (*mcpDefault, error) {
		def.mu.Lock()
		defer def.mu.Unlock()
		if def.settled {
			return def, nil
		}
		var scope orgScope
		var err error
		if usesMachineToken() {
			var token string
			token, err = tokenProvider(ctx)
			if err == nil {
				scope, err = resolveOrgScope(ctx, dataHost, token,
					startInputs, false)
			}
		} else {
			var list auth.OrgList
			list, err = cache.get(ctx, false)
			if err == nil {
				var org auth.Org
				org, _, err = auth.ResolveOrgReason(dataHost, list, startInputs)
				if err == nil {
					err = checkMCPLogin(dataHost, org)
				}
				if err == nil {
					scope.Org, scope.Query = &org, org.Query()
				}
			}
		}

		var notChosen *auth.ErrOrgNotChosen
		switch {
		case errors.As(err, &notChosen) && notChosen.Unavailable == nil:
			def.err = fmt.Errorf("%s serves several of your organizations and the server started without a default; "+
				"pass the org argument (name or id), or restart the server with --org: %s", dataHost, describeChoices(notChosen.Orgs))
		case err != nil && !isOrgDecision(err):
			return nil, err
		case err != nil:
			def.err = err
		default:
			def.org, def.query = scope.Org, scope.Query
			def.label = scopeLabel(scope)
		}
		def.settled = true
		return def, nil
	}

	orgs := mcp.Orgs{
		Resolve: func(ctx context.Context, org string) (map[string]string, string, error) {
			if org == "" {
				d, err := resolveDefault(ctx)
				if err != nil {
					return nil, "", err
				}
				if d.err != nil {
					return nil, "", d.err
				}
				if d.org != nil && !usesMachineToken() {
					list, err := cache.get(ctx, false)
					if err != nil {
						return nil, "", err
					}
					if err := d.availableOn(dataHost, list); err != nil {
						return nil, "", err
					}
				}
				return d.query, d.label, nil
			}
			in := auth.OrgInputs{Flag: org, FlagSource: "org argument"}
			if usesMachineToken() {
				token, err := tokenProvider(ctx)
				if err != nil {
					return nil, "", err
				}
				scope, err := resolveOrgScope(ctx, dataHost, token, in, false)
				if err != nil {
					return nil, "", err
				}
				return scope.Query, scopeLabel(scope), nil
			}
			list, err := cache.get(ctx, false)
			if err != nil {
				return nil, "", err
			}
			o, err := auth.ResolveOrg(dataHost, list, in)
			if err != nil {
				// The list may predate a new or moved org: look once more.
				if list, err = cache.get(ctx, true); err != nil {
					return nil, "", err
				}
				if o, err = auth.ResolveOrg(dataHost, list, in); err != nil {
					return nil, "", err
				}
			}
			if err := checkMCPLogin(dataHost, o); err != nil {
				return nil, "", err
			}
			return o.Query(), o.String(), nil
		},
		List: func(ctx context.Context) (any, error) {
			token, err := tokenProvider(ctx)
			if err != nil {
				return nil, err
			}
			out, err := orgListing(ctx, dataHost, token, startInputs)
			if err != nil {
				return nil, err
			}
			if d, err := resolveDefault(ctx); err == nil {
				out["selected"], out["selection"] = nil, nil
				if d.err != nil {
					out["selection"] = d.err.Error()
				} else {
					out["selected"] = d.label
					out["selection"] = "fixed when this server started"
				}
			}
			return out, nil
		},
	}

	return apiClient, toolSet, orgs, nil
}

func scopeLabel(scope orgScope) string {
	if scope.Org != nil {
		return scope.Org.String()
	}
	if id := scope.Query["githubOwnerId"]; id != "" {
		return "githubOwnerId " + id
	}
	return "the API token's own organization"
}

func describeChoices(orgs []auth.Org) string {
	choices := make([]string, len(orgs))
	for i, o := range orgs {
		choices[i] = o.String()
	}
	return strings.Join(choices, ", ")
}

// isOrgDecision reports whether err is an answer about the org (none, too
// many, not found, gone) rather than a failure to reach the org list.
func isOrgDecision(err error) bool {
	var notChosen *auth.ErrOrgNotChosen
	var notSignedIn *auth.ErrOrgNotSignedIn
	return errors.As(err, &notChosen) || errors.As(err, &notSignedIn) || errors.Is(err, errMCPOtherLogin) ||
		errors.Is(err, auth.ErrNoOrgs) || errors.Is(err, auth.ErrOrgNotFound)
}

var errMCPOtherLogin = errors.New("this MCP server runs with the login of another organization")

// checkMCPLogin refuses an org of an install that needs another login than the one the server started with.
func checkMCPLogin(dataHost string, org auth.Org) error {
	tenant, err := auth.SelectedTenant(dataHost)
	if err != nil {
		return err
	}
	if org.Tenant != tenant {
		return fmt.Errorf("%w: restart the MCP server with --org %q", errMCPOtherLogin, org.Name)
	}
	return nil
}

// notHostedTransport drops the server's cached org list when the data host
// says an org is not hosted there, so the next call sees where it moved. The
// refused request is returned as is, never replayed.
type notHostedTransport struct {
	next    http.RoundTripper
	refused func()
}

func (t notHostedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.next.RoundTrip(req)
	if err != nil || resp.StatusCode != http.StatusForbidden {
		return resp, err
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	if readErr == nil && bytes.Contains(body, []byte("is not hosted on this instance")) {
		t.refused()
	}
	return resp, nil
}

func init() {
	rootCmd.AddCommand(mcpCmd)
	mcpCmd.AddCommand(mcpServeCmd)

	addMCPServeFlags(mcpServeCmd.Flags())

	mcpCmd.AddCommand(mcpLoginCmd)
	mcpLoginCmd.Flags().String("remote-url", mcpremote.DefaultURL, "Hosted Nullify MCP server to sign in to")
}

func addMCPServeFlags(flags *pflag.FlagSet) {
	flags.String("repo", "", "Repository (owner/name preferred) that findings searches and metrics default to; detected from the git remote if not set")
	flags.String("tools", "default", "Tool set to register ("+strings.Join(mcp.ValidToolSets(), ", ")+")")
	flags.Bool("remote", false, "Relay to the hosted Nullify MCP server instead of running the tools locally")
	flags.String("remote-url", mcpremote.DefaultURL, "Hosted Nullify MCP server that --remote relays to")
	flags.Bool("gateway", false, "Bridge stdio MCP to the Agent Gateway (/manager/agent-gateway/v1/mcp)")
}

// mcpRemoteFlags reports whether serve relays to the hosted server, and to
// which URL. Flags of the local server are refused with --remote.
func mcpRemoteFlags(flags *pflag.FlagSet) (bool, string, error) {
	remote, _ := flags.GetBool("remote")
	remoteURL, _ := flags.GetString("remote-url")
	switch {
	case !remote && flags.Changed("remote-url"):
		return false, "", errors.New("--remote-url needs --remote")
	case remote && (flags.Changed("tools") || flags.Changed("repo")):
		return false, "", errors.New("--tools and --repo apply to the local server; the hosted server chooses its own tools")
	}
	return remote, remoteURL, nil
}

var mcpLoginCmd = &cobra.Command{
	Use:   "login",
	Short: "Sign in to the hosted MCP server for 'nullify mcp serve --remote'",
	Long: "Sign in to the hosted Nullify MCP server in your browser, for 'nullify mcp serve --remote'. " +
		"The relay registers its own OAuth client with the hosted server and keeps that sign-in in ~/.nullify/mcp-remote.json; " +
		"it does not use your 'nullify auth login' session. Sign in here first when your AI tool gives an MCP server little time to start.",
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		remoteURL, _ := cmd.Flags().GetString("remote-url")
		client, err := newMCPRemoteClient(remoteURL)
		if err != nil {
			return err
		}
		return client.SignIn(cmd.Context())
	},
}

// serveGatewayMCP bridges stdio MCP messages to /manager/agent-gateway/v1/mcp
// via the session proxy.
func serveGatewayMCP(ctx context.Context) error {
	gc, err := gatewayclient.NewFromEnv()
	if err != nil {
		return err
	}
	if err := gc.ServeMCPStdio(ctx, os.Stdin, os.Stdout, os.Stderr); err != nil {
		return fmt.Errorf("MCP gateway error: %w", err)
	}
	return nil
}

// serveRemoteRelay relays stdio to the hosted MCP server. Stdout carries
// only MCP messages; sign-in prompts and relay errors go to stderr.
func serveRemoteRelay(ctx context.Context, remoteURL string) error {
	client, err := newMCPRelayClient(remoteURL)
	if err != nil {
		return err
	}
	relay := &mcpremote.Relay{Client: client, In: os.Stdin, Out: os.Stdout, Log: os.Stderr}
	if err := relay.Run(ctx); err != nil {
		return fmt.Errorf("MCP relay error: %w", err)
	}
	return nil
}

// newMCPRelayClient is the relay's client: it uses the token in
// NULLIFY_MCP_TOKEN, when set, instead of a browser sign-in.
func newMCPRelayClient(remoteURL string) (*mcpremote.Client, error) {
	client, err := newMCPRemoteClient(remoteURL)
	if err != nil {
		return nil, err
	}
	client.StaticToken = strings.TrimSpace(os.Getenv(mcpremote.StaticTokenEnv))
	return client, nil
}

func newMCPRemoteClient(remoteURL string) (*mcpremote.Client, error) {
	server, err := mcpremote.ParseServerURL(remoteURL, mcpremote.NullifyHosts)
	if err != nil {
		return nil, err
	}
	path, err := auth.MCPRemotePath()
	if err != nil {
		return nil, err
	}
	return &mcpremote.Client{
		Server:      server,
		Allowed:     mcpremote.NullifyHosts,
		HTTP:        mcpremote.NewHTTPClient(2 * time.Minute),
		Store:       mcpremote.Store{Path: path},
		OpenBrowser: auth.OpenBrowser,
		Prompt:      os.Stderr,
	}, nil
}

func newRefreshingAPIClient(ctx context.Context, authCtx *commandAuthContext, queryParams map[string]string) (*api.Client, error) {
	tokenProvider, refreshProvider := mcpTokenProviders(authCtx.AuthHost)
	httpClient, err := client.NewRefreshingHTTPClientWithContext(ctx, authCtx.DataHost, tokenProvider, refreshProvider)
	if err != nil {
		return nil, err
	}

	return api.NewClient(authCtx.DataHost, "", queryParams, api.WithHTTPClient(httpClient)), nil
}

func mcpTokenProviders(authHost string) (client.ContextTokenProvider, client.ContextTokenProvider) {
	tokenProvider := func(ctx context.Context) (string, error) {
		return lib.GetNullifyToken(ctx, authHost, nullifyToken, githubToken)
	}
	refreshProvider := func(ctx context.Context) (string, error) {
		return lib.RefreshNullifyToken(ctx, authHost, nullifyToken, githubToken)
	}
	return tokenProvider, refreshProvider
}

// mcpDefaults returns the defaults that the server applies to calls: the
// repository of --repo, otherwise the owner/name of the git remote that detect
// reads.
func mcpDefaults(repoFlag string, detect func() string) mcp.Defaults {
	repo := strings.TrimSpace(repoFlag)
	if repo == "" {
		repo = detect()
	}
	return mcp.Defaults{Repository: repo}
}
