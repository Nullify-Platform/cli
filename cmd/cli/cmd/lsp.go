package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/instance"
	"github.com/nullify-platform/cli/internal/logger"
	"github.com/nullify-platform/cli/internal/lsp"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/spf13/cobra"
)

// errOtherInstallOrg is returned because the login of a self-hosted installation is chosen once for a process.
var errOtherInstallOrg = errors.New("one editor window shows one organization of a self-hosted installation. Open the other repository in its own window")

var lspCmd = &cobra.Command{
	Use:   "lsp",
	Short: "Start the language server for editors",
	Long: "Start the Nullify language server over stdio. An editor starts this command and shows the results of Nullify on the lines that they are about: " +
		"secrets in open files, open findings of the repository, and problems with the packages that a manifest adds.\n\n" +
		"Open files are checked for secrets on this computer. Findings and package checks need a login: run 'nullify auth login' first.",
	Example: "  nullify lsp --stdio",
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		// Only the protocol goes to stdout. Everything else that this process prints goes to stderr.
		protocol := os.Stdout
		os.Stdout = os.Stderr
		defer func() { os.Stdout = protocol }()

		git, err := checkedGitBinary()
		if err != nil {
			logger.L(cmd.Context()).Info("git not found", logger.Err(err))
		}
		connector := &lspConnector{}
		return lsp.Run(cmd.Context(), lsp.Config{In: os.Stdin, Out: protocol, Version: logger.Version, Git: git, Connect: connector.connect})
	},
}

func init() {
	lspCmd.Flags().Bool("stdio", true, "Use stdin and stdout, which is the only way to connect")
	rootCmd.AddCommand(lspCmd)
}

// lspConnector signs in for one repository owner at a time, because the login of an installation is process state.
type lspConnector struct {
	mu     sync.Mutex
	tenant string
}

func (l *lspConnector) connect(ctx context.Context, owner string) (lsp.Session, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	authCtx, err := resolveOwnerAuth(ctx, owner, false)
	if errors.Is(err, errNotAuthenticated) || errors.Is(err, errNoHost) || errors.Is(err, auth.ErrLoginExpired) {
		return lsp.Session{}, fmt.Errorf("%w: %w", lsp.ErrNotSignedIn, err)
	}
	if err != nil {
		return lsp.Session{}, err
	}
	if instance.IsSelfHosted(authCtx.DataHost) && authCtx.Org != nil && authCtx.Org.Tenant != "" {
		if l.tenant != "" && l.tenant != authCtx.Org.Tenant {
			return lsp.Session{}, errors.Join(errOtherInstallOrg, auth.UseTenant(authCtx.DataHost, l.tenant))
		}
		l.tenant = authCtx.Org.Tenant
	}

	c, err := orgAPIClient(ctx, authCtx, authCtx.QueryParams)
	if err != nil {
		return lsp.Session{}, err
	}
	policy := pkgpolicy.Config{
		Gateway: managedGateway(), UserAgent: "Nullify-CLI/" + logger.Version, DenyUnchecked: managedDenyUnchecked(managedSettings),
		Explainer: pkgpolicy.APIExplainer{Client: func(context.Context) (*api.Client, error) { return c, nil }},
	}
	return lsp.Session{Client: c, Policy: pkgpolicy.NewChecker(policy), Dashboard: strings.TrimSuffix(dashboardURL(authCtx.DataHost), "/")}, nil
}
