package wizard

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/lib"
)

// PromptHost asks for the sign-in address without changing the saved host.
func PromptHost(in io.Reader, out io.Writer) (string, error) {
	fmt.Fprintln(out, `
Where do you sign in?
  Nullify Cloud     Press Enter for app.nullify.ai
  Dedicated         Enter your dashboard address, e.g. app.acme.nullify.ai
  Self-hosted       Enter the HTTPS API URL from your administrator.
                    Kubernetes example: https://nullify.example.com/api`)

	reader := bufio.NewReader(in)
	for {
		fmt.Fprint(out, "Address [app.nullify.ai] (Ctrl+C to cancel): ")
		line, err := reader.ReadString('\n')
		if err != nil {
			return "", fmt.Errorf("read sign-in address: %w", err)
		}

		target, err := domainFromInput(line)
		if err == nil {
			return target, nil
		}
		fmt.Fprintf(out, "Invalid address. %s. Try again.\n", chat.SafeLine(err.Error()))
	}
}

func domainFromInput(input string) (string, error) {
	if strings.TrimSpace(input) == "" {
		return auth.RouterHost, nil
	}
	return lib.SanitizeNullifyHost(input)
}

// DomainStep uses the selected host or asks for one in a terminal.
func DomainStep(target *string, input io.Reader) Step {
	return Step{
		Name: "Choose where to sign in",
		Execute: func(ctx context.Context) error {
			if *target == "" {
				if input == nil {
					return fmt.Errorf("run 'nullify init' in a terminal or use 'nullify auth login' for app.nullify.ai")
				}
				choice, err := PromptHost(input, os.Stdout)
				if err != nil {
					return err
				}
				*target = choice
			}
			fmt.Printf("  Using %s\n", *target)
			return nil
		},
	}
}

// AuthStep saves the selected host after successful sign-in.
func AuthStep(target *string, picker auth.InstallationPicker, opts auth.LoginOptions) Step {
	return Step{
		Name: "Sign in to Nullify",
		Check: func(ctx context.Context) bool {
			if opts.PreserveHost && picker.Name == "" {
				return auth.CheckSession(ctx, *target) == nil
			}
			cfg, err := auth.LoadConfig()
			if err != nil || picker.Name != "" {
				return false
			}
			saved, err := lib.SanitizeNullifyHost(cfg.Host)
			return err == nil && saved == *target && auth.CheckSession(ctx, saved) == nil
		},
		Execute: func(ctx context.Context) error {
			return auth.LoginWith(ctx, *target, picker, opts)
		},
	}
}

// RepoStep detects the current git repository and displays the result.
func RepoStep() Step {
	return Step{
		Name: "Detect repository",
		Check: func(ctx context.Context) bool {
			return false // always show repo detection
		},
		Execute: func(ctx context.Context) error {
			repo := lib.DetectRepoFromGit()
			if repo == "" {
				fmt.Println("  No git repository detected. You can specify --repo when running commands.")
				return nil
			}

			fmt.Printf("  Detected repository: %s\n", repo)
			return nil
		},
	}
}

// MCPConfigStep detects AI tools and adds the nullify MCP server to the config
// that each one reads: the hosted server when hosted finds it, else the local
// server.
func MCPConfigStep(hosted HostedMCP, input io.Reader) Step {
	return Step{
		Name: "Configure MCP for AI tools",
		Check: func(ctx context.Context) bool {
			return false // always offer to configure
		},
		Execute: func(ctx context.Context) error {
			env, err := systemMCPEnv(ctx, hosted, input)
			if err != nil {
				return err
			}
			configureMCPClients(os.Stdout, env)
			return nil
		},
	}
}

// SummaryStep reads host/token from config at execution time and displays next steps.
func SummaryStep() Step {
	return Step{
		Name: "Check sign-in",
		Check: func(ctx context.Context) bool {
			return false
		},
		Execute: func(ctx context.Context) error {
			cfg, err := auth.LoadConfig()
			if err != nil {
				return fmt.Errorf("read the saved host: %w", err)
			}
			target, err := lib.SanitizeNullifyHost(cfg.Host)
			if err != nil {
				return err
			}
			if err := auth.CheckSession(ctx, target); err != nil {
				return fmt.Errorf("check the saved login: %w", err)
			}

			fmt.Println("  Run 'nullify auth status' to check your organization, 'nullify status' for security posture or 'nullify' for chat.")
			return nil
		},
	}
}
