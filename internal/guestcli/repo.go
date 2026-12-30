package guestcli

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
)

func newRepoCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "repo",
		Short: "Clone and fetch repositories with no login",
		Long:  "Clone and fetch the repositories that this session may read. A push is refused: the work of a session leaves through its own output.",
		Example: "  nullify repo clone <owner>/<repo> --depth 1\n" +
			"  nullify repo fetch main",
	}
	cmd.AddCommand(newCloneCmd(), newFetchCmd(), newPushCmd())
	return cmd
}

func newCloneCmd() *cobra.Command {
	var provider, branch string
	var depth int
	var asJSON bool
	cmd := &cobra.Command{
		Use:     "clone <owner/repo> [directory]",
		Short:   "Clone a repository",
		Long:    "Clone a repository through the gateway. Later 'git fetch' and 'git pull' in the clone work too.",
		Example: "  nullify repo clone <owner>/<repo>\n  nullify repo clone <owner>/<repo> work --branch main --depth 1",
		Args:    inputArgs(cobra.RangeArgs(1, 2)),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := newClient(os.Getenv)
			if err != nil {
				return err
			}
			target, err := c.repository(cmd.Context(), args[0], provider)
			if err != nil {
				return err
			}
			directory := path.Base(target.name)
			if len(args) == 2 {
				directory = args[1]
			}

			gitArgs := []string{"clone", "-c", c.directGit()}
			if depth > 0 {
				gitArgs = append(gitArgs, "--depth", strconv.Itoa(depth))
			}
			if branch != "" {
				gitArgs = append(gitArgs, "--branch", branch)
			}
			if err := c.git(cmd, target, append(gitArgs, "--", c.base+target.path(), directory)); err != nil {
				return err
			}
			return printRepository(cmd, asJSON, target, directory)
		},
	}
	registerProvider(cmd, &provider)
	cmd.Flags().StringVar(&branch, "branch", "", "Branch or tag to check out")
	cmd.Flags().IntVar(&depth, "depth", 0, "Get only this number of commits")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Print JSON (the default when stdout is not a terminal)")
	return cmd
}

func registerProvider(cmd *cobra.Command, provider *string) {
	cmd.Flags().StringVar(provider, "provider", "", "Git provider: github | gitlab | bitbucket | azure (default: from the address, else the connected one)")
}

func newFetchCmd() *cobra.Command {
	var provider, directory, remote string
	var depth int
	var asJSON bool
	cmd := &cobra.Command{
		Use:     "fetch [ref...]",
		Short:   "Fetch commits into a clone",
		Long:    "Fetch commits through the gateway. It works in every clone, also one whose remote is the address of the provider, and does not change the remote.",
		Example: "  nullify repo fetch\n  nullify repo fetch main --dir work\n  nullify repo fetch pull/12/head",
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := newClient(os.Getenv)
			if err != nil {
				return err
			}
			address, err := remoteAddress(cmd.Context(), directory, remote)
			if err != nil {
				return err
			}
			target, err := c.repository(cmd.Context(), address, provider)
			if err != nil {
				return err
			}

			gitArgs := []string{"-C", directory, "-c", c.directGit(), "-c", "url." + c.base + target.path() + ".insteadOf=" + address, "fetch"}
			if depth > 0 {
				gitArgs = append(gitArgs, "--depth", strconv.Itoa(depth))
			}
			if err := c.git(cmd, target, append(append(gitArgs, "--", remote), args...)); err != nil {
				return err
			}
			return printRepository(cmd, asJSON, target, directory)
		},
	}
	registerProvider(cmd, &provider)
	cmd.Flags().StringVar(&directory, "dir", ".", "Folder of the clone")
	cmd.Flags().StringVar(&remote, "remote", "origin", "Name of the remote")
	cmd.Flags().IntVar(&depth, "depth", 0, "Get only this number of commits")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Print JSON (the default when stdout is not a terminal)")
	return cmd
}

func newPushCmd() *cobra.Command {
	return &cobra.Command{
		Use:                "push",
		Short:              "Not available: says how the work of a session leaves",
		DisableFlagParsing: true,
		RunE: func(*cobra.Command, []string) error {
			return fmt.Errorf("%w: a sandbox session cannot push. Leave the change in the workspace: Nullify publishes it as the output of this session", ErrNotAllowed)
		},
	}
}

func printRepository(cmd *cobra.Command, asJSON bool, target repository, directory string) error {
	return printDocument(cmd, asJSON, map[string]string{"repository": target.name, "provider": target.provider, "directory": directory}, func(io.Writer) error { return nil })
}

type repository struct {
	provider string
	name     string
}

func (r repository) path() string {
	return (&url.URL{Path: "/git/" + r.provider + "/" + r.name + ".git"}).EscapedPath()
}

// repository reads owner/repo or the address of a repository. The provider
// comes from the flag, then the address, then the connected Git provider.
func (c *client) repository(ctx context.Context, address, provider string) (repository, error) {
	host, name := splitAddress(address)
	if rest, ok := strings.CutPrefix(name, "git/"); ok && loopbackHost(host) {
		host, name, _ = strings.Cut(rest, "/")
	}
	azure, isAzure := azureAddress(host, name)
	if isAzure {
		if provider != "" && provider != "azure" {
			return repository{}, fmt.Errorf("%w: %s is in Azure DevOps, not in %s", ErrInput, address, provider)
		}
		provider, name = "azure", azure.project+"/"+azure.name
	}
	name = strings.TrimSuffix(strings.Trim(name, "/"), ".git")
	if strings.Count(name, "/") == 0 || strings.Contains(address, "..") || strings.Contains(name, "..") || strings.ContainsAny(name, "?#%\\") ||
		(!isAzure && strings.HasSuffix(strings.ToLower(host), azureCloud)) {
		return repository{}, fmt.Errorf("%w: name the repository as owner/repo", ErrInput)
	}
	for _, known := range []string{"github", "gitlab", "bitbucket", "azure"} {
		if provider == "" && strings.Contains(host, known) {
			provider = known
		}
	}
	if provider == "" {
		catalog, err := c.catalog(ctx)
		if err != nil {
			return repository{}, err
		}
		git := catalog.integration("git")
		if !git.Connected && git.Reason != "" {
			return repository{}, fmt.Errorf("%w: %s", ErrNotConnected, git.Reason)
		}
		if len(git.Providers) != 1 {
			return repository{}, fmt.Errorf("%w: name the Git provider with --provider (connected: %s)", ErrInput, strings.Join(git.Providers, ", "))
		}
		provider = git.Providers[0]
	}
	if isAzure {
		if err := c.checkAzureOrganisation(ctx, azure); err != nil {
			return repository{}, err
		}
	}
	return repository{provider: url.PathEscape(provider), name: name}, nil
}

// splitAddress returns the host and path of https://host/path, host/path,
// ssh://git@host/path and git@host:path. A text with no host is a path.
func splitAddress(address string) (string, string) {
	if u, err := url.Parse(address); err == nil && u.Host != "" {
		return u.Host, strings.TrimPrefix(u.Path, "/")
	}
	if host, name, ok := strings.Cut(address, ":"); ok {
		if plain, err := url.PathUnescape(name); err == nil {
			name = plain
		}
		return host[strings.LastIndex(host, "@")+1:], name
	}
	if host, name, _ := strings.Cut(address, "/"); strings.Contains(host, ".") && strings.Contains(name, "/") {
		return host, name
	}
	return "", address
}

// loopbackHost reports an address of the gateway. The port of the gateway can change
// between two runs of a sandbox, so a clone can name an earlier one.
func loopbackHost(host string) bool {
	u, err := url.Parse("http://" + host)
	return err == nil && (u.Hostname() == "127.0.0.1" || u.Hostname() == "::1")
}

func remoteAddress(ctx context.Context, directory, remote string) (string, error) {
	out, err := exec.CommandContext(ctx, "git", "-C", directory, "config", "--get", "remote."+remote+".url").Output()
	address := strings.TrimSpace(string(out))
	if err != nil || address == "" {
		return "", fmt.Errorf("%w: %s has no Git remote %q", ErrInput, directory, remote)
	}
	return address, nil
}

// directGit is the Git setting that keeps the loopback gateway away from a
// proxy.
func (c *client) directGit() string { return "http." + c.base + "/.proxy=" }

// git runs one Git command. When it fails, it asks the gateway for the
// reason, because Git shows only the HTTP status.
func (c *client) git(cmd *cobra.Command, target repository, args []string) error {
	run := exec.CommandContext(cmd.Context(), "git", args...)
	run.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	run.Stdout = cmd.ErrOrStderr()
	run.Stderr = cmd.ErrOrStderr()
	gitErr := run.Run()
	if gitErr == nil {
		return nil
	}

	resp, err := c.do(cmd.Context(), request{method: http.MethodGet, path: target.path() + "/info/refs?service=git-upload-pack", read: true})
	if err != nil {
		return err
	}
	if !resp.ok() {
		return statusError(resp, true)
	}
	return fmt.Errorf("%w: git: %w", ErrFailed, gitErr)
}
