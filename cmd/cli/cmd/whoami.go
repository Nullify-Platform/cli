package cmd

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"time"

	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/output"
	"github.com/spf13/cobra"
)

var whoamiCmd = &cobra.Command{
	Use:   "whoami",
	Short: "Show the host, auth source and organization commands run as",
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()

		whoamiHost, err := resolveHostE(ctx)
		if err != nil {
			return err
		}

		info := map[string]any{
			"host": whoamiHost,
		}

		hosts, hostsErr := commandHostsFor(ctx, whoamiHost)
		if hostsErr == nil {
			info["auth_host"] = hosts.AuthHost
			info["data_host"] = hosts.DataHost
		}

		hostCreds, _, ok, err := auth.LookupCredentials(whoamiHost)
		switch {
		case hostsErr != nil:
			info["authenticated"] = false
			info["error"] = hostsErr.Error()
		case usesMachineToken():
			// An API token or a GitHub Actions exchange overrides any stored
			// login, as it does for every other command.
			info["authenticated"] = true
			info["auth"] = machineTokenSource()
			info["org"] = describeOrg(ctx, whoamiHost)
		case err != nil:
			info["authenticated"] = false
			info["error"] = "no credentials found"
		case !ok:
			info["authenticated"] = false
			info["error"] = fmt.Sprintf("no credentials for host %s", hosts.AuthHost)
		default:
			info["authenticated"] = true
			info["auth"] = "login"
			info["org"] = describeOrg(ctx, whoamiHost)

			hostCreds, _, ok, err = auth.LookupCredentials(whoamiHost)
			if err != nil {
				return fmt.Errorf("read the credentials after sign-in: %w", err)
			}
			if ok && hostCreds.ExpiresAt > 0 {
				maps.Copy(info, expiryFields(hostCreds.ExpiresAt))
			}
		}

		out, _ := json.MarshalIndent(info, "", "  ")

		if err := output.Print(cmd, out); err != nil {
			return err
		}
		return nil
	},
}

// expiryFields returns the expiry of the login that whoami shows, read after describeOrg because reading the
// organization can refresh the login: expires_at in Unix seconds, as before, and expires in RFC 3339 in local time,
// as 'nullify auth status' shows it.
func expiryFields(unix int64) map[string]any {
	return map[string]any{"expires_at": unix, "expires": time.Unix(unix, 0).Format(time.RFC3339)}
}

// machineTokenSource names the token source usesMachineToken found, in the
// order the token is resolved.
func machineTokenSource() string {
	if nullifyToken != "" || os.Getenv("NULLIFY_TOKEN") != "" {
		return "api_token"
	}
	return "github_actions"
}

func init() {
	rootCmd.AddCommand(whoamiCmd)
}
