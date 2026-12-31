package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"slices"
	"time"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/apierror"
	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/client"
	"github.com/nullify-platform/cli/internal/instance"
	"github.com/nullify-platform/cli/internal/lib"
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
			"host":          whoamiHost,
			"dashboard_url": instance.DashboardURL(whoamiHost),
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
			info["auth"] = machineTokenSource()
			refused, err := checkMachineToken(ctx, hosts)
			if err != nil {
				// Without an answer about the token, whoami claims neither.
				if refused {
					info["authenticated"] = false
				}
				info["error"] = err.Error()
				break
			}
			info["authenticated"] = true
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
			if profile := whoamiCallerProfile(ctx, hosts); profile != nil {
				if profile.UserType != "" {
					info["user_type"] = profile.UserType
				}
				if len(profile.LeadTeamIDs) > 0 {
					info["lead_team_ids"] = profile.LeadTeamIDs
				}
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

// checkMachineToken asks the server to accept the token, because a command with
// no organization named leaves both to the server, and it answers a deleted
// token with an unrelated error. refused is false when the server did not tell. An
// older self-hosted server lists no organization for an unknown token, and also
// for a valid one while its GitHub App is not installed.
func checkMachineToken(ctx context.Context, hosts *commandAuthContext) (refused bool, err error) {
	token, err := lib.GetNullifyToken(ctx, hosts.AuthHost, nullifyToken, githubToken)
	if err != nil {
		var refusal *apierror.APIError
		refused = errors.As(err, &refusal) && slices.Contains([]int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden}, refusal.StatusCode)
		return refused, fmt.Errorf("cannot exchange the GitHub token: %w", err)
	}

	list, _, err := listOrgsFresh(ctx, hosts.DataHost, hosts.DataHost, token)
	switch {
	case errors.Is(err, auth.ErrTokenRejected):
		return true, fmt.Errorf("%s does not accept the token: it was deleted or expired, it is for another Nullify instance, or this address is not on the IP allowlist", hosts.DataHost)
	case err != nil:
		return false, fmt.Errorf("cannot check the token: %w", err)
	case len(list.Orgs)+len(list.Pending)+len(list.Elsewhere) == 0:
		return false, fmt.Errorf("cannot check the token: %s lists no organization for it. The token can be deleted or expired, or no Git provider is connected", hosts.DataHost)
	}
	return false, nil
}

// machineTokenSource names the token source usesMachineToken found, in the
// order the token is resolved.
func machineTokenSource() string {
	if nullifyToken != "" || os.Getenv("NULLIFY_TOKEN") != "" {
		return "api_token"
	}
	return "github_actions"
}

// whoamiCallerProfile returns the user's cached or live caller profile for whoami without failing the command.
func whoamiCallerProfile(ctx context.Context, hosts *commandAuthContext) *auth.CachedProfile {
	if hosts == nil {
		return nil
	}
	orgID := ""
	if pick := auth.StoredPick(hosts.DataHost); pick != nil {
		orgID = pick.ID
	}
	if cached, ok, err := auth.LoadCachedProfile(hosts.DataHost, orgID); err == nil && ok {
		return cached
	}
	authCtx, err := resolveScopedAuth(ctx, false)
	if err != nil {
		return nil
	}
	orgID = orgIDFromAuth(authCtx)
	if cached, ok, err := auth.LoadCachedProfile(authCtx.DataHost, orgID); err == nil && ok {
		return cached
	}
	fCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	c := api.NewClient(authCtx.DataHost, authCtx.Token, authCtx.QueryParams, api.WithHTTPClient(&http.Client{
		Timeout:       1500 * time.Millisecond,
		Transport:     http.DefaultTransport,
		CheckRedirect: client.StripBearerOnRedirect,
	}))
	access, err := fetchCallerAccess(fCtx, c)
	if err != nil || access == nil {
		return nil
	}
	cached := cachedProfileFromAccess(access)
	_ = auth.SaveCachedProfile(authCtx.DataHost, orgID, cached)
	return &cached
}

func init() {
	rootCmd.AddCommand(whoamiCmd)
}
