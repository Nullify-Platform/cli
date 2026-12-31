package cmd

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/output"
)

const callerAccessTimeout = 3 * time.Second

// isInteractiveTerminal reports whether interactive prompts may run on the current terminal.
var isInteractiveTerminal = func() bool {
	return rootOpensChat(chatTerminal(), os.Getenv("CI"))
}

// fetchCallerAccess calls GET /admin/access/me on c. Overridden in tests when needed.
var fetchCallerAccess = func(ctx context.Context, c *api.Client) (*api.CallerAccess, error) {
	return c.GetCallerAccess(ctx)
}

type profileOutput struct {
	UserID           string   `json:"userId,omitempty"`
	UserCanonicalID  string   `json:"userCanonicalId,omitempty"`
	UserType         string   `json:"userType,omitempty"`
	UserTypeLabel    string   `json:"userTypeLabel,omitempty"`
	Mode             string   `json:"mode"`
	Role             string   `json:"role,omitempty"`
	TeamIDs          []string `json:"teamIds,omitempty"`
	LeadTeamIDs      []string `json:"leadTeamIds,omitempty"`
	TeamScopeEnabled bool     `json:"teamScopeEnabled,omitempty"`
}

func newProfileCmd() *cobra.Command {
	var setUserType string
	cmd := &cobra.Command{
		Use:   "profile",
		Short: "Show or update your Nullify user persona and access profile",
		Long: "Display your user persona (userType), effective CLI mode, RBAC role, teams, and led teams.\n\n" +
			"Use --set to update your persona on the server and sync your local CLI mode.",
		Example: `  nullify profile
  nullify profile --set engineering_leader
  nullify profile -o json
  nullify auth profile --set security_leader`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runProfile(cmd, setUserType)
		},
	}
	cmd.Flags().StringVar(&setUserType, "set", "", "Set your persona ("+strings.Join(auth.AllUserTypes(), ", ")+")")
	_ = cmd.RegisterFlagCompletionFunc("set", cobra.FixedCompletions(auth.AllUserTypes(), cobra.ShellCompDirectiveNoFileComp))
	return cmd
}

func runProfile(cmd *cobra.Command, setUserType string) error {
	ctx := cmd.Context()
	var canonical string
	if strings.TrimSpace(setUserType) != "" {
		var ok bool
		canonical, ok = auth.ParseUserType(setUserType)
		if !ok {
			return usageError("invalid user type %q: choose one of %s", setUserType, strings.Join(auth.AllUserTypes(), ", "))
		}
	}

	authCtx, err := resolveCommandAuth(ctx)
	if err != nil {
		return err
	}
	c := authCtx.APIClient()
	orgID := orgIDFromAuth(authCtx)

	var access *api.CallerAccess
	if canonical != "" {
		updated, err := c.SetCallerUserType(ctx, canonical)
		if err != nil {
			return writeError(err)
		}
		if refreshed, err := fetchCallerAccess(ctx, c); err == nil && refreshed != nil {
			access = refreshed
			if access.UserType == "" {
				access.UserType = canonical
			}
		} else {
			access = &api.CallerAccess{
				UserID:   updated.UserID,
				UserType: canonical,
			}
		}
		if err := auth.SaveCachedProfile(authCtx.DataHost, orgID, cachedProfileFromAccess(access)); err != nil {
			return fmt.Errorf("save cached profile: %w", err)
		}
		if mode := auth.ModeForUserType(canonical); mode != "" {
			if err := auth.SelectMode(mode); err != nil {
				return fmt.Errorf("save persona mode: %w", err)
			}
		}
	} else {
		access, err = fetchCallerAccess(ctx, c)
		if err != nil {
			return writeError(err)
		}
		_ = auth.SaveCachedProfile(authCtx.DataHost, orgID, cachedProfileFromAccess(access))
	}

	effectiveMode, err := resolvePersonaModeFor(access.UserType)
	if err != nil {
		return err
	}

	out := profileOutput{
		UserID:           access.UserID,
		UserCanonicalID:  access.UserCanonicalID,
		UserType:         access.UserType,
		UserTypeLabel:    auth.UserTypeDisplayName(access.UserType),
		Mode:             string(effectiveMode),
		Role:             access.Role,
		TeamIDs:          slices.Clone(access.TeamIDs),
		LeadTeamIDs:      slices.Clone(access.LeadTeamIDs),
		TeamScopeEnabled: access.TeamScopeEnabled,
	}
	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	return printView(cmd, data, func() (string, error) {
		return formatProfileText(out, effectiveMode), nil
	})
}

func formatProfileText(out profileOutput, mode auth.PersonaMode) string {
	var lines []string
	if out.UserType != "" {
		label := out.UserTypeLabel
		if label == "" {
			label = out.UserType
		}
		lines = append(lines, fmt.Sprintf("User type:   %s (%s)", output.Cell(label, 0), output.Cell(out.UserType, 0)))
	} else {
		lines = append(lines, "User type:   not set (run 'nullify profile --set <role>')")
	}
	modeLabel := mode.Label()
	if modeLabel != "" {
		lines = append(lines, fmt.Sprintf("CLI mode:    %s (%s)", modeLabel, mode))
	} else {
		lines = append(lines, fmt.Sprintf("CLI mode:    %s", out.Mode))
	}
	if out.Role != "" {
		lines = append(lines, fmt.Sprintf("Role:        %s", output.Cell(out.Role, 0)))
	}
	if out.UserID != "" {
		lines = append(lines, fmt.Sprintf("User ID:     %s", output.Cell(out.UserID, 0)))
	}
	if len(out.TeamIDs) > 0 {
		lines = append(lines, fmt.Sprintf("Teams:       %s", output.Cell(strings.Join(out.TeamIDs, ", "), 0)))
	} else {
		lines = append(lines, "Teams:       none")
	}
	if len(out.LeadTeamIDs) > 0 {
		lines = append(lines, fmt.Sprintf("Lead teams:  %s", output.Cell(strings.Join(out.LeadTeamIDs, ", "), 0)))
	}
	if out.TeamScopeEnabled {
		lines = append(lines, "Team scope:  enabled")
	}
	return strings.Join(lines, "\n")
}

func orgIDFromAuth(authCtx *commandAuthContext) string {
	if authCtx == nil {
		return ""
	}
	if authCtx.Org != nil && strings.TrimSpace(authCtx.Org.ID) != "" {
		return strings.TrimSpace(authCtx.Org.ID)
	}
	for _, key := range []string{"githubOwnerId", "gitlabGroupId", "azureOrganizationId", "bitbucketWorkspaceId"} {
		if v := strings.TrimSpace(authCtx.QueryParams[key]); v != "" {
			return v
		}
	}
	if pick := auth.StoredPick(authCtx.DataHost); pick != nil && strings.TrimSpace(pick.ID) != "" {
		return strings.TrimSpace(pick.ID)
	}
	return ""
}

func cachedProfileFromAccess(access *api.CallerAccess) auth.CachedProfile {
	if access == nil {
		return auth.CachedProfile{}
	}
	return auth.CachedProfile{
		UserType:    access.UserType,
		LeadTeamIDs: slices.Clone(access.LeadTeamIDs),
		Role:        access.Role,
		UserID:      access.UserID,
		FetchedAt:   time.Now().UTC(),
	}
}

func profileUserType(p *auth.CachedProfile) string {
	if p == nil {
		return ""
	}
	return p.UserType
}

func profileLeadTeamIDs(p *auth.CachedProfile) []string {
	if p == nil || len(p.LeadTeamIDs) == 0 {
		return nil
	}
	return slices.Clone(p.LeadTeamIDs)
}

func localCacheScope() (dataHost, orgID string, ok bool) {
	target, err := resolveHostE(context.Background())
	if err != nil {
		return "", "", false
	}
	dataHost = target
	if auth.IsRouterHost(target) {
		if dh, err := auth.DataHost(target); err == nil && dh != "" {
			dataHost = dh
		}
	}
	if pick := auth.StoredPick(dataHost); pick != nil && strings.TrimSpace(pick.ID) != "" {
		orgID = strings.TrimSpace(pick.ID)
	} else if envID := strings.TrimSpace(os.Getenv("NULLIFY_GITHUB_OWNER_ID")); envID != "" {
		orgID = envID
	}
	return dataHost, orgID, true
}

func localCachedProfile() *auth.CachedProfile {
	dataHost, orgID, ok := localCacheScope()
	if !ok {
		return nil
	}
	profile, found, err := auth.LoadCachedProfile(dataHost, orgID)
	if err != nil || !found {
		return nil
	}
	return profile
}

func fetchAndCacheCallerProfile(ctx context.Context, authCtx *commandAuthContext, c *api.Client) *auth.CachedProfile {
	if authCtx == nil {
		return localCachedProfile()
	}
	orgID := orgIDFromAuth(authCtx)
	if c != nil && !usesMachineToken() {
		fCtx, cancel := context.WithTimeout(ctx, callerAccessTimeout)
		defer cancel()
		if access, err := fetchCallerAccess(fCtx, c); err == nil && access != nil {
			cached := cachedProfileFromAccess(access)
			_ = auth.SaveCachedProfile(authCtx.DataHost, orgID, cached)
			return &cached
		}
	}
	if profile, ok, err := auth.LoadCachedProfile(authCtx.DataHost, orgID); err == nil && ok {
		return profile
	}
	return nil
}

// ensureUserTypeInteractive checks whether the signed-in user has a canonical userType set on the server.
// When running in an interactive terminal (not CI, not --quiet, not machine token) and userType is unset,
// it lists the five canonical personas and lets the user choose one or press Enter to skip without blocking.
func ensureUserTypeInteractive(ctx context.Context, in io.Reader, out io.Writer) *auth.CachedProfile {
	if quiet || usesMachineToken() || !isInteractiveTerminal() {
		return localCachedProfile()
	}
	if in == nil {
		in = os.Stdin
	}
	if out == nil {
		out = os.Stdout
	}

	authCtx, err := resolveScopedAuth(ctx, false)
	if err != nil {
		return localCachedProfile()
	}
	c := authCtx.APIClient()
	orgID := orgIDFromAuth(authCtx)

	fCtx, cancel := context.WithTimeout(ctx, callerAccessTimeout)
	access, err := fetchCallerAccess(fCtx, c)
	cancel()
	if err != nil || access == nil {
		if cached, ok, loadErr := auth.LoadCachedProfile(authCtx.DataHost, orgID); loadErr == nil && ok {
			return cached
		}
		return nil
	}

	cached := cachedProfileFromAccess(access)
	_ = auth.SaveCachedProfile(authCtx.DataHost, orgID, cached)
	if strings.TrimSpace(access.UserType) != "" {
		return &cached
	}

	updated := promptForUserType(ctx, c, authCtx.DataHost, orgID, access, in, out)
	if updated != nil {
		return updated
	}
	return &cached
}

func promptForUserType(ctx context.Context, c *api.Client, dataHost, orgID string, access *api.CallerAccess, in io.Reader, out io.Writer) *auth.CachedProfile {
	types := auth.AllUserTypes()
	fmt.Fprintln(out, "\nSelect your role so Nullify can tailor your CLI experience (press Enter to skip):")
	for i, ut := range types {
		fmt.Fprintf(out, "  %d) %-20s (%s)\n", i+1, auth.UserTypeDisplayName(ut), ut)
	}
	fmt.Fprint(out, "Role [1-5, Enter to skip]: ")

	line, err := bufio.NewReader(in).ReadString('\n')
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || (err != nil && trimmed == "") {
		return nil
	}

	var chosen string
	if idx, convErr := strconv.Atoi(trimmed); convErr == nil && idx >= 1 && idx <= len(types) {
		chosen = types[idx-1]
	} else if parsed, ok := auth.ParseUserType(trimmed); ok {
		chosen = parsed
	} else {
		fmt.Fprintln(out, "Skipped: unrecognized selection. You can set it anytime with 'nullify profile --set <role>'.")
		return nil
	}

	sCtx, cancel := context.WithTimeout(ctx, callerAccessTimeout)
	defer cancel()
	if _, err := c.SetCallerUserType(sCtx, chosen); err != nil {
		fmt.Fprintf(out, "Could not save role (%v). You can set it later with 'nullify profile --set %s'.\n", err, chosen)
		return nil
	}

	access.UserType = chosen
	cached := cachedProfileFromAccess(access)
	_ = auth.SaveCachedProfile(dataHost, orgID, cached)

	mode := auth.ModeForUserType(chosen)
	fmt.Fprintf(out, "Saved role: %s (CLI mode: %s). Change anytime with 'nullify profile --set <role>'.\n", auth.UserTypeDisplayName(chosen), mode.Label())
	return &cached
}

func init() {
	rootCmd.AddCommand(newProfileCmd())
	authCmd.AddCommand(newProfileCmd())
}
