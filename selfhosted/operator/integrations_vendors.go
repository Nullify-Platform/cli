package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/spf13/cobra"
)

const (
	slackTokenFlag    = "slack-config-token"
	gitlabTokenFlag   = "gitlab-api-token"
	oktaTokenFlag     = "okta-api-token"
	keycloakTokenFlag = "keycloak-admin-token"
	forgeTokenFlag    = "forge-api-token"

	slackAPI               = "https://slack.com/api/"
	slackWebhookPath       = "/api/core/slack/webhook"
	slackInteractivityPath = "/api/core/slack/interactivity"
	teamsWebhookPath       = "/api/core/teams/messages"
	linearWebhookPath      = "/api/core/linear/webhook"
	jiraWebhookPath        = "/api/core/jira/forge/webhook"

	// vendorAppName is the name of the apps that the command registers, by
	// which it finds them again.
	vendorAppName = "Nullify"

	// teamsAppName is the name of the Teams app. The Teams CLI gives it to
	// the Entra application of the bot too, so it is not the name of the
	// Entra application of the sign-in.
	teamsAppName = "Nullify Teams bot"
)

// gitlabScopes are the scopes of the GitLab connect flow.
var gitlabScopes = []string{"api", "read_repository", "write_repository"}

// teamsPermissions are the Microsoft Graph application permissions that the
// product uses to find the teams, channels and people that it sends to.
var teamsPermissions = []string{"Team.ReadBasic.All", "Channel.ReadBasic.All", "Group.ReadBasic.All", "User.Read.All"}

// reusable is a key of the Secret that belongs to the app of the release,
// or nil when --rotate asks for a new one. The key that an interrupted
// rotation made is the new one.
func (o *integrationOptions) reusable(key string) []byte {
	if o.rotate && !o.rotated {
		return nil
	}
	return o.existing[key]
}

// setID keeps one more id of the app in its Secret.
func (o *integrationOptions) setID(key, value string) {
	if o.ids == nil {
		o.ids = map[string]string{}
	}
	o.ids[key] = value
}

// setKnown takes a secret that the vendor gave to the command.
func (o *integrationOptions) setKnown(flag, value string) {
	if o.known == nil {
		o.known = map[string]string{}
	}
	o.known[flag] = value
}

// vendorCall sends one request to the API of a vendor and decodes the JSON
// answer into out. The error names the call and the status, and not the
// answer, which can hold a secret. It refuses an address without TLS.
func vendorCall(ctx context.Context, client *http.Client, method, address string, header map[string]string, body, out any) (int, error) {
	if !strings.HasPrefix(address, "https://") {
		return 0, fmt.Errorf("%w: %s %s needs an https address, because the request has a credential. The command sent nothing", ErrInvalidOption, method, address)
	}
	var reader io.Reader
	contentType := "application/json"
	switch v := body.(type) {
	case nil:
	case url.Values:
		reader, contentType = strings.NewReader(v.Encode()), "application/x-www-form-urlencoded"
	default:
		encoded, err := json.Marshal(body)
		if err != nil {
			return 0, fmt.Errorf("encode the request of %s %s: %w", method, address, err)
		}
		reader = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(ctx, method, address, reader)
	if err != nil {
		return 0, fmt.Errorf("build the request of %s %s: %w", method, address, err)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", contentType)
	for key, value := range header {
		request.Header.Set(key, value)
	}
	response, err := withoutRedirects(client).Do(request)
	if err != nil {
		return 0, fmt.Errorf("%s %s: %w", method, address, err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode >= http.StatusMultipleChoices {
		return response.StatusCode, fmt.Errorf("%w: %s %s answers HTTP %d", ErrInvalidOption, method, address, response.StatusCode)
	}
	if out == nil {
		return response.StatusCode, nil
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, vendorAnswerLimit)).Decode(out); err != nil {
		return response.StatusCode, fmt.Errorf("read the answer of %s %s: %w", method, address, err)
	}
	return response.StatusCode, nil
}

// withoutRedirects is client for a request with a credential, which must not
// go to the target of a redirect.
func withoutRedirects(client *http.Client) *http.Client {
	direct := *client
	direct.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &direct
}

// vendorAnswerLimit is far above the size of a list of the apps of a vendor.
const vendorAnswerLimit = 16 << 20

// vendorTool runs the command-line tool of a vendor in dir and returns its
// standard output, which can hold a secret: the caller never prints it.
func vendorTool(ctx context.Context, dir, hint string, env []string, tool string, args ...string) (string, error) {
	if _, err := exec.LookPath(tool); err != nil {
		return "", fmt.Errorf("%w: %s. %s", ErrToolMissing, tool, hint)
	}
	command := exec.CommandContext(ctx, tool, args...)
	command.WaitDelay = commandWaitDelay
	command.Dir, command.Env = dir, append(os.Environ(), env...)
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	if err := command.Run(); err != nil {
		what := strings.Join(slices.DeleteFunc(slices.Clone(args[:min(len(args), 4)]), func(arg string) bool { return strings.HasPrefix(arg, "-") }), " ")
		return "", fmt.Errorf("%w: %s %s: %w: %s", ErrCommand, tool, what, err, truncate(cell(stderr.String()), 400))
	}
	return strings.TrimSpace(stdout.String()), nil
}

// slackAnswer is the answer of the Slack manifest methods.
type slackAnswer struct {
	OK          bool   `json:"ok"`
	Error       string `json:"error"`
	AppID       string `json:"app_id"`
	Credentials struct {
		ClientID      string `json:"client_id"`
		ClientSecret  string `json:"client_secret"`
		SigningSecret string `json:"signing_secret"`
	} `json:"credentials"`
	Errors []struct {
		Message string `json:"message"`
		Pointer string `json:"pointer"`
	} `json:"errors"`
}

func slackManifestCall(ctx context.Context, o *integrationOptions, method string, form url.Values, manifest map[string]any) (slackAnswer, error) {
	var answer slackAnswer
	token, err := secretFlagValue(slackTokenFlag, *o.token(slackTokenFlag))
	if err != nil {
		return answer, err
	}
	encoded, err := json.Marshal(manifest)
	if err != nil {
		return answer, fmt.Errorf("encode the Slack app manifest: %w", err)
	}
	form.Set("manifest", string(encoded))
	if _, err := vendorCall(ctx, o.client, http.MethodPost, slackAPI+method, map[string]string{"Authorization": "Bearer " + token}, form, &answer); err != nil {
		return answer, err
	}
	if answer.OK {
		return answer, nil
	}
	problem := answer.Error
	for _, item := range answer.Errors {
		problem += "; " + item.Pointer + " " + item.Message
	}
	hint := ""
	if slices.Contains([]string{"invalid_auth", "not_authed", "token_expired", "token_revoked"}, answer.Error) {
		hint = ". An app configuration token works for 12 hours: make a new one at the end of https://api.slack.com/apps"
	}
	return answer, fmt.Errorf("%w: Slack refuses %s: %s%s", ErrInvalidOption, method, truncate(cell(problem), 400), hint)
}

// slackEnsureApp creates the Slack app from its manifest and takes its keys.
// The first manifest has no request URL, because Slack checks that URL and
// the release cannot answer before it has the signing secret. An app that an
// earlier run made is kept: slackUpdateApp updates it.
func slackEnsureApp(ctx context.Context, w io.Writer, manifest map[string]any, o *integrationOptions) error {
	appID := o.ids["app-id"]
	switch {
	case appID != "":
		o.created = "Slack app " + appID
		if len(o.reusable("client-secret")) == 0 || len(o.reusable("signing-secret")) == 0 {
			return &personNeeded{text: "Slack makes new secrets for an app only on its page: open https://api.slack.com/apps/" + appID + "/general, select Regenerate beside the Client Secret and the Signing Secret, and give both to the command.",
				without: o.flag(slackTokenFlag),
				flags:   o.flag("client-secret") + " file:<path> " + o.flag("signing-secret") + " file:<path>"}
		}
		o.did(w, "Reused", "the Slack app %s.", appID)
		return nil
	case o.clientID != "":
		return fmt.Errorf("%w: the release has the Slack app with the client id %s, which this command did not create: leave out --%s to keep it. The command changed nothing at Slack", ErrInvalidOption, o.clientID, slackTokenFlag)
	}
	first := map[string]any{}
	for key, value := range manifest {
		if key != "settings" {
			first[key] = value
		}
	}
	answer, err := slackManifestCall(ctx, o, "apps.manifest.create", url.Values{}, first)
	if err != nil {
		return err
	}
	o.created = "Slack app " + answer.AppID
	o.setID("app-id", answer.AppID)
	*o.answer("client-id") = answer.Credentials.ClientID
	o.setKnown("client-secret", answer.Credentials.ClientSecret)
	o.setKnown("signing-secret", answer.Credentials.SigningSecret)
	o.did(w, "Created", "the Slack app %s with its scopes and its redirect URL (its secrets are not shown).", answer.AppID)
	return nil
}

// slackUpdateApp gives Slack the whole manifest, with the request URL, when
// the release answers with the signing secret of the app.
func slackUpdateApp(ctx context.Context, w io.Writer, manifest map[string]any, o *integrationOptions) error {
	appID := o.ids["app-id"]
	if _, err := slackManifestCall(ctx, o, "apps.manifest.update", url.Values{"app_id": {appID}}, manifest); err != nil {
		return fmt.Errorf("the release has the keys of Slack app %s, but the app has no request URL yet: %w", appID, err)
	}
	o.did(w, "Updated", "the Slack app %s with its events and its request URL.", appID)
	o.next = append(o.next, "open https://api.slack.com/apps/"+appID+"/event-subscriptions and select Retry if Slack does not show the request URL as verified.")
	return nil
}

const teamsCLIHint = "Install the Teams CLI (Node.js 22.12 or later): npm install -g @microsoft/teams.cli"

// teamsCLI runs the Teams CLI and decodes its JSON answer.
func teamsCLI(ctx context.Context, out any, args ...string) error {
	raw, err := vendorTool(ctx, "", teamsCLIHint, []string{"TEAMS_NO_INTERACTIVE=1"}, "teams", append(args, "--json")...)
	if err != nil {
		return err
	}
	if err := json.Unmarshal([]byte(raw), out); err != nil {
		return fmt.Errorf("%w: teams %s gave no JSON answer: update the Teams CLI with teams self-update", ErrCommand, strings.Join(args[:min(len(args), 2)], " "))
	}
	return nil
}

// teamsTenantAnswer takes the tenant of the Teams CLI as the tenant id.
func teamsTenantAnswer(ctx context.Context, o *integrationOptions) error {
	var status struct {
		LoggedIn bool   `json:"loggedIn"`
		TenantID string `json:"tenantId"`
	}
	if err := teamsCLI(ctx, &status, "status"); err != nil {
		return err
	}
	if !status.LoggedIn || status.TenantID == "" {
		return &personNeeded{text: "the Teams CLI is not signed in. Run teams login, or teams login --device-code on a machine without a browser, as a person who can add custom apps to Microsoft Teams"}
	}
	if given := *o.answer("tenant-id"); given != "" && given != status.TenantID {
		return fmt.Errorf("%w: %s %s is not the tenant %s of the Teams CLI. Nothing changed", ErrInvalidOption, o.flag("tenant-id"), given, status.TenantID)
	}
	*o.answer("tenant-id") = status.TenantID
	return nil
}

// teamsApp is the Teams app of the bot, as the Teams CLI answers it.
type teamsApp struct {
	TeamsAppID  string `json:"teamsAppId"`
	AppName     string `json:"appName"`
	InstallLink string `json:"installLink"`
	Endpoint    string `json:"endpoint"`
	Credentials struct {
		ClientID     string `json:"CLIENT_ID"`
		ClientSecret string `json:"CLIENT_SECRET"`
	} `json:"credentials"`
}

// teamsEnsureApp makes the bot of the release with the Teams CLI, or a new
// secret for the one of the name teamsAppName, and gives its Entra application
// the Graph permissions. Teams sends the clicks on message buttons to endpoint,
// which is empty for a release that serves none.
func teamsEnsureApp(ctx context.Context, cmd *cobra.Command, endpoint string, o *integrationOptions) error {
	w := cmd.ErrOrStderr()
	appID := o.ids["teams-app-id"]
	stored := appID != ""
	if !stored {
		var listed []teamsApp
		if err := teamsCLI(ctx, &listed, "app", "list"); err != nil {
			return err
		}
		listed = slices.DeleteFunc(listed, func(app teamsApp) bool { return app.AppName != teamsAppName })
		if len(listed) > 1 {
			return fmt.Errorf("%w: %d Teams apps are named %s: give the tenant id, the client id and the client secret of the one to use, without %s. Nothing changed", ErrInvalidOption, len(listed), teamsAppName, o.flag("use-teams-cli"))
		}
		if len(listed) == 1 {
			appID = listed[0].TeamsAppID
		}
	}

	if appID != "" {
		if err := teamsSetEndpoint(ctx, appID, endpoint, stored); err != nil {
			return err
		}
	}

	var app teamsApp
	switch {
	case stored && o.clientID != "" && len(o.reusable("client-secret")) > 0:
		app.Credentials.ClientID, app.Credentials.ClientSecret = o.clientID, string(o.existing["client-secret"])
		o.did(w, "Reused", "the Teams app %s and the client secret of the release.", appID)
	case appID != "":
		if err := teamsCLI(ctx, &app, "app", "auth", "secret", "create", appID); err != nil {
			return err
		}
		o.did(w, "Reused", "the Teams app %s with a new client secret (not shown).", appID)
	default:
		create := []string{"app", "create", "--name", teamsAppName, "--sign-in-audience", "myOrg", "--teams-managed"}
		if endpoint != "" {
			create = append(create, "--endpoint", endpoint)
		}
		if err := teamsCLI(ctx, &app, create...); err != nil {
			return err
		}
		appID = app.TeamsAppID
		o.did(w, "Created", "the Teams app %s, its bot and the Entra application %s (its client secret is not shown).", appID, app.Credentials.ClientID)
	}
	if app.Credentials.ClientID == "" || app.Credentials.ClientSecret == "" {
		return fmt.Errorf("%w: the Teams CLI gave no client id and client secret for the Teams app %s: update it with teams self-update", ErrCommand, appID)
	}
	o.created = "Teams app " + appID
	o.setID("teams-app-id", appID)
	*o.answer("client-id") = app.Credentials.ClientID
	o.setKnown("client-secret", app.Credentials.ClientSecret)

	o.next = append(o.next, teamsGrant(ctx, *o.answer("tenant-id"), app.Credentials.ClientID)...)
	link := app.InstallLink
	if link == "" {
		var details teamsApp
		if err := teamsCLI(ctx, &details, "app", "get", appID); err == nil {
			link = details.InstallLink
		}
	}
	o.next = append(o.next, "an owner of each team that gets messages adds the app to the team: "+firstNonEmpty(link, "teams app get "+appID+" --install-link prints the link")+".")
	return nil
}

// teamsSetEndpoint gives the bot of a Teams app that exists the messaging
// endpoint of the release. It refuses an app that the release did not store
// and that does not have this endpoint, because another install can use it. The
// Teams CLI also answers no endpoint for a bot of Azure and for a failed read.
func teamsSetEndpoint(ctx context.Context, appID, endpoint string, stored bool) error {
	var details teamsApp
	if err := teamsCLI(ctx, &details, "app", "get", appID); err != nil {
		return err
	}
	if endpoint != "" && details.Endpoint == endpoint {
		return nil
	}
	if !stored {
		return fmt.Errorf("%w: the bot of Teams app %s (%s) sends its messages to %s, so another install can use it. Delete the app if nothing uses it, or make a bot for this release and give its tenant id, client id and client secret without the Teams CLI. Nothing changed",
			ErrInvalidOption, appID, teamsAppName, firstNonEmpty(details.Endpoint, "an address that the Teams CLI does not give"))
	}
	if endpoint == "" {
		return nil
	}
	var updated struct{}
	return teamsCLI(ctx, &updated, "app", "update", appID, "--endpoint", endpoint)
}

// teamsGrant gives the Entra application of the bot the Graph permissions
// with the Azure CLI, and returns the steps that need an administrator.
func teamsGrant(ctx context.Context, tenant, clientID string) []string {
	byHand := "in the Microsoft Entra admin center, add the Microsoft Graph application permissions " + strings.Join(teamsPermissions, ", ") + " to application " + clientID + " and grant admin consent"
	if signedIn, err := azTenant(ctx); err != nil || signedIn != tenant {
		return []string{byHand + ". With the Azure CLI signed in to tenant " + tenant + " (az login --tenant " + tenant + "), run the same command again instead."}
	}
	var wanted []string
	for _, permission := range teamsPermissions {
		id, err := runAz(ctx, "ad", "sp", "show", "--id", graphAppID, "--query", "appRoles[?value=='"+permission+"'].id | [0]", "--output", "tsv")
		if err != nil || id == "" {
			return []string{byHand + fmt.Sprintf(" (az cannot read the permission %s: %v).", permission, err)}
		}
		wanted = append(wanted, id+"=Role")
	}
	if _, err := runAz(ctx, append([]string{"ad", "app", "permission", "add", "--id", clientID, "--api", graphAppID, "--api-permissions"}, wanted...)...); err != nil {
		return []string{byHand + fmt.Sprintf(" (%v).", err)}
	}
	if _, err := runAz(ctx, "ad", "app", "permission", "admin-consent", "--id", clientID); err != nil {
		return []string{"a Global Administrator or Privileged Role Administrator grants the consent for the permissions of the bot, on one page: " + adminConsentURL(tenant, clientID)}
	}
	return nil
}

// graphAppID is the application id of Microsoft Graph in every tenant.
const graphAppID = "00000003-0000-0000-c000-000000000000"

// adminConsentURL is the page on which an administrator grants the
// permissions of an Entra application for the tenant.
func adminConsentURL(tenant, clientID string) string {
	return "https://login.microsoftonline.com/" + url.PathEscape(tenant) + "/adminconsent?client_id=" + url.QueryEscape(clientID)
}

var entraObjectID = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)

// entraAnswers takes the tenant of az, and the object ids of the groups that
// --admin-group and --member-group name.
func entraAnswers(ctx context.Context, o *integrationOptions) error {
	if err := azTenantAnswer(ctx, o); err != nil {
		return err
	}
	for _, group := range []struct {
		flag string
		name *string
	}{{"admin-group", &o.adminGroup}, {"member-group", &o.memberGroup}} {
		if *group.name == "" || entraObjectID.MatchString(*group.name) {
			continue
		}
		id, err := runAz(ctx, "ad", "group", "show", "--group", *group.name, "--query", "id", "--output", "tsv")
		if err != nil || id == "" {
			return fmt.Errorf("%w: az finds no Entra group %q for %s (%v). Nothing changed", ErrInvalidOption, *group.name, o.flag(group.flag), err)
		}
		*group.name = id
	}
	return nil
}

// assignEntraGroups assigns the groups to the enterprise application, so
// that their members can sign in and the token names the groups. A refusal is
// a step for an administrator.
func assignEntraGroups(ctx context.Context, app azApp, groups []string) []string {
	address := "https://graph.microsoft.com/v1.0/servicePrincipals/" + app.principal + "/appRoleAssignedTo"
	assigned, err := runAz(ctx, "rest", "--method", "GET", "--url", address, "--query", "value[].principalId", "--output", "tsv")
	for _, group := range groups {
		if err != nil {
			break
		}
		if slices.Contains(strings.Fields(assigned), group) {
			continue
		}
		body, _ := json.Marshal(map[string]string{"principalId": group, "resourceId": app.principal, "appRoleId": "00000000-0000-0000-0000-000000000000"})
		_, err = runAz(ctx, "rest", "--method", "POST", "--url", address, "--body", string(body), "--query", "id", "--output", "tsv")
	}
	if err != nil {
		return []string{fmt.Sprintf("a person who can assign groups assigns %s in the Entra admin center: Enterprise applications, %s, Users and groups. Microsoft Entra ID assigns groups only with a P1 or P2 licence. (az cannot: %v)", strings.Join(groups, ", "), app.id, err)}
	}
	return nil
}

// oktaAccess is what gives people access to the Okta application: the
// authorization server that signs the tokens, and the mapped groups.
type oktaAccess struct {
	issuer string
	groups []string
}

// oktaGiveAccess assigns the groups to the application and adds the groups
// claim to the custom authorization server of the issuer. It returns a step
// for each part that stays for a person.
func oktaGiveAccess(ctx context.Context, client *http.Client, org, token, appID string, access oktaAccess) []string {
	var steps []string
	for _, group := range access.groups {
		if err := oktaAssignGroup(ctx, client, org, token, appID, group); err != nil {
			steps = append(steps, fmt.Sprintf("assign the group %s to the application Nullify in Okta, Assignments (%v).", group, err))
		}
	}
	if len(access.groups) == 0 {
		steps = append(steps, "assign the application Nullify to your people in Okta, Assignments.")
		return steps
	}
	server, custom := strings.CutPrefix(access.issuer, org+"/oauth2/")
	if !custom {
		return append(steps, "in the Sign On tab of the application Nullify in Okta, add a groups claim to the ID token that matches "+strings.Join(access.groups, ", ")+": Okta has no API for the claim of its org authorization server.")
	}
	claims := org + "/api/v1/authorizationServers/" + url.PathEscape(server) + "/claims"
	var existing []oktaClaim
	err := oktaCall(ctx, client, http.MethodGet, claims, token, nil, &existing)
	if err == nil {
		for _, claim := range existing {
			if claim.Name != "groups" || claim.ClaimType != "IDENTITY" {
				continue
			}
			if hidden := slices.DeleteFunc(slices.Clone(access.groups), claim.names); len(hidden) > 0 {
				steps = append(steps, fmt.Sprintf("the filter of the claim groups of the authorization server %s in Okta does not match %s, so their members get no role: change it to match %s.",
					server, strings.Join(hidden, ", "), strings.Join(access.groups, ", ")))
			}
			return steps
		}
		err = oktaCall(ctx, client, http.MethodPost, claims, token, oktaGroupsClaim(access.groups), nil)
	}
	if err != nil {
		steps = append(steps, fmt.Sprintf("in Okta, add the claim groups to the ID token of the authorization server %s, with a filter that matches %s (%v).", server, strings.Join(access.groups, ", "), err))
	}
	return steps
}

// oktaClaim is a claim of an authorization server of Okta.
type oktaClaim struct {
	Name       string `json:"name"`
	ClaimType  string `json:"claimType"`
	ValueType  string `json:"valueType"`
	FilterType string `json:"group_filter_type"`
	Value      string `json:"value"`
}

// names reports a claim whose filter matches the group. The command cannot
// evaluate a claim that is an expression, and does not report it.
func (c oktaClaim) names(group string) bool {
	if c.ValueType != "GROUPS" {
		return true
	}
	switch c.FilterType {
	case "STARTS_WITH":
		return strings.HasPrefix(group, c.Value)
	case "EQUALS":
		return group == c.Value
	case "CONTAINS":
		return strings.Contains(group, c.Value)
	}
	filter, err := regexp.Compile("^(?:" + c.Value + ")$")
	return err != nil || filter.MatchString(group)
}

// oktaGroupsClaim is the claim that names only the mapped groups: Okta
// refuses a sign-in whose filter matches more than 100 groups.
func oktaGroupsClaim(groups []string) map[string]any {
	quoted := make([]string, len(groups))
	for i, group := range groups {
		quoted[i] = regexp.QuoteMeta(group)
	}
	return map[string]any{
		"name": "groups", "status": "ACTIVE", "claimType": "IDENTITY", "valueType": "GROUPS", "alwaysIncludeInToken": true,
		"group_filter_type": "REGEX", "value": "^(" + strings.Join(quoted, "|") + ")$", "conditions": map[string]any{"scopes": []string{}},
	}
}

func oktaAssignGroup(ctx context.Context, client *http.Client, org, token, appID, group string) error {
	var found []struct {
		ID      string `json:"id"`
		Profile struct {
			Name string `json:"name"`
		} `json:"profile"`
	}
	if err := oktaCall(ctx, client, http.MethodGet, org+"/api/v1/groups?q="+url.QueryEscape(group), token, nil, &found); err != nil {
		return err
	}
	for _, item := range found {
		if item.Profile.Name == group {
			return oktaCall(ctx, client, http.MethodPut, org+"/api/v1/apps/"+url.PathEscape(appID)+"/groups/"+url.PathEscape(item.ID), token, map[string]any{}, nil)
		}
	}
	return fmt.Errorf("%w: Okta has no group of this name", ErrInvalidOption)
}

// gitlabApp is an OAuth application of GitLab.
type gitlabApp struct {
	ID            int64  `json:"id"`
	ApplicationID string `json:"application_id"`
	Name          string `json:"application_name"`
	CallbackURL   string `json:"callback_url"`
	Secret        string `json:"secret"`
}

// gitlabEnsureApp creates the OAuth application of the connect flow through
// the API of GitLab, on the group of the tenant, or on the instance when the
// release names no group. It reuses the application with the name and the
// redirect URI.
func gitlabEnsureApp(ctx context.Context, w io.Writer, base, group, redirect string, o *integrationOptions) error {
	token, err := secretFlagValue(gitlabTokenFlag, *o.token(gitlabTokenFlag))
	if err != nil {
		return err
	}
	address := base + "/api/v4/applications"
	if group != "" {
		address = base + "/api/v4/groups/" + url.PathEscape(group) + "/applications"
	}
	header := map[string]string{"PRIVATE-TOKEN": token}
	var listed []gitlabApp
	status, err := vendorCall(ctx, o.client, http.MethodGet, address+"?per_page=100", header, nil, &listed)
	switch {
	case status == http.StatusNotFound && group != "":
		return fmt.Errorf("%w. The API for the applications of a group needs GitLab 19.6 or later and an Owner of the group %s: leave out --%s to make the application on its page", err, group, gitlabTokenFlag)
	case err != nil:
		return fmt.Errorf("%w: check that the token has the scope api and belongs to an Owner of the group or an administrator of the instance", err)
	}
	listed = slices.DeleteFunc(listed, func(app gitlabApp) bool { return app.Name != vendorAppName || app.CallbackURL != redirect })

	var app gitlabApp
	verb := "Reused"
	switch {
	case len(listed) == 0:
		verb = "Created"
		body := map[string]any{"name": vendorAppName, "redirect_uri": redirect, "scopes": strings.Join(gitlabScopes, " "), "confidential": true}
		if _, err := vendorCall(ctx, o.client, http.MethodPost, address, header, body, &app); err != nil {
			return err
		}
	case listed[0].ApplicationID == o.clientID && len(o.reusable("client-secret")) > 0:
		app = listed[0]
		app.Secret = string(o.existing["client-secret"])
	case group == "":
		if _, err := vendorCall(ctx, o.client, http.MethodPost, fmt.Sprintf("%s/%d/renew-secret", address, listed[0].ID), header, nil, &app); err != nil {
			return err
		}
		o.replaced = true
	default:
		return &personNeeded{text: "GitLab renews the secret of the application " + vendorAppName + " of the group " + group + " only on its page: open " + base + "/groups/" + group + "/-/settings/applications, select the application and Renew secret, and give the secret to the command.",
			without: o.flag(gitlabTokenFlag),
			flags:   o.flag("client-id") + " " + listed[0].ApplicationID + " " + o.flag("client-secret") + " file:<path>"}
	}
	if app.ApplicationID == "" || app.Secret == "" {
		return fmt.Errorf("%w: GitLab gave no client id and secret for the application", ErrInvalidOption)
	}
	o.created = "GitLab application " + app.ApplicationID
	*o.answer("client-id") = app.ApplicationID
	o.setKnown("client-secret", app.Secret)
	o.did(w, verb, "the GitLab application %s (its secret is not shown).", app.ApplicationID)
	return nil
}

// keycloakClientID is the client id that the command gives the client of
// Nullify in Keycloak.
const keycloakClientID = "nullify"

// keycloakClient is the client of Nullify in the admin API of Keycloak.
func keycloakClient(api string) map[string]any {
	return map[string]any{
		"clientId": keycloakClientID, "name": vendorAppName, "protocol": "openid-connect", "enabled": true,
		"publicClient": false, "standardFlowEnabled": true, "implicitFlowEnabled": false, "directAccessGrantsEnabled": false, "serviceAccountsEnabled": false,
		"redirectUris": []string{api + "/auth/oidc/callback", api + "/auth/cli/callback"},
		"protocolMappers": []any{map[string]any{
			"name": "groups", "protocol": "openid-connect", "protocolMapper": "oidc-group-membership-mapper",
			"config": map[string]string{"claim.name": "groups", "full.path": "false", "id.token.claim": "true", "access.token.claim": "false", "userinfo.token.claim": "true"},
		}},
	}
}

// keycloakEnsureClient creates the client of Nullify in the realm of the
// issuer through the admin API, or reuses it.
func keycloakEnsureClient(ctx context.Context, w io.Writer, issuer, api string, o *integrationOptions) error {
	token, err := secretFlagValue(keycloakTokenFlag, *o.token(keycloakTokenFlag))
	if err != nil {
		return err
	}
	server, realm, ok := strings.Cut(strings.TrimSuffix(issuer, "/"), "/realms/")
	if !ok || !strings.HasPrefix(server, "https://") || realm == "" {
		return fmt.Errorf("%w: %s %s is not https://<keycloak>/realms/<realm>. Nothing changed", ErrInvalidOption, o.flag("issuer"), issuer)
	}
	clients := server + "/admin/realms/" + url.PathEscape(realm) + "/clients"
	header := map[string]string{"Authorization": "Bearer " + token}
	find := func() (string, error) {
		var found []struct {
			ID           string   `json:"id"`
			RedirectURIs []string `json:"redirectUris"`
		}
		if _, err := vendorCall(ctx, o.client, http.MethodGet, clients+"?clientId="+keycloakClientID, header, nil, &found); err != nil {
			return "", fmt.Errorf("%w: check that the token is new and belongs to a person with the role manage-clients of the realm", err)
		}
		if len(found) == 0 {
			return "", nil
		}
		if !slices.Contains(found[0].RedirectURIs, api+"/auth/oidc/callback") {
			return "", fmt.Errorf("%w: the realm %s has a client %s with other redirect URIs, which another install can use. Make a client for this release in Keycloak and give %s and %s, without --%s. The command changed nothing in Keycloak",
				ErrInvalidOption, realm, keycloakClientID, o.flag("client-id"), o.flag("client-secret"), keycloakTokenFlag)
		}
		return found[0].ID, nil
	}
	id, err := find()
	if err != nil {
		return err
	}
	verb := "Reused"
	if id == "" {
		verb = "Created"
		if _, err := vendorCall(ctx, o.client, http.MethodPost, clients, header, keycloakClient(api), nil); err != nil {
			return err
		}
		if id, err = find(); err != nil {
			return err
		}
	}
	o.created = "Keycloak client " + keycloakClientID
	secret := string(o.reusable("client-secret"))
	if verb == "Created" || o.clientID != keycloakClientID || secret == "" {
		var answer struct {
			Value string `json:"value"`
		}
		// GET reads the secret of the client. POST replaces it, and Keycloak
		// then refuses the earlier one.
		method := http.MethodGet
		if o.rotate && verb == "Reused" {
			method, o.replaced = http.MethodPost, true
		}
		if _, err := vendorCall(ctx, o.client, method, clients+"/"+url.PathEscape(id)+"/client-secret", header, nil, &answer); err != nil {
			return err
		}
		secret = answer.Value
	}
	if secret == "" {
		return fmt.Errorf("%w: Keycloak gave no secret for the client %s", ErrInvalidOption, keycloakClientID)
	}
	*o.answer("client-id") = keycloakClientID
	o.setKnown("client-secret", secret)
	o.did(w, verb, "the Keycloak client %s (its secret is not shown).", keycloakClientID)
	return nil
}

// googleClientAnswers reads the client id and the client secret of the JSON
// file that the Google Cloud console gives for an OAuth client.
func googleClientAnswers(o *integrationOptions, api string) error {
	raw, err := os.ReadFile(o.googleClientFile)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrInvalidOption, o.flag("google-client-file"), err)
	}
	var file struct {
		Web struct {
			ClientID     string   `json:"client_id"`
			ClientSecret string   `json:"client_secret"`
			RedirectURIs []string `json:"redirect_uris"`
		} `json:"web"`
	}
	if err := json.Unmarshal(raw, &file); err != nil || file.Web.ClientID == "" || file.Web.ClientSecret == "" {
		return fmt.Errorf("%w: %s is not the JSON file of an OAuth client of type Web application with its secret", ErrInvalidOption, o.googleClientFile)
	}
	for _, uri := range []string{api + "/auth/oidc/callback", api + "/auth/cli/callback"} {
		if !slices.Contains(file.Web.RedirectURIs, uri) {
			return fmt.Errorf("%w: the OAuth client of %s has no redirect URI %s: add it in the Google Cloud console and download the file again", ErrInvalidOption, o.googleClientFile, uri)
		}
	}
	*o.answer("client-id") = file.Web.ClientID
	o.setKnown("client-secret", file.Web.ClientSecret)
	return nil
}

const forgeCLIHint = "Install the Forge CLI (Node.js 22 or 24): npm install -g @forge/cli"

var forgeAppID = regexp.MustCompile(`(?m)^\s*id:\s*["']?(` + jiraAppPrefix + `[0-9a-f-]+)`)

// forgeEnsureApp registers and deploys the Forge app of the app folder with
// the Forge CLI, and installs it on the site of --jira-site. The folder holds
// the id of a registered app, so a second run deploys the same app.
func forgeEnsureApp(ctx context.Context, cmd *cobra.Command, o *integrationOptions) error {
	w := cmd.ErrOrStderr()
	env := []string{"FORGE_NON_INTERACTIVE=on"}
	if input := *o.token(forgeTokenFlag); input != "" {
		token, err := secretFlagValue(forgeTokenFlag, input)
		if err != nil {
			return err
		}
		if o.forgeEmail == "" {
			return fmt.Errorf("%w: %s needs %s <Atlassian account>. Nothing changed", ErrInvalidOption, o.flag(forgeTokenFlag), o.flag("forge-email"))
		}
		env = append(env, "FORGE_EMAIL="+o.forgeEmail, "FORGE_API_TOKEN="+token)
	}
	forge := func(args ...string) error {
		_, err := vendorTool(ctx, o.appDir, forgeCLIHint, env, "forge", append(args, "--non-interactive")...)
		return err
	}
	appID, err := registeredForgeApp(o.appDir)
	if err != nil {
		return err
	}
	if appID == "" {
		if err := forge("register", vendorAppName, "--accept-terms"); err != nil {
			return fmt.Errorf("%w. The Forge CLI needs an account that can create Atlassian apps: run forge login, or give %s and %s", err, o.flag("forge-email"), o.flag(forgeTokenFlag))
		}
		if appID, err = registeredForgeApp(o.appDir); err != nil {
			return err
		}
		if appID == "" {
			return fmt.Errorf("%w: forge register wrote no app id to %s", ErrCommand, filepath.Join(o.appDir, "manifest.yml"))
		}
		o.did(w, "Created", "the Forge app %s. Keep the folder %s: it holds the id of the app.", appID, o.appDir)
	}
	o.created = "Forge app " + appID
	if given := *o.answer("forge-app-id"); given != "" && given != appID {
		return fmt.Errorf("%w: the release has the Forge app %s, and the folder %s holds %s: give the folder of that app with %s", ErrInvalidOption, given, o.appDir, appID, o.flag("app-dir"))
	}
	*o.answer("forge-app-id") = appID
	if err := forge("deploy", "--environment", "production"); err != nil {
		return err
	}
	o.did(w, "Updated", "the production environment of the Forge app %s.", appID)
	if o.jiraSite == "" {
		return nil
	}

	install := []string{"install", "--environment", "production", "--site", o.jiraSite, "--product", "Jira", "--confirm-scopes"}
	if o.ids["jira-site"] == o.jiraSite {
		install = append(install, "--upgrade")
	}
	if err := forge(install...); err != nil {
		return err
	}
	o.setID("jira-site", o.jiraSite)
	if *o.answer("install-url") == "" {
		*o.answer("install-url") = jiraInstallPrefix + strings.TrimPrefix(appID, jiraAppPrefix)
	}
	o.did(w, "Updated", "the site %s, which has the Forge app now: the installation link in the web app is not needed for this site.", o.jiraSite)
	return nil
}

// registeredForgeApp is the id of the Forge app of the folder, or "" when
// its files come from the template and no app is registered.
func registeredForgeApp(dir string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.yml"))
	if err != nil {
		return "", fmt.Errorf("%w: read the Forge app files: %w", ErrInvalidOption, err)
	}
	match := forgeAppID.FindSubmatch(raw)
	if match == nil || string(match[1]) == jiraAppPrefix+"00000000-0000-0000-0000-000000000000" {
		return "", nil
	}
	return string(match[1]), nil
}
