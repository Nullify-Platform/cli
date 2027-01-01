package operator

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"
)

// slackBotEvents are the bot events that the Slack webhook of the release
// handles: mentions and messages of the channels, groups and direct messages
// of the bot, and the channels that the bot joins or leaves.
var slackBotEvents = []string{
	"app_mention", "app_uninstalled", "member_joined_channel", "member_left_channel",
	"message.channels", "message.groups", "message.im", "message.mpim", "tokens_revoked",
}

// oidcRefreshScopes are the scopes of a provider that gives a refresh token
// for offline_access.
var oidcRefreshScopes = []any{"openid", "email", "profile", "offline_access"}

func clientInputs(path, clientName string, secrets ...integrationInput) []integrationInput {
	inputs := []integrationInput{{flag: "client-id", prompt: clientName + " client id", usage: clientName + " client id (" + path + ".clientId)", value: path + ".clientId"}}
	return append(inputs, secrets...)
}

func clientSecretInput(clientName string) integrationInput {
	return integrationInput{flag: "client-secret", prompt: clientName + " client secret", usage: clientName + " client secret", secretKey: "client-secret"}
}

var integrationSpecs = []integrationSpec{
	{
		name: "slack", rotatePage: "https://api.slack.com/apps", title: "Slack", short: "Create the Slack app of the release from a manifest and connect it",
		secretValue: "advanced.integrations.slack.existingSecret", defaultSecret: "nullify-slack", configured: "advanced.integrations.slack.clientId", inbound: true,
		inputs: clientInputs("advanced.integrations.slack", "Slack app", clientSecretInput("Slack app"),
			integrationInput{flag: "signing-secret", prompt: "Slack app signing secret", usage: "Slack app signing secret", secretKey: "signing-secret"}),
		plan: slackPlan,
		auto: "With --slack-config-token, the command creates the app",
		flags: func(f *flagNames, o *integrationOptions) {
			f.secret(o.token(slackTokenFlag), slackTokenFlag, "app configuration token of your Slack workspace, from the end of https://api.slack.com/apps: it creates the app and is not stored")
		},
		example: "  nullify selfhosted integrations create slack\n" +
			"  nullify selfhosted integrations create slack --webhook-host hooks.nullify.example.com --apply",
	},
	{
		name: "linear", rotatePage: "https://linear.app/settings/api", title: "Linear", short: "Register the Linear OAuth application of the release and connect it",
		secretValue: "advanced.integrations.linear.existingSecret", defaultSecret: "nullify-linear", configured: "advanced.integrations.linear.clientId", inbound: true,
		inputs: clientInputs("advanced.integrations.linear", "Linear OAuth application", clientSecretInput("Linear OAuth application"),
			integrationInput{flag: "webhook-signing-secret", prompt: "Linear webhook signing secret", usage: "signing secret of the webhook of the Linear OAuth application", secretKey: "webhook-signing-secret"}),
		plan:    linearPlan,
		example: "  nullify selfhosted integrations create linear --apply",
	},
	{
		name: "teams", rotatePage: "https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade", title: "Microsoft Teams", short: "Register the Entra application of the Teams bot and connect it",
		secretValue: "advanced.integrations.teams.existingSecret", defaultSecret: "nullify-teams", configured: "advanced.integrations.teams.clientId", inbound: true,
		inputs: append([]integrationInput{{flag: "tenant-id", prompt: "Entra tenant id", usage: "Entra tenant id (advanced.integrations.teams.tenantId)", value: "advanced.integrations.teams.tenantId"}},
			clientInputs("advanced.integrations.teams", "Entra application", clientSecretInput("Entra application"))...),
		auto: "With --use-teams-cli, the command creates the bot",
		flags: func(f *flagNames, o *integrationOptions) {
			f.boolean(&o.useTeamsCLI, "use-teams-cli", "create the bot, its Entra application and its Teams app with the Teams CLI (teams), and its permissions with the Azure CLI (az), both signed in to your tenant")
		},
		plan:    teamsPlan,
		example: "  nullify selfhosted integrations create teams --use-teams-cli --apply",
	},
	{
		name: "jira", rotatePage: "https://developer.atlassian.com/console/myapps/", title: "Jira Cloud", short: "Make the Forge app and the OAuth integration of Jira Cloud and connect them",
		secretValue: "advanced.integrations.jira.existingSecret", defaultSecret: "nullify-jira", configured: "advanced.integrations.jira.forgeAppId", inbound: true,
		inputs: append([]integrationInput{
			{flag: "forge-app-id", prompt: "Forge app id (ari:cloud:ecosystem::app/<id>, or the id)", usage: "id of your Forge app (advanced.integrations.jira.forgeAppId)", value: "advanced.integrations.jira.forgeAppId", standIn: jiraAppPrefix + jiraStandIn},
			{flag: "install-url", prompt: "Installation link of the Forge app", usage: "installation link of the Forge app (advanced.integrations.jira.forgeInstallURL)", value: "advanced.integrations.jira.forgeInstallURL", standIn: jiraInstallPrefix + jiraStandIn},
		}, clientInputs("advanced.integrations.jira", "Atlassian OAuth 2.0 integration", clientSecretInput("Atlassian OAuth 2.0 integration"))...),
		flags: func(f *flagNames, o *integrationOptions) {
			f.str(&o.appDir, "app-dir", "nullify-jira-app", "folder for the Forge app files that scripts/jira-app.sh of the chart makes with --apply (kept when it exists)")
			f.boolean(&o.useForgeCLI, "use-forge-cli", "register and deploy the Forge app with the Forge CLI (forge)")
			f.str(&o.jiraSite, "jira-site", "", "your site, such as example.atlassian.net: the Forge CLI installs the app there, and the app needs no sharing and no installation link")
			f.str(&o.forgeEmail, "forge-email", "", "Atlassian account of --forge-api-token (default the account of forge login)")
			f.secret(o.token(forgeTokenFlag), forgeTokenFlag, "Atlassian API token with scopes for the app Forge, from https://id.atlassian.com/manage-profile/security/api-tokens: the Forge CLI uses it, and it is not stored")
		},
		auto:    "With --jira-use-forge-cli, the command registers the Forge app",
		plan:    jiraPlan,
		example: "  nullify selfhosted integrations create jira --apply",
	},
	{
		name: "gitlab", title: "GitLab connect flow", short: "Register the GitLab OAuth application of the connect flow and connect it",
		secretValue: "advanced.integrations.gitlab.existingSecret", defaultSecret: gitlabOAuthSecret, configured: "advanced.integrations.gitlab.clientId",
		inputs: clientInputs("advanced.integrations.gitlab", "GitLab OAuth application", clientSecretInput("GitLab OAuth application")),
		auto:   "With --gitlab-api-token, the command creates the application",
		flags: func(f *flagNames, o *integrationOptions) {
			f.secret(o.token(gitlabTokenFlag), gitlabTokenFlag, "GitLab access token with the scope api, of an Owner of the group of the tenant (GitLab 19.6 or later) or of an administrator of GitLab Self-Managed: it creates the application and is not stored")
		},
		plan:    gitlabPlan,
		example: "  nullify selfhosted integrations create gitlab --apply",
	},
}

// ssoListSpec is the row of the sign-in in integrations list.
var ssoListSpec = integrationSpec{
	name: "sso", title: "Single sign-on (identity.mode oidc)", secretValue: "identity.clientSecretSecret", defaultSecret: oidcSecret, configured: "identity.issuerURL",
	inputs: []integrationInput{clientSecretInput("OIDC")},
	plan: func(e integrationEnv, _ *integrationOptions) (integrationPlan, error) {
		return integrationPlan{register: oidcRedirects(e)}, nil
	},
}

func ssoSpec(name, title string, plan func(e integrationEnv, o *integrationOptions) (integrationPlan, error), flags func(f *flagNames, o *integrationOptions), example string, inputs ...integrationInput) integrationSpec {
	return integrationSpec{
		name: name, title: title, short: "Sign people in through " + title, identity: true,
		secretValue: "identity.clientSecretSecret", defaultSecret: oidcSecret, configured: "identity.issuerURL",
		inputs: append([]integrationInput{
			{flag: "client-id", prompt: title + " client id", usage: "client id of Nullify at " + title + " (identity.clientId)", value: "identity.clientId"},
			clientSecretInput(title),
		}, inputs...),
		flags: func(f *flagNames, o *integrationOptions) {
			f.str(&o.adminGroup, "admin-group", "", "group whose members are administrators (adds it to identity.roleMapping with role admin); with Entra ID, its object id, or its name with --use-az")
			f.str(&o.memberGroup, "member-group", "", memberGroupUsage)
			f.str(&o.defaultRole, "default-role", "", defaultRoleUsage)
			f.boolean(&o.replaceDex, "replace-dex", "confirm that the provider replaces the Dex sign-in of the release: Dex sign-in stops at the upgrade")
			f.str(&o.adminSubject, "admin-subject", "", "subject of the first administrator (admin.subject); with Entra ID, the object id of the person")
			if flags != nil {
				flags(f, o)
			}
		},
		plan:    plan,
		example: example,
	}
}

var ssoSpecs = []integrationSpec{
	ssoSpec("entra", "Microsoft Entra ID", entraPlan, func(f *flagNames, o *integrationOptions) {
		f.boolean(&o.useAz, "use-az", "register the application, its redirect URIs, its groups claim, its groups and its client secret with the Azure CLI (az)")
	}, "  nullify selfhosted sso create entra --use-az --admin-group 00000000-0000-0000-0000-000000000000 --apply",
		integrationInput{flag: "tenant-id", prompt: "Entra tenant id", usage: "Entra tenant id (default the tenant of az with --use-az)"}),
	ssoSpec("okta", "Okta", oktaPlan, func(f *flagNames, o *integrationOptions) {
		f.str(&o.oktaOrg, "okta-org-url", "", "URL of your Okta organization, such as https://example.okta.com")
		f.secret(o.token(oktaTokenFlag), oktaTokenFlag, "Okta API token that creates the application, its groups claim and its group assignments: it is not stored")
		f.str(o.answer("issuer"), "issuer", "", "issuer URL (default <okta-org-url>/oauth2/default)")
	}, "  nullify selfhosted sso create okta --okta-org-url https://example.okta.com --okta-api-token env:OKTA_API_TOKEN --admin-group nullify-admins --apply"),
	ssoSpec("google", "Google", googlePlan, func(f *flagNames, o *integrationOptions) {
		f.str(&o.googleClientFile, "google-client-file", "", "JSON file of the OAuth client, from Download JSON in the Google Cloud console: it holds the client id and the client secret")
		f.str(o.answer("google-domain"), "google-domain", "", "your Google Workspace domain: only its people sign in (identity.requiredClaims.hd)")
	}, "  nullify selfhosted sso create google --google-domain example.com --apply"),
	ssoSpec("keycloak", "Keycloak", keycloakPlan, func(f *flagNames, o *integrationOptions) {
		f.secret(o.token(keycloakTokenFlag), keycloakTokenFlag, "access token of a person with the role manage-clients of the realm: it creates the client and is not stored")
		f.str(o.answer("issuer"), "issuer", "", "issuer URL of the realm, https://<keycloak>/realms/<realm>")
	}, "  nullify selfhosted sso create keycloak --issuer https://keycloak.example.com/realms/example --admin-group nullify-admins --apply"),
	ssoSpec("oidc", "your OIDC provider", genericOIDCPlan, func(f *flagNames, o *integrationOptions) {
		f.str(o.answer("issuer"), "issuer", "", "issuer URL of the provider (it publishes <issuer>/.well-known/openid-configuration)")
	}, "  nullify selfhosted sso create oidc --issuer https://idp.example.com --admin-group nullify-admins --apply"),
}

func slackPlan(e integrationEnv, o *integrationOptions) (integrationPlan, error) {
	redirect := firstNonEmpty(e.value("advanced.integrations.slack.redirectURI"), e.api+"/admin/integrations/slack/oauth/callback")
	events, interactivity := e.webhookURL(slackWebhookPath), e.webhookURL(slackInteractivityPath)
	manifest := slackManifest(redirect, events, interactivity, e.value("advanced.integrations.slack.scopes"))
	encoded, err := json.Marshal(manifest)
	if err != nil {
		return integrationPlan{}, fmt.Errorf("encode the Slack app manifest: %w", err)
	}
	plan := integrationPlan{
		register: []string{"OAuth redirect URL: " + redirect, "Event Subscriptions request URL: " + events + " (bot events " + strings.Join(slackBotEvents, ", ") + ")", "Interactivity request URL: " + interactivity},
		steps: []string{
			"Open the page, choose your workspace and create the app from the manifest: it has the redirect URL, the bot scopes, the bot events and the request URL of the buttons in Slack messages (Interactivity).",
			"In Basic Information, copy the Client ID, the Client Secret and the Signing Secret, and give them to this command.",
			"Slack checks the request URL only when the release answers with the signing secret: after this command, open Event Subscriptions of the app and select Retry if Slack shows it as not verified.",
		},
		open: "https://api.slack.com/apps?new_app=1&manifest_json=" + url.QueryEscape(string(encoded)),
		next: []string{
			"open https://api.slack.com/apps, select the app and Event Subscriptions, and select Retry if Slack shows the request URL as not verified.",
			"an administrator connects Slack on " + e.connectorsPage() + " and installs the app in the workspace, if nobody did that yet.",
		},
	}
	plan.hand = plan.steps[:2]
	if *o.token(slackTokenFlag) != "" {
		plan.steps = []string{"With --apply, this command creates the Slack app from its manifest with the app configuration token, or updates the app that it created before. After the upgrade it gives Slack the request URL."}
		plan.open, plan.next = "", plan.next[1:]
		plan.create = func(ctx context.Context, cmd *cobra.Command, o *integrationOptions) error {
			return slackEnsureApp(ctx, cmd.ErrOrStderr(), manifest, o)
		}
		plan.after = func(ctx context.Context, cmd *cobra.Command, o *integrationOptions) error {
			return slackUpdateApp(ctx, cmd.ErrOrStderr(), manifest, o)
		}
	}
	return plan, nil
}

// slackManifest is the app manifest of the Slack app of the release.
func slackManifest(redirect, events, interactivity, scopes string) map[string]any {
	var bot []string
	for _, scope := range strings.Split(scopes, ",") {
		if scope = strings.TrimSpace(scope); scope != "" {
			bot = append(bot, scope)
		}
	}
	return map[string]any{
		"display_information": map[string]any{"name": "Nullify"},
		"features": map[string]any{
			"app_home": map[string]any{
				"messages_tab_enabled":           true,
				"messages_tab_read_only_enabled": false,
			},
			"bot_user": map[string]any{"display_name": "Nullify", "always_online": true},
		},
		"oauth_config": map[string]any{"redirect_urls": []string{redirect}, "scopes": map[string]any{"bot": bot}},
		"settings": map[string]any{
			"event_subscriptions":    map[string]any{"request_url": events, "bot_events": slackBotEvents},
			"interactivity":          map[string]any{"is_enabled": true, "request_url": interactivity},
			"org_deploy_enabled":     false,
			"socket_mode_enabled":    false,
			"token_rotation_enabled": false,
		},
	}
}

func linearPlan(e integrationEnv, _ *integrationOptions) (integrationPlan, error) {
	callback := firstNonEmpty(e.value("advanced.integrations.linear.redirectURI"), e.api+"/admin/integrations/linear/oauth/callback")
	webhook := e.webhookURL(linearWebhookPath)
	form := url.Values{
		"distribution": {"private"}, "developer.name": {"Nullify"}, "oauth.client_name": {"Nullify"}, "oauth.client_uri": {strings.TrimSuffix(e.api, "/api")},
		"oauth.redirect_uris": {callback}, "oauth.grant_types": {"authorization_code"},
	}
	if e.webhook != "" {
		form.Set("webhook.enabled", "true")
		form.Set("webhook.url", webhook)
		form["webhook.resourceTypes"] = []string{"Issue", "Comment"}
	}
	return integrationPlan{
		register: []string{"Callback URL: " + callback, "Webhook URL: " + webhook + " (data change events Issues and Comments)"},
		steps: []string{
			"As an admin of the Linear workspace, open the page and select Create: the form has the callback URL, the webhook URL and the data change events Issues and Comments.",
			"Copy the client ID, the client secret and the webhook signing secret, and give them to this command. Nullify asks for the scopes read and write when an admin connects Linear.",
		},
		open: "https://linear.app/settings/api/applications/new?" + form.Encode(),
		next: []string{"an admin of the Linear workspace connects Linear on " + e.connectorsPage() + ", if nobody did that yet."},
	}, nil
}

func gitlabPlan(e integrationEnv, o *integrationOptions) (integrationPlan, error) {
	if !strings.HasPrefix(e.api, "https://") {
		return integrationPlan{}, fmt.Errorf("%w: the GitLab connect flow needs an https API origin for its redirect URI, and the release has %s", ErrInvalidOption, e.api)
	}
	redirect := e.api + "/admin/integrations/gitlab/connect/callback"
	base := strings.TrimSuffix(firstNonEmpty(e.value("advanced.scm.gitlab.baseURL"), "https://gitlab.com"), "/")
	page := base + "/admin/applications/new"
	group := e.value("advanced.tenant.gitlab.groupName")
	if group == "" {
		if raw, ok := valuesAt(e.computed, "advanced.tenants"); ok {
			if list, ok := raw.([]any); ok {
				for _, entry := range list {
					if m, ok := entry.(map[string]any); ok {
						for _, key := range []string{"gitlabGroupName", "gitlab.groupName"} {
							if g, ok := valuesAt(m, key); ok {
								if s, ok := g.(string); ok && strings.TrimSpace(s) != "" {
									group = strings.TrimSpace(s)
									break
								}
							}
						}
						if group != "" {
							break
						}
					}
				}
			}
		}
	}
	switch {
	case group != "":
		page = base + "/groups/" + group + "/-/settings/applications"
	case base == "https://gitlab.com":
		page = base + "/-/user_settings/applications"
	}
	plan := integrationPlan{
		register: []string{"Redirect URI: " + redirect, "Scopes: " + strings.Join(gitlabScopes, ", "), "Confidential: on"},
		steps: []string{
			"In GitLab, add an application to the top-level group of the tenant (or, on GitLab Self-Managed, in the Admin area) with the redirect URI, the scopes and Confidential on.",
			"Copy its Application ID and Secret, and give them to this command as the client id and the client secret.",
		},
		open: page,
		next: []string{"an Owner of the top-level group connects GitLab on " + e.connectorsPage() + ", if nobody did that yet."},
	}
	if *o.token(gitlabTokenFlag) != "" {
		plan.steps = []string{"With --apply, this command creates the application through the API of GitLab with the access token, or reuses the one that it created before."}
		plan.open = ""
		plan.create = func(ctx context.Context, cmd *cobra.Command, o *integrationOptions) error {
			return gitlabEnsureApp(ctx, cmd.ErrOrStderr(), base, group, redirect, o)
		}
	}
	return plan, nil
}

// teamsPackageStep tells how to get the Teams app that --use-teams-cli makes by
// itself.
const teamsPackageStep = "when the release has the values, get the Teams app package from it, and a Teams administrator uploads it: steps 5 and 6 of https://docs.nullify.ai/self-hosted/integrations#set-up-by-hand"

// teamsBotStep tells how to make the bot of an Entra application that exists, and
// how to turn on its Teams channel. Teams sends the clicks on message buttons to
// endpoint.
func teamsBotStep(tenant, client, endpoint string) string {
	const bot = " --resource-group <resource group> --name <bot name>"
	if endpoint != "" {
		endpoint = " --endpoint " + endpoint
	}
	return "az bot create" + bot + " --app-type SingleTenant --tenant-id " + firstNonEmpty(tenant, "<tenant id>") + " --appid " + firstNonEmpty(client, "<client id>") + endpoint +
		", then az bot msteams create" + bot + " with the same name. The name must be unique in Azure: 4 to 42 letters, numbers, - and _, with no period, because az removes it. The Azure CLI needs a sign-in to the tenant with a subscription, and the resource group must exist"
}

// teamsBotUpdateStep tells how to give a bot that exists the messaging endpoint.
func teamsBotUpdateStep(endpoint string) string {
	if endpoint == "" {
		return ""
	}
	return " For a bot that exists: az bot update --resource-group <resource group> --name <bot name> --endpoint " + endpoint + "."
}

// teamsEndpoint is the address to which Teams sends the clicks on message
// buttons, or "" for a release that serves none.
func teamsEndpoint(e integrationEnv) string {
	if e.values.Advanced.AirGapped {
		return ""
	}
	return e.webhookURL(teamsWebhookPath)
}

func teamsPlan(e integrationEnv, o *integrationOptions) (integrationPlan, error) {
	const central = "set the central channel of Microsoft Teams, which the web app cannot set yet: https://docs.nullify.ai/self-hosted/operations#set-the-microsoft-teams-central-channel"
	endpoint := teamsEndpoint(e)
	plan := integrationPlan{
		register: []string{"Messaging endpoint of the bot: " + firstNonEmpty(endpoint, "none, because the release is air-gapped")},
		steps: []string{
			"In the Microsoft Entra admin center, register a single-tenant application for the Teams bot, and add a client secret.",
			"Give the application the Microsoft Graph application permissions " + strings.Join(teamsPermissions, ", ") + ", and grant admin consent.",
			"Make an Azure Bot for the application: " + teamsBotStep(*o.answer("tenant-id"), *o.answer("client-id"), endpoint) + "." + teamsBotUpdateStep(endpoint),
			"Give this command the tenant id, the application (client) id and the client secret.",
			"Or run this command with " + o.flag("use-teams-cli") + ", which does these steps.",
		},
		open: "https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade",
		next: []string{teamsPackageStep + ".", "an owner of each team that gets messages adds the app to the team.", central},
	}
	if e.values.Advanced.SCM.AzureDevOps.Enabled {
		return teamsWithAzureDevOps(e, o, plan)
	}
	if o.useTeamsCLI {
		plan.steps = []string{
			"With --apply, this command creates the bot, its Entra application and its Teams app with the Teams CLI, or reuses those that exist. It gives the bot the messaging endpoint, to which Teams sends the clicks on message buttons, unless the release is air-gapped.",
			"It gives the application the Microsoft Graph application permissions " + strings.Join(teamsPermissions, ", ") + " with the Azure CLI. An administrator grants the consent.",
		}
		plan.open, plan.next = "", []string{central}
		plan.prepare = teamsTenantAnswer
		plan.create = func(ctx context.Context, cmd *cobra.Command, o *integrationOptions) error {
			return teamsEnsureApp(ctx, cmd, endpoint, o)
		}
	}
	return plan, nil
}

// teamsWithAzureDevOps is the plan of Teams on a release with Azure DevOps.
// The chart takes one Entra application for both: the Teams bot gets the
// tenant id, the client id and the Secret of advanced.scm.azureDevOps.
func teamsWithAzureDevOps(e integrationEnv, o *integrationOptions, plan integrationPlan) (integrationPlan, error) {
	const rule = "the chart takes one Entra application for the Teams bot and Azure DevOps"
	if o.useTeamsCLI {
		return integrationPlan{}, fmt.Errorf("%w: Azure DevOps of this release has its Entra application, and %s: leave out %s. Nothing changed", ErrInvalidOption, rule, o.flag("use-teams-cli"))
	}
	for _, pair := range [][2]string{{"tenant-id", "advanced.scm.azureDevOps.tenantId"}, {"client-id", "advanced.scm.azureDevOps.clientId"}} {
		flag, path := pair[0], pair[1]
		want, given := e.value(path), *o.answer(flag)
		switch {
		case want == "":
		case given == "":
			*o.answer(flag) = want
		case given != want:
			return integrationPlan{}, fmt.Errorf("%w: --%s %s is not %s of %s, and %s: leave out --%s. Nothing changed", ErrInvalidOption, flag, given, want, path, rule, flag)
		}
	}
	graph := strings.Join(teamsPermissions, ", ") + ", and grant admin consent"
	bot := teamsBotStep(*o.answer("tenant-id"), *o.answer("client-id"), teamsEndpoint(e))
	plan.steps = []string{
		"Azure DevOps of this release has its Entra application, and " + rule + ": the bot uses its tenant id and client id.",
		"Give that application the Microsoft Graph application permissions " + graph + ".",
		"Make an Azure Bot for it: " + bot + ".",
	}
	plan.next = append([]string{
		"give the Entra application of Azure DevOps the Microsoft Graph application permissions " + graph + ", if nobody did that yet.",
		"make an Azure Bot for it, if nobody did that yet, at https://portal.azure.com/#create/Microsoft.AzureBot or with the Azure CLI: " + bot + "." + teamsBotUpdateStep(teamsEndpoint(e)),
	}, plan.next...)
	if secret := e.values.Advanced.SCM.AzureDevOps.ExistingSecret; secret != "" {
		plan.sharedSecret = secret
		plan.steps[0] += " Its client secret is in Secret " + secret + ", so the command asks for none."
	}
	return plan, nil
}

// azTenantAnswer takes the tenant of az as --tenant-id, and refuses a
// --tenant-id of another tenant.
func azTenantAnswer(ctx context.Context, o *integrationOptions) error {
	tenant, err := azTenant(ctx)
	if err != nil {
		return err
	}
	if given := *o.answer("tenant-id"); given != "" && given != tenant {
		return fmt.Errorf("%w: %s %s is not the tenant %s of az; sign in to that tenant with az login --tenant %s. Nothing changed", ErrInvalidOption, o.flag("tenant-id"), given, tenant, given)
	}
	*o.answer("tenant-id") = tenant
	return nil
}

func jiraPlan(e integrationEnv, o *integrationOptions) (integrationPlan, error) {
	callback := firstNonEmpty(e.value("advanced.integrations.jira.redirectURI"), e.api+"/admin/integrations/jira/oauth/callback")
	if id := *o.answer("forge-app-id"); id != "" && !strings.HasPrefix(id, jiraAppPrefix) {
		*o.answer("forge-app-id") = jiraAppPrefix + id
	}
	if err := checkJiraInstallURL(*o.answer("forge-app-id"), *o.answer("install-url")); err != nil {
		return integrationPlan{}, err
	}
	host := strings.TrimPrefix(e.webhook, "https://")
	plan := integrationPlan{
		register: []string{"Forge app remote: " + e.webhookURL("") + " (the app files of scripts/jira-app.sh hold it)", "OAuth 2.0 callback URL: " + callback, "OAuth 2.0 scopes (Jira API): read:jira-user, read:permission:jira"},
		steps: []string{
			"With --apply, this command makes the Forge app files in " + o.appDir + " with scripts/jira-app.sh of the chart of the release.",
			"In the folder " + o.appDir + ", run forge login, forge register and forge deploy --environment production (the Forge CLI), as a person who can create Atlassian apps.",
			"In the developer console, turn on sharing in Distribution and copy the installation link.",
			"Create an OAuth 2.0 integration with the callback URL and the scopes; turn on its sharing when another person connects the site. Copy its client id and secret.",
			"Give this command the Forge app id, the installation link, the client id and the client secret.",
		},
		open: "https://developer.atlassian.com/console/myapps/",
		next: []string{"a Jira site admin connects the site on " + e.connectorsPage() + " (Atlassian), installs the app with the link and selects Check installation, if nobody did that yet."},
	}
	if o.useForgeCLI {
		plan.steps = append([]string{
			"With --apply, this command makes the Forge app files in " + o.appDir + ", then registers and deploys the app with the Forge CLI. It reuses the app of that folder.",
			jiraInstallStep(o),
		}, plan.steps[3], "Give this command the client id and the client secret of the OAuth 2.0 integration.")
		if o.jiraSite != "" {
			plan.next = append(plan.next, "to connect Confluence too, run forge install --product Confluence --site "+o.jiraSite+" --environment production in the folder "+o.appDir+": the command installs the app for Jira only.")
		}
		plan.create = forgeEnsureApp
		plan.hand, plan.asks = plan.steps[2:], []string{"client-id", "client-secret"}
		if o.jiraSite == "" {
			plan.hand, plan.asks = plan.steps[1:], append(plan.asks, "install-url")
		}
	} else {
		plan.hand = plan.steps[1:]
	}
	plan.write = func(ctx context.Context, cmd *cobra.Command, s *settings, k *kube) error {
		if _, err := os.Stat(o.appDir); err == nil {
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Folder %s exists: the command keeps it as it is.\n", o.appDir)
			return nil
		}
		chart, cleanup, err := s.scriptChart(cmd, k)
		if err != nil {
			return err
		}
		defer cleanup()
		dir, removeScripts, err := chartScripts(ctx, k, chart)
		if err != nil {
			return err
		}
		defer removeScripts()
		if err := runChartScript(ctx, k, dir, "jira-app.sh", host, o.appDir); err != nil {
			return err
		}
		o.did(cmd.ErrOrStderr(), "Created", "the files of the Forge app in the folder %s.", o.appDir)
		return nil
	}
	return plan, nil
}

const (
	// jiraAppPrefix is the start of the id of a Forge app.
	jiraAppPrefix = "ari:cloud:ecosystem::app/"
	// jiraInstallPrefix is the start of the installation link of a Forge app.
	jiraInstallPrefix = "https://developer.atlassian.com/console/install/"
	// jiraStandIn is the app id of the render check before the app exists.
	jiraStandIn = "00000000-0000-0000-0000-000000000001"
)

// jiraInstallStep says how the Forge app gets on the site.
func jiraInstallStep(o *integrationOptions) string {
	if o.jiraSite != "" {
		return "It installs the app on " + o.jiraSite + " with the Forge CLI: the app needs no sharing."
	}
	return "In the developer console, turn on sharing in Distribution and copy the installation link. With " + o.flag("jira-site") + " <site>.atlassian.net the command installs the app itself, and this step is not needed."
}

// checkJiraInstallURL refuses an installation link that is not the one of
// the Forge app, as the chart does.
func checkJiraInstallURL(appID, link string) error {
	if appID == "" || link == "" {
		return nil
	}
	want := jiraInstallPrefix + strings.TrimPrefix(appID, jiraAppPrefix)
	if link != want && !strings.HasPrefix(link, want+"?") {
		return fmt.Errorf("%w: the installation link must be the installation link of the Forge app %s: it starts with %s", ErrInvalidOption, appID, want)
	}
	return nil
}

// oidcRedirects are the redirect URIs that the identity provider allows for
// identity.mode oidc.
func oidcRedirects(e integrationEnv) []string {
	return []string{"Redirect URI (browser): " + e.api + "/auth/oidc/callback", "Redirect URI (CLI): " + e.api + "/auth/cli/callback"}
}

// ssoPlan is the plan of every provider: the redirect URIs, identity.mode
// oidc with the issuer, and the administrator of the flags.
func ssoPlan(e integrationEnv, o *integrationOptions, issuer string, steps []string, open string) (integrationPlan, error) {
	values, err := roleOptions{adminGroup: o.adminGroup, memberGroup: o.memberGroup, defaultRole: o.defaultRole}.values(e.computed)
	if err != nil {
		return integrationPlan{}, err
	}
	values["identity.mode"] = "oidc"
	if issuer != "" {
		values["identity.issuerURL"] = issuer
	}
	if o.adminSubject != "" {
		values["admin.subject"] = o.adminSubject
	}
	if e.values.Identity.Mode != "oidc" {
		steps = append([]string{dexReplaced(e)}, steps...)
	}
	return integrationPlan{
		register: oidcRedirects(e),
		steps:    steps,
		open:     open,
		values:   values,
		next:     []string{"sign in at " + strings.TrimSuffix(e.api, "/api") + " through the provider, and make sure that you are an administrator there."},
	}, nil
}

// dexReplaced says what the change of identity.mode does to a release that
// signs people in through Dex.
func dexReplaced(e integrationEnv) string {
	return "WARNING: the release signs people in through Dex now (callback https://dex." + e.domain + "/dex/callback). This command sets identity.mode oidc: " +
		"at the upgrade, Dex sign-in stops and everybody signs in through the provider. --apply needs --replace-dex, or the name of the provider typed on the terminal."
}

// confirmReplaceDex stops an sso create --apply that would replace the Dex
// sign-in of the release, unless --replace-dex or the name of the provider
// typed on the terminal confirms it.
func confirmReplaceDex(spec integrationSpec, e integrationEnv, o *integrationOptions, p *prompter) error {
	if !o.apply || o.replaceDex || e.values.Identity.Mode == "oidc" {
		return nil
	}
	refused := fmt.Errorf("%w: the release signs people in through Dex, and sso create %s replaces it: Dex sign-in stops at the upgrade. Add %s to confirm. Nothing changed",
		ErrInvalidOption, spec.name, o.flag("replace-dex"))
	if p == nil {
		return refused
	}
	answer, err := p.ask(question{flag: "replace-dex", prompt: "Dex sign-in stops at the upgrade. Type " + spec.name + " to sign people in through " + spec.title + " instead"})
	if err != nil {
		return err
	}
	if strings.TrimSpace(answer) != spec.name {
		return refused
	}
	return nil
}

// hasAdmin reports a release or a change that names an administrator that a
// provider without verified email signs in: a group of role admin or
// admin.subject.
func hasAdmin(e integrationEnv, o *integrationOptions) bool {
	if o.adminGroup != "" || o.adminSubject != "" || e.value("admin.subject") != "" {
		return true
	}
	return slices.ContainsFunc(e.values.Identity.RoleMapping, func(m struct {
		Role string `json:"role"`
	}) bool {
		return m.Role == "admin"
	})
}

func entraPlan(e integrationEnv, o *integrationOptions) (integrationPlan, error) {
	admin := hasAdmin(e, o)
	if !admin && o.apply {
		return integrationPlan{}, fmt.Errorf("%w: Microsoft Entra ID sends no verified email, so admin.email does not make an administrator. Give %s <object id of a group> "+
			"or %s <object id of a person>. Nothing changed", ErrInvalidOption, o.flag("admin-group"), o.flag("admin-subject"))
	}
	steps := []string{
		"Register a single-tenant application with the two redirect URIs as Web redirect URIs, and add a client secret.",
		"In Token configuration, add the groups claim with Groups assigned to the application, and assign the groups of identity.roleMapping to its enterprise application.",
		"Add the delegated Microsoft Graph permissions openid, email, profile and offline_access, and grant admin consent.",
		"Give this command the tenant id, the application (client) id and the client secret. Entra sends group object ids: use them in identity.roleMapping.",
	}
	if !admin {
		steps = append(steps, "Give "+o.flag("admin-group")+" <object id of a group> or "+o.flag("admin-subject")+" <object id of a person>: Entra sends no verified email, so --apply refuses without one.")
	}
	tenant := *o.answer("tenant-id")
	if tenant == "" && !o.useAz {
		steps = append(steps, "Give "+o.flag("tenant-id")+" <Entra tenant id> (on the Overview page of Microsoft Entra ID), or "+o.flag("use-az")+" to register the application with the Azure CLI; on a terminal, --apply asks for it.")
	}
	plan, err := ssoPlan(e, o, entraIssuerURL(tenant), steps, "https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade")
	if err != nil {
		return plan, err
	}
	plan.values["identity.scopes"] = oidcRefreshScopes
	if tenant != "" {
		plan.values["identity.requiredClaims"] = map[string]any{"tid": tenant}
	} else {
		tenant = "<from " + o.flag("tenant-id") + ">"
		if o.useAz {
			tenant = createdValue
		}
		plan.values["identity.issuerURL"] = entraIssuerURL(tenant)
	}
	if o.adminSubject != "" {
		plan.values["identity.claims.subject"] = "oid"
	}
	if o.useAz {
		plan.prepare = entraAnswers
		plan.create = func(ctx context.Context, cmd *cobra.Command, o *integrationOptions) error {
			return entraWithAz(ctx, cmd, e, o)
		}
	}
	return plan, nil
}

// entraIssuerURL is the issuer of an Entra tenant, or "" without one.
func entraIssuerURL(tenant string) string {
	if tenant == "" {
		return ""
	}
	return "https://login.microsoftonline.com/" + tenant + "/v2.0"
}

// entraGraphScopes are the ids of the delegated Microsoft Graph permissions
// openid, email, profile and offline_access.
var entraGraphScopes = []string{
	"37f7f235-527c-4136-accd-4a02d197296e=Scope",
	"64a6cdd6-aab1-4aaf-94b8-3cc8405e90d0=Scope",
	"14dad69e-099b-42c9-810b-d002981feec1=Scope",
	"7427e0e9-2fba-42fe-b0c0-848c9e6a8182=Scope",
}

// entraWithAz registers the Entra application with the Azure CLI, or
// updates the one of the name Nullify: the web redirect URIs, the groups
// claim of the groups assigned to the application, the Graph permissions and
// a client secret. Admin consent needs a person with that right: when az
// cannot grant it, the command says so.
func entraWithAz(ctx context.Context, cmd *cobra.Command, e integrationEnv, o *integrationOptions) error {
	app, err := azEnsureApp(ctx, vendorAppName, o.clientID, o.reusable("client-secret"), e.api+"/auth/oidc/callback", e.api+"/auth/cli/callback")
	if err != nil {
		return err
	}
	errOut := cmd.ErrOrStderr()
	useAzApp(errOut, o, app, *o.answer("tenant-id"), " with the redirect URIs")
	if _, err := runAz(ctx, "ad", "app", "update", "--id", app.id, "--set", "groupMembershipClaims=ApplicationGroup"); err != nil {
		return fmt.Errorf("application %s is registered, but %w", app.id, err)
	}
	if _, err := runAz(ctx, append([]string{"ad", "app", "permission", "add", "--id", app.id, "--api", "00000003-0000-0000-c000-000000000000", "--api-permissions"}, entraGraphScopes...)...); err != nil {
		return fmt.Errorf("application %s is registered, but %w", app.id, err)
	}
	if _, err := runAz(ctx, "ad", "app", "permission", "admin-consent", "--id", app.id); err != nil {
		o.next = append(o.next, fmt.Sprintf("a Global Administrator or Privileged Role Administrator grants the consent for the permissions of the application, on one page: %s (az cannot: %v)", adminConsentURL(*o.answer("tenant-id"), app.id), err))
	}
	o.next = append(o.next, assignEntraGroups(ctx, app, mappedGroups(e, o))...)
	return nil
}

// mappedGroups are the groups that identity.roleMapping of the release and
// the flags of the command give a role.
func mappedGroups(e integrationEnv, o *integrationOptions) []string {
	var groups []string
	mapping, _ := valueTree{e.computed}.get("identity.roleMapping")
	list, _ := mapping.([]any)
	for _, item := range list {
		m, _ := item.(map[string]any)
		if group, _ := m["group"].(string); group != "" {
			groups = append(groups, group)
		}
	}
	for _, group := range []string{o.adminGroup, o.memberGroup} {
		if group != "" && !slices.Contains(groups, group) {
			groups = append(groups, group)
		}
	}
	return groups
}

func oktaPlan(e integrationEnv, o *integrationOptions) (integrationPlan, error) {
	org := strings.TrimSuffix(o.oktaOrg, "/")
	if org != "" && !strings.HasPrefix(org, "https://") {
		return integrationPlan{}, fmt.Errorf("%w: %s %q must be an https URL, such as https://example.okta.com", ErrInvalidOption, o.flag("okta-org-url"), o.oktaOrg)
	}
	issuer := firstNonEmpty(*o.answer("issuer"), org+"/oauth2/default")
	if org == "" && *o.answer("issuer") == "" {
		return integrationPlan{}, fmt.Errorf("%w: give %s <https://<org>.okta.com> or %s <authorization server URL>", ErrInvalidOption, o.flag("okta-org-url"), o.flag("issuer"))
	}
	groups := "In its Sign On tab, add a groups claim to the ID token with a filter that matches your Nullify groups."
	steps := []string{
		"Create an OIDC web application with the authorization code and refresh token grants, and the redirect URIs.",
		groups,
		"Give this command the client id and the client secret.",
	}
	if *o.token(oktaTokenFlag) != "" {
		steps = []string{"With --apply, this command creates the OIDC web application " + oktaAppLabel + " through the Okta Apps API with --okta-api-token, " +
			"with the redirect URIs and the authorization code and refresh token grants, or reuses the application of that name. " +
			"It assigns the groups of identity.roleMapping to the application and adds the groups claim to the authorization server."}
	}
	plan, err := ssoPlan(e, o, issuer, steps, firstNonEmpty(org, issuer))
	if err != nil {
		return plan, err
	}
	plan.values["identity.scopes"] = oidcRefreshScopes
	if *o.token(oktaTokenFlag) != "" {
		if org == "" {
			return integrationPlan{}, fmt.Errorf("%w: %s needs %s", ErrInvalidOption, o.flag(oktaTokenFlag), o.flag("okta-org-url"))
		}
		plan.create = func(ctx context.Context, cmd *cobra.Command, o *integrationOptions) error {
			return oktaEnsureApp(ctx, cmd, o.client, org, e.api, o, oktaAccess{issuer: issuer, groups: mappedGroups(e, o)})
		}
	}
	return plan, nil
}

// oktaAppLabel is the label of the application of Nullify in Okta, by
// which the command finds it again.
const oktaAppLabel = "Nullify"

// oktaApp is an application of the Okta Apps API.
type oktaApp struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	SignOnMode  string `json:"signOnMode"`
	Credentials struct {
		OAuthClient struct {
			ClientID     string `json:"client_id"`
			ClientSecret string `json:"client_secret"`
		} `json:"oauthClient"`
	} `json:"credentials"`
	Settings struct {
		OAuthClient struct {
			RedirectURIs []string `json:"redirect_uris"`
		} `json:"oauthClient"`
	} `json:"settings"`
}

// oktaAppRequest is the OIDC web application of Nullify for the Okta Apps API.
func oktaAppRequest(api string) map[string]any {
	return map[string]any{
		"name": "oidc_client", "label": oktaAppLabel, "signOnMode": "OPENID_CONNECT",
		"credentials": map[string]any{"oauthClient": map[string]any{"token_endpoint_auth_method": "client_secret_basic"}},
		"settings": map[string]any{"oauthClient": map[string]any{
			"redirect_uris":    []string{api + "/auth/oidc/callback", api + "/auth/cli/callback"},
			"response_types":   []string{"code"},
			"grant_types":      []string{"authorization_code", "refresh_token"},
			"application_type": "web",
		}},
	}
}

// oktaCall sends one request of the Okta API with the API token and decodes
// the answer into out.
func oktaCall(ctx context.Context, client *http.Client, method, url, token string, body, out any) error {
	if _, err := vendorCall(ctx, client, method, url, map[string]string{"Authorization": "SSWS " + token}, body, out); err != nil {
		return fmt.Errorf("%w: check that the API token is of an administrator who can manage applications", err)
	}
	return nil
}

// oktaMaxClientSecrets is the most client secrets that Okta lets one
// application have.
const oktaMaxClientSecrets = 2

// oktaEnsureApp finds the OIDC application of Nullify through the Okta Apps
// API, or creates it, and takes its client id and a client secret: the
// secret of the release when it belongs to the same client, else a new one.
// It refuses an application that is not of the release and has other redirect
// URIs, which another install can use, and adds no secret to an application that already has the most.
func oktaEnsureApp(ctx context.Context, cmd *cobra.Command, client *http.Client, org, api string, o *integrationOptions, access oktaAccess) error {
	token, err := secretFlagValue(oktaTokenFlag, *o.token(oktaTokenFlag))
	if err != nil {
		return err
	}
	var listed []oktaApp
	if err := oktaCall(ctx, client, http.MethodGet, org+"/api/v1/apps?q="+url.QueryEscape(oktaAppLabel)+"&limit=200", token, nil, &listed); err != nil {
		return err
	}
	listed = slices.DeleteFunc(listed, func(app oktaApp) bool { return app.Label != oktaAppLabel || app.SignOnMode != "OPENID_CONNECT" })

	var app oktaApp
	verb := "Reused"
	switch len(listed) {
	case 0:
		verb = "Created"
		if err := oktaCall(ctx, client, http.MethodPost, org+"/api/v1/apps", token, oktaAppRequest(api), &app); err != nil {
			return err
		}
	case 1:
		app = listed[0]
		known := o.clientID != "" && app.Credentials.OAuthClient.ClientID == o.clientID
		if !known && !slices.Contains(app.Settings.OAuthClient.RedirectURIs, api+"/auth/oidc/callback") {
			return fmt.Errorf("%w: Okta application %s is named %q and has other redirect URIs, which another install can use. Add the redirect URI %s/auth/oidc/callback to it if it is of this release, else make an application for this release and give --client-id and --client-secret, without --okta-api-token. Nothing changed",
				ErrInvalidOption, app.ID, oktaAppLabel, api)
		}
	default:
		var ids []string
		for _, found := range listed {
			ids = append(ids, found.ID)
		}
		return fmt.Errorf("%w: %d Okta applications are named %q (%s): give --client-id and --client-secret of the one to use, without --okta-api-token. Nothing changed",
			ErrInvalidOption, len(listed), oktaAppLabel, strings.Join(ids, ", "))
	}
	clientID := app.Credentials.OAuthClient.ClientID
	if clientID == "" {
		return fmt.Errorf("%w: Okta application %s has no client id", ErrInvalidOption, app.ID)
	}
	o.created = "Okta application " + app.ID

	secret, made := app.Credentials.OAuthClient.ClientSecret, verb == "Created"
	switch {
	case secret != "":
	case o.clientID == clientID && len(o.reusable("client-secret")) > 0:
		secret = string(o.existing["client-secret"])
	default:
		var secrets []struct {
			ID string `json:"id"`
		}
		if err := oktaCall(ctx, client, http.MethodGet, org+"/api/v1/apps/"+app.ID+"/credentials/secrets", token, nil, &secrets); err != nil {
			return fmt.Errorf("%s exists, but %w", o.created, err)
		}
		if len(secrets) >= oktaMaxClientSecrets {
			return fmt.Errorf("%w: %s already has %d client secrets, the most that Okta allows, and the release has neither of them. Delete an unused secret on the General tab of the application, or give --client-id and --client-secret without --okta-api-token. Nothing changed",
				ErrInvalidOption, o.created, len(secrets))
		}
		var created struct {
			ClientSecret string `json:"client_secret"`
		}
		if err := oktaCall(ctx, client, http.MethodPost, org+"/api/v1/apps/"+app.ID+"/credentials/secrets", token, map[string]any{}, &created); err != nil {
			return fmt.Errorf("%s exists, but %w", o.created, err)
		}
		secret, made = created.ClientSecret, true
	}
	if secret == "" {
		return fmt.Errorf("%w: %s gave no client secret", ErrInvalidOption, o.created)
	}
	*o.answer("client-id") = clientID
	o.known = map[string]string{"client-secret": secret}
	what := "the client secret of the release"
	if made {
		what = "a new client secret (not shown)"
	}
	o.did(cmd.ErrOrStderr(), verb, "the Okta application %s (client %s), with %s.", app.ID, clientID, what)
	o.next = oktaGiveAccess(ctx, client, org, token, app.ID, access)
	if browser := api + "/auth/oidc/callback"; verb == "Reused" && !slices.Contains(app.Settings.OAuthClient.RedirectURIs, browser) {
		o.next = append(o.next, "at "+org+", on the General tab of application "+app.ID+", add the sign-in redirect URIs "+browser+" and "+api+"/auth/cli/callback. Sign-in fails until it has them.")
	}
	return nil
}

func googlePlan(e integrationEnv, o *integrationOptions) (integrationPlan, error) {
	domain := *o.answer("google-domain")
	if domain == "" {
		return integrationPlan{}, fmt.Errorf("%w: give %s <your Workspace domain>: the release refuses the Google issuer without it, because every Google account could sign in", ErrInvalidOption, o.flag("google-domain"))
	}
	steps := []string{
		"In the Google Cloud console, create an OAuth client ID of type Web application with the two redirect URIs.",
		"Select Download JSON and give this command the file with " + o.flag("google-client-file") + ": nothing is copied. Google shows the secret only then.",
		"Google sends no groups claim: keep admin.email for the first administrator, and manage the roles in Nullify.",
	}
	plan, err := ssoPlan(e, o, "https://accounts.google.com", steps, "https://console.cloud.google.com/apis/credentials/oauthclient")
	if err != nil {
		return plan, err
	}
	plan.values["identity.scopes"] = oidcRefreshScopes
	plan.values["identity.requiredClaims"] = map[string]any{"hd": domain}
	if o.googleClientFile != "" {
		plan.create = func(_ context.Context, _ *cobra.Command, o *integrationOptions) error {
			return googleClientAnswers(o, e.api)
		}
	}
	return plan, nil
}

func keycloakPlan(e integrationEnv, o *integrationOptions) (integrationPlan, error) {
	issuer := *o.answer("issuer")
	if issuer == "" {
		return integrationPlan{}, fmt.Errorf("%w: give %s https://<keycloak>/realms/<realm>", ErrInvalidOption, o.flag("issuer"))
	}
	steps := []string{
		"In your realm, create an OpenID Connect client with Client authentication on and the two redirect URIs.",
		"Add a Group Membership mapper with the token claim name groups, Full group path off, added to the ID token.",
		"Give this command the client id and the secret of its Credentials tab. Do not add offline_access: Keycloak gives a refresh token without it.",
	}
	if *o.token(keycloakTokenFlag) == "" {
		return ssoPlan(e, o, issuer, steps, "")
	}
	plan, err := ssoPlan(e, o, issuer, []string{"With --apply, this command creates the client " + keycloakClientID + " with its redirect URIs and its groups mapper through the admin API of Keycloak, or reuses it."}, "")
	plan.create = func(ctx context.Context, cmd *cobra.Command, o *integrationOptions) error {
		return keycloakEnsureClient(ctx, cmd.ErrOrStderr(), issuer, e.api, o)
	}
	return plan, err
}

func genericOIDCPlan(e integrationEnv, o *integrationOptions) (integrationPlan, error) {
	issuer := *o.answer("issuer")
	if issuer == "" {
		return integrationPlan{}, fmt.Errorf("%w: give %s <issuer URL of the provider>", ErrInvalidOption, o.flag("issuer"))
	}
	steps := []string{
		"Register a web client (authorization code grant) with the two redirect URIs at your provider.",
		"The provider must publish " + strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration, sign ID tokens with a verified email, and send the groups claim in the ID token when you map groups.",
		"Give this command the client id and the client secret.",
	}
	return ssoPlan(e, o, issuer, steps, "")
}
