package operator

import (
	"bytes"
	"context"
	"crypto/subtle"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	githubSecretCheck       = "github app secret"
	githubDexSecretCheck    = "github dex secret"
	githubWebhookCheck      = "github webhook"
	githubInstallationCheck = "github installation"
	githubDeliveriesCheck   = "github webhook deliveries"
)

type githubVerifyOptions struct {
	scmCAFile           string
	now                 time.Time
	client              *http.Client
	skipInstallRequired bool
}

func githubAppSecretName(k *kube, values *chartValues) string {
	if values != nil && strings.TrimSpace(values.GitHub.ExistingSecret) != "" {
		return strings.TrimSpace(values.GitHub.ExistingSecret)
	}
	if k != nil && strings.TrimSpace(k.release) != "" {
		return name(k.release, "github")
	}
	return githubAppSecret
}

type githubHookConfig struct {
	URL         string `json:"url"`
	ContentType string `json:"content_type"`
	Secret      string `json:"secret"`
	InsecureSSL string `json:"insecure_ssl"`
}

type githubHookDelivery struct {
	ID          int64  `json:"id"`
	Event       string `json:"event"`
	Status      string `json:"status"`
	StatusCode  int    `json:"status_code"`
	Redelivery  bool   `json:"redelivery"`
	DeliveredAt string `json:"delivered_at"`
}

// checkGitHubApp verifies the GitHub App Kubernetes Secret, Dex client-secret
// alignment, GitHub App JWT authentication, permissions, events, webhook
// configuration, installation state, and recent webhook deliveries, also of the
// own App of an organization.
func checkGitHubApp(ctx context.Context, k *kube, values *chartValues, r *report) {
	checkGitHubAppWithOptions(ctx, k, values, githubVerifyOptions{}, r)
}

func checkGitHubAppWithOptions(ctx context.Context, k *kube, values *chartValues, opts githubVerifyOptions, r *report) {
	if values == nil || !values.GitHub.Enabled || values.Advanced.Install.TestInstall {
		return
	}

	shared := githubAppSource{secret: githubAppSecretName(k, values)}
	var own []githubAppSource
	for _, tenant := range values.tenants() {
		switch {
		case tenant.provider != "GitHub":
		case tenant.ownApp:
			own = append(own, githubAppSource{secret: shared.secret + "-" + strings.ToLower(tenant.id), tenants: []installTenant{tenant}, own: true})
		default:
			shared.tenants = append(shared.tenants, tenant)
		}
	}

	_, _, signsIn := dexGitHubConnectorSecret(values, false)
	if len(own) == 0 || len(shared.tenants) > 0 || signsIn {
		checkOneGitHubApp(ctx, k, values, shared, opts, r)
	}
	for _, app := range own {
		found := &report{out: io.Discard}
		checkOneGitHubApp(ctx, k, values, app, opts, found)
		for _, result := range found.results {
			result.check = checkFor(result.check, app.tenants[0])
			r.add(result)
		}
	}
}

// githubAppSource is a GitHub App of the release: the one that the values can
// describe, or the own App of one organization, which only its Secret describes.
type githubAppSource struct {
	secret  string
	tenants []installTenant
	own     bool
}

// checkFor is the name of check for one organization of an install with several.
func checkFor(check string, tenant installTenant) string {
	return check + " (" + tenant.name + ")"
}

// isCheckOf reports whether name is check, or check for one organization.
func isCheckOf(name, check string) bool {
	return name == check || strings.HasPrefix(name, check+" (")
}

func checkOneGitHubApp(ctx context.Context, k *kube, values *chartValues, source githubAppSource, opts githubVerifyOptions, r *report) {
	secretName := source.secret
	missingFix := "run nullify selfhosted github create --apply, or create Secret " + secretName + " with keys private-key, webhook-secret and client-secret"
	incompleteFix := "run nullify selfhosted github create --apply --replace, or populate private-key, webhook-secret, client-secret and app-id in Secret " + secretName
	settings := values.GitHub
	if source.own {
		missingFix = "an administrator of " + source.tenants[0].name + " creates its GitHub App in the web app (Settings, Connectors), which writes the Secret"
		incompleteFix = missingFix
		settings.AppID, settings.AppSlug, settings.ClientID = "", "", ""
	}

	_, data, found, err := readSecret(ctx, k, secretName)
	if err != nil {
		r.add(checkResult{
			check:  githubSecretCheck,
			status: statusFail,
			detail: err.Error(),
			fix:    "check that your kubeconfig user can read Secret " + secretName + " in namespace " + k.namespace,
		})
		return
	}
	if !found {
		r.add(checkResult{
			check:  githubSecretCheck,
			status: statusFail,
			detail: fmt.Sprintf("Secret %s does not exist", secretName),
			fix:    missingFix,
		})
		return
	}

	var secretProblems []string
	for _, keyName := range []string{"private-key", "webhook-secret", "client-secret"} {
		if len(bytes.TrimSpace(data[keyName])) == 0 {
			secretProblems = append(secretProblems, "missing or empty key "+keyName)
		}
	}

	key, keyErr := parseGitHubAppKey(data["private-key"])
	if len(bytes.TrimSpace(data["private-key"])) > 0 && keyErr != nil {
		secretProblems = append(secretProblems, "private-key: "+keyErr.Error())
	}

	appID := firstNonEmpty(strings.TrimSpace(string(settings.AppID)), strings.TrimSpace(string(data["app-id"])))
	if appID == "" {
		secretProblems = append(secretProblems, "no App id in the Secret key app-id or in github.appId")
	}

	if len(secretProblems) > 0 {
		r.add(checkResult{
			check:  githubSecretCheck,
			status: statusFail,
			detail: fmt.Sprintf("Secret %s: %s", secretName, strings.Join(secretProblems, "; ")),
			fix:    incompleteFix,
		})
		return
	}
	r.pass(githubSecretCheck, fmt.Sprintf("Secret %s has private-key, webhook-secret and client-secret (App %s)", secretName, appID))

	baseURL := strings.TrimSuffix(firstNonEmpty(values.GitHub.BaseURL, githubCom), "/")
	isSaaSGitHub := strings.EqualFold(baseURL, githubCom) || isGitHubDataResidency(baseURL)
	dexSecretName, dexKeyName, usesDexGitHub := dexGitHubConnectorSecret(values, !strings.EqualFold(baseURL, githubCom))
	usesDexGitHub = usesDexGitHub && !source.own
	if usesDexGitHub {
		checkGitHubDexSecret(ctx, k, secretName, data["client-secret"], dexSecretName, dexKeyName, r)
		if _, signsIn := dexConnectorsOf(values, values.GitHub.ClientID); signsIn && values.GitHub.ClientID != "" {
			r.add(checkResult{
				check:  githubDexSecretCheck,
				status: statusFail,
				detail: "the GitHub connector in identity.dex.connectors has another clientID than github.clientId, so sign-in with GitHub fails",
				fix:    "set clientID of that connector to " + values.GitHub.ClientID,
			})
		}
	}

	airGapped := values.Advanced.AirGapped || values.InstallProfile().IsAirgapped()
	if airGapped && isSaaSGitHub {
		r.skip(githubAppCheck, "the install is air-gapped: skipping live hosted GitHub API checks")
		return
	}

	client := opts.client
	if client == nil {
		client, err = githubHTTPClient(ctx, k, values, opts.scmCAFile)
		if err != nil {
			r.add(checkResult{
				check:  githubAppCheck,
				status: statusFail,
				detail: err.Error(),
				fix:    "pass a valid PEM CA bundle with --scm-ca-file or configure advanced.trust.caConfigMap",
			})
			return
		}
	}

	now := opts.now
	if now.IsZero() {
		now = time.Now()
	}
	token, err := githubAppJWT(key, appID, now)
	if err != nil {
		r.fail(githubAppCheck, err.Error())
		return
	}

	api := githubAPIURL(baseURL)
	var app githubApp
	status, err := githubGet(ctx, client, api+"/app", token, &app)
	switch {
	case err != nil:
		r.add(checkResult{
			check:  githubAppCheck,
			status: statusWarn,
			detail: fmt.Sprintf("this machine cannot reach %s: %v", api, err),
			fix:    "run from a machine with network access to GitHub (and pass --scm-ca-file for a private CA) to verify the App, webhook and installations",
		})
		return
	case status == http.StatusUnauthorized:
		r.add(checkResult{
			check:  githubAppCheck,
			status: statusFail,
			detail: fmt.Sprintf("GitHub refuses private-key in Secret %s for App %s", secretName, appID),
			fix:    "check the App id and update private-key in Secret " + secretName + " with a valid private key from the GitHub App settings",
		})
		return
	case status != http.StatusOK:
		r.warn(githubAppCheck, fmt.Sprintf("GET %s/app answered HTTP %d", api, status))
		return
	}

	want := githubAppWant{
		slug: settings.AppSlug, slugSetting: "github.appSlug",
		clientID: settings.ClientID, clientIDSetting: "github.clientId",
		permissions: requiredGitHubPermissions(usesDexGitHub),
	}
	if want.slug == "" {
		want.slug, want.slugSetting = strings.TrimSpace(string(data["app-slug"])), "app-slug of Secret "+secretName
	}
	if want.clientID == "" {
		want.clientID, want.clientIDSetting = strings.TrimSpace(string(data["client-id"])), "client-id of Secret "+secretName
	}
	problems, fixes := githubAppFaults(app, want)
	if len(problems) > 0 {
		r.add(checkResult{check: githubAppCheck, status: statusFail, detail: strings.Join(problems, "; "), fix: strings.Join(fixes, "; ")})
	} else {
		r.pass(githubAppCheck, fmt.Sprintf("GitHub accepts App %s (%s) with required permissions and events", appID, app.Slug))
	}

	webhooksMode := firstNonEmpty(values.Webhooks, "direct")
	checkGitHubWebhookConfig(ctx, client, api, token, values, secretName, webhooksMode, r)
	appHasInstPerms := len(missingPermissionsFor(app.Permissions, githubAppPermissions)) == 0
	installURL := baseURL + "/settings/apps"
	if app.Slug != "" {
		installURL = githubAppInstallURL(baseURL, app.Slug, app.HTMLURL)
	}
	tenants := slices.Clone(source.tenants)
	if len(tenants) == 1 && tenants[0].ownerID == "" {
		tenants[0].ownerID = strings.TrimSpace(string(data["owner-id"]))
	}
	checkGitHubInstallations(ctx, client, api, token, installURL, tenants, appHasInstPerms, opts.skipInstallRequired, r)
	checkGitHubWebhookDeliveries(ctx, client, api, token, secretName, webhooksMode, r)
}

// githubAppWant is what the release needs of its GitHub App. The settings name
// the flag or the value that holds the slug and the client id.
type githubAppWant struct {
	slug, slugSetting         string
	clientID, clientIDSetting string
	permissions               map[string]string
}

// githubAppFaults compares the App, as GitHub gives it, with what the release
// needs.
func githubAppFaults(app githubApp, want githubAppWant) (problems, fixes []string) {
	if want.slug != "" && app.Slug != "" && !strings.EqualFold(want.slug, app.Slug) {
		problems = append(problems, fmt.Sprintf("%s is %s, the App is %s", want.slugSetting, want.slug, app.Slug))
		fixes = append(fixes, "set "+want.slugSetting+" to "+app.Slug)
	}
	if want.clientID != "" && app.ClientID != "" && want.clientID != app.ClientID {
		problems = append(problems, fmt.Sprintf("%s is %s, the App has %s", want.clientIDSetting, want.clientID, app.ClientID))
		fixes = append(fixes, "set "+want.clientIDSetting+" to "+app.ClientID)
	}
	if missing := missingPermissionsFor(app.Permissions, want.permissions); len(missing) > 0 {
		problems = append(problems, "the App lacks permissions "+strings.Join(missing, ", "))
		fixes = append(fixes, githubPermissionsFix(missing))
	}
	if missing := missingEvents(app.Events); len(missing) > 0 {
		problems = append(problems, "the App does not subscribe to events "+strings.Join(missing, ", "))
		fixes = append(fixes, "subscribe to the missing events in the GitHub App settings (Permissions and events)")
	}
	return problems, fixes
}

// warnGitHubWebhook warns when the GitHub App does not send its webhooks to the
// address that a planned change of the webhook values gives: the release then
// gets no event. A plan that cannot be read prints nothing: the checks of the
// upgrade report it.
func warnGitHubWebhook(ctx context.Context, k *kube, plan *helmPlan, out io.Writer) {
	values, err := plan.values(k.release)
	if err != nil || values.Webhooks == "relay" {
		return
	}

	found := &report{out: io.Discard}
	checkGitHubApp(ctx, k, values, found)
	for _, result := range found.results {
		if result.status == statusPass || !slices.ContainsFunc([]string{githubSecretCheck, githubAppCheck, githubWebhookCheck}, func(check string) bool { return isCheckOf(result.check, check) }) {
			continue
		}
		_, _ = fmt.Fprintf(out, "Warning: %s: %s. With direct webhooks the release gets events only from a GitHub App that sends them to %s. Fix: %s.\n",
			result.check, result.detail, expectedGitHubWebhookURL(values), firstNonEmpty(result.fix, "run nullify selfhosted doctor to check it"))
	}
}

func dexGitHubConnectorKey(connectors []any, ghes bool) (keyName string, found bool) {
	defaultKey := "GITHUB_CLIENT_SECRET"
	if ghes {
		defaultKey = "GHES_CLIENT_SECRET"
	}
	if len(connectors) == 0 {
		return defaultKey, true
	}
	for _, entry := range connectors {
		connector, isMap := entry.(map[string]any)
		if !isMap || fmt.Sprint(connector["type"]) != "github" {
			continue
		}
		key := defaultKey
		if cfg, isCfg := connector["config"].(map[string]any); isCfg {
			if raw, isStr := cfg[foldedKey(sortedKeys(cfg), "clientSecret")].(string); isStr && strings.HasPrefix(raw, "$") && len(raw) > 1 {
				key = strings.Trim(raw, "${}")
			}
		}
		return key, true
	}
	return "", false
}

func dexGitHubConnectorSecret(values *chartValues, ghes bool) (secretName, keyName string, ok bool) {
	if values == nil || values.Identity.Mode != "dex" {
		return "", "", false
	}
	secretName = firstNonEmpty(values.Identity.Dex.ConnectorSecret, dexConnectorSecret)
	keyName, ok = dexGitHubConnectorKey(values.Identity.Dex.Connectors, ghes)
	if !ok {
		return "", "", false
	}
	return secretName, keyName, true
}

func checkGitHubDexSecret(ctx context.Context, k *kube, githubSecretName string, appClientSecret []byte, dexSecretName, dexKeyName string, r *report) {
	_, dexData, found, err := readSecret(ctx, k, dexSecretName)
	if err != nil {
		r.add(checkResult{
			check:  githubDexSecretCheck,
			status: statusFail,
			detail: err.Error(),
			fix:    "check that your kubeconfig user can read Secret " + dexSecretName + " in namespace " + k.namespace,
		})
		return
	}
	if !found {
		r.add(checkResult{
			check:  githubDexSecretCheck,
			status: statusFail,
			detail: fmt.Sprintf("Secret %s does not exist", dexSecretName),
			fix:    fmt.Sprintf("create Secret %s with key %s matching client-secret in Secret %s (or run nullify selfhosted github create --apply --replace)", dexSecretName, dexKeyName, githubSecretName),
		})
		return
	}
	dexVal := bytes.TrimSpace(dexData[dexKeyName])
	if len(dexVal) == 0 {
		r.add(checkResult{
			check:  githubDexSecretCheck,
			status: statusFail,
			detail: fmt.Sprintf("Secret %s has no key %s", dexSecretName, dexKeyName),
			fix:    fmt.Sprintf("set key %s in Secret %s to match client-secret in Secret %s", dexKeyName, dexSecretName, githubSecretName),
		})
		return
	}
	appVal := bytes.TrimSpace(appClientSecret)
	if len(dexVal) != len(appVal) || subtle.ConstantTimeCompare(dexVal, appVal) != 1 {
		r.add(checkResult{
			check:  githubDexSecretCheck,
			status: statusFail,
			detail: fmt.Sprintf("key %s in Secret %s does not match client-secret in Secret %s", dexKeyName, dexSecretName, githubSecretName),
			fix:    fmt.Sprintf("update key %s in Secret %s to match client-secret in Secret %s and restart Dex", dexKeyName, dexSecretName, githubSecretName),
		})
		return
	}
	r.pass(githubDexSecretCheck, fmt.Sprintf("key %s in Secret %s matches client-secret in Secret %s", dexKeyName, dexSecretName, githubSecretName))
}

func expectedGitHubWebhookURL(values *chartValues) string {
	if values == nil {
		return ""
	}
	appOrigin := strings.TrimRight(values.appURL(), "/")
	if appOrigin == "" && values.Domain != "" {
		appOrigin = "https://" + strings.TrimRight(values.Domain, "/")
	}
	if appOrigin == "" && (values.Webhooks == "relay" || !values.publicWebhookHost() || !isHostedGitHub(values.GitHub.BaseURL)) {
		return ""
	}
	return values.githubWebhookURL(appOrigin)
}

func checkGitHubWebhookConfig(ctx context.Context, client *http.Client, api, token string, values *chartValues, secretName, webhooksMode string, r *report) {
	var hook githubHookConfig
	status, err := githubGet(ctx, client, api+"/app/hook/config", token, &hook)
	wantURL := expectedGitHubWebhookURL(values)
	switch {
	case err != nil:
		r.warn(githubWebhookCheck, fmt.Sprintf("read webhook config from %s: %v", api, err))
		return
	case status != http.StatusOK && status != http.StatusNotFound:
		r.warn(githubWebhookCheck, fmt.Sprintf("GET %s/app/hook/config answered HTTP %d", api, status))
		return
	}

	relay := webhooksMode == "relay"
	faults := webhookFaults(hook, status, wantURL, secretName, relay, values.facts.GitHubRelayForwardsDelivered)
	if len(faults) > 0 {
		r.add(webhookResult(githubWebhookCheck, faults))
		return
	}
	detail := fmt.Sprintf("the App webhook has URL %s, JSON content and a secret", shownURL(hook.URL))
	if relay {
		detail += "; " + githubActiveNote
	}
	r.pass(githubWebhookCheck, detail)
}

// checkGitHubInstallations checks the installation of the App on the owner of
// each tenant. With mayInstallLater, a missing one is only a warning.
func checkGitHubInstallations(ctx context.Context, client *http.Client, api, token, installURL string, tenants []installTenant, appHasPerms, mayInstallLater bool, r *report) {
	var installations []githubInstallation
	status, err := githubGet(ctx, client, api+"/app/installations?per_page=100", token, &installations)
	switch {
	case err != nil:
		r.warn(githubInstallationCheck, fmt.Sprintf("list installations from %s: %v", api, err))
		return
	case status != http.StatusOK:
		r.warn(githubInstallationCheck, fmt.Sprintf("GET %s/app/installations answered HTTP %d", api, status))
		return
	}

	missing := checkResult{check: githubInstallationCheck, status: statusFail, fix: "install the GitHub App at " + installURL}
	if mayInstallLater {
		missing.status = statusWarn
	}
	if len(installations) == 0 {
		missing.detail = "the GitHub App is not installed yet on any organization or account"
		r.add(missing)
		return
	}
	if len(tenants) == 0 {
		r.skip(githubInstallationCheck, "no organization of the install is on GitHub")
		return
	}
	for _, tenant := range tenants {
		check := githubInstallationCheck
		if len(tenants) > 1 {
			check = checkFor(check, tenant)
		}
		if tenant.ownerID == "" {
			r.notChecked(check, "no owner id to compare", "set github.ownerId to the id of the GitHub organization or user")
			continue
		}
		i := slices.IndexFunc(installations, func(inst githubInstallation) bool { return strconv.FormatInt(inst.Account.ID, 10) == tenant.ownerID })
		if i < 0 {
			var owners []string
			for _, inst := range installations {
				owners = append(owners, fmt.Sprintf("%s (id %d)", inst.Account.Login, inst.Account.ID))
			}
			missing.check = check
			missing.detail = fmt.Sprintf("the GitHub App is not installed on owner id %s. It is installed on %s", tenant.ownerID, strings.Join(owners, ", "))
			missing.fix = "install the GitHub App on that organization at " + installURL + ", or correct the owner id"
			r.add(missing)
			continue
		}
		r.add(githubInstallationResult(check, installations[i], tenant.ownerType, appHasPerms))
	}
}

func githubInstallationResult(check string, inst githubInstallation, ownerType string, appHasPerms bool) checkResult {
	var problems, fixes []string
	if ownerType != "" && inst.Account.Type != "" && ownerType != inst.Account.Type {
		problems = append(problems, fmt.Sprintf("%s (id %d) is of type %s, not %s", inst.Account.Login, inst.Account.ID, inst.Account.Type, ownerType))
		fixes = append(fixes, "set the owner type (--github-owner-type, github.ownerType) to "+inst.Account.Type)
	}
	if inst.SuspendedAt != nil && strings.TrimSpace(*inst.SuspendedAt) != "" {
		problems = append(problems, fmt.Sprintf("installation %d on %s is suspended", inst.ID, inst.Account.Login))
		fixes = append(fixes, "unsuspend the GitHub App installation in the organization settings on GitHub")
	}
	if appHasPerms {
		if missing := missingPermissionsFor(inst.Permissions, githubAppPermissions); len(missing) > 0 {
			problems = append(problems, "the installation has not accepted permissions "+strings.Join(missing, ", "))
			fixes = append(fixes, "accept the updated permissions in the GitHub App installation settings")
		}
	}
	if len(problems) > 0 {
		return checkResult{check: check, status: statusFail, detail: strings.Join(problems, "; "), fix: strings.Join(fixes, "; ")}
	}

	detail := fmt.Sprintf("installation %d active on %s (id %d) with required repository/organization permissions", inst.ID, inst.Account.Login, inst.Account.ID)
	if !appHasPerms {
		detail = fmt.Sprintf("installation %d active on %s (id %d) (repository/organization permissions not checked until App permissions are granted)", inst.ID, inst.Account.Login, inst.Account.ID)
	}
	return checkResult{check: check, status: statusPass, detail: detail}
}

func githubPermissionsFix(missing []string) string {
	hasEmails := false
	hasOther := false
	for _, perm := range missing {
		if perm == "emails=read" {
			hasEmails = true
		} else {
			hasOther = true
		}
	}
	switch {
	case hasEmails && !hasOther:
		return "grant Account permissions -> Email addresses (Read-only) in the GitHub App settings (Permissions and events)"
	case hasEmails && hasOther:
		return "grant the missing permissions in the GitHub App settings (Permissions and events; for emails=read set Account permissions -> Email addresses (Read-only)), then accept them in the installation"
	default:
		return "grant the missing permissions in the GitHub App settings (Permissions and events), then accept them in the installation"
	}
}

func checkGitHubWebhookDeliveries(ctx context.Context, client *http.Client, api, token, secretName, webhooksMode string, r *report) {
	var deliveries []githubHookDelivery
	status, err := githubGet(ctx, client, api+"/app/hook/deliveries?per_page=10", token, &deliveries)
	switch {
	case err != nil:
		r.warn(githubDeliveriesCheck, fmt.Sprintf("read webhook deliveries from %s: %v", api, err))
		return
	case status != http.StatusOK:
		r.warn(githubDeliveriesCheck, fmt.Sprintf("GET %s/app/hook/deliveries answered HTTP %d", api, status))
		return
	}

	if webhooksMode == "relay" {
		r.add(relayDeliveriesResult(deliveries))
		return
	}
	if len(deliveries) == 0 {
		r.pass(githubDeliveriesCheck, "no deliveries recorded yet")
		return
	}

	latest := deliveries[0]
	code := latest.StatusCode
	event := firstNonEmpty(latest.Event, "webhook")
	switch {
	case code >= 200 && code < 300:
		r.pass(githubDeliveriesCheck, fmt.Sprintf("latest delivery (%s) succeeded with HTTP %d", event, code))
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		r.add(checkResult{
			check:  githubDeliveriesCheck,
			status: statusFail,
			detail: fmt.Sprintf("latest delivery (%s) returned HTTP %d: likely webhook-secret mismatch between the GitHub App and Secret %s key webhook-secret", event, code, secretName),
			fix:    fmt.Sprintf("set the GitHub App webhook secret and key webhook-secret in Secret %s to the same value", secretName),
		})
	case code == http.StatusNotFound:
		r.add(checkResult{
			check:  githubDeliveriesCheck,
			status: statusFail,
			detail: fmt.Sprintf("latest delivery (%s) returned HTTP 404: wrong webhook URL path (expected %s)", event, githubWebhookPath),
			fix:    fmt.Sprintf("set the GitHub App webhook URL to end with %s (App settings, General, Webhook)", githubWebhookPath),
		})
	case code == 0 || code >= 500:
		r.add(checkResult{
			check:  githubDeliveriesCheck,
			status: statusWarn,
			detail: fmt.Sprintf("latest delivery (%s) failed (%s, HTTP %d)", event, firstNonEmpty(latest.Status, "unreachable"), code),
			fix:    "check that GitHub can reach the webhook ingress and that the API workloads are healthy",
		})
	default:
		r.add(checkResult{
			check:  githubDeliveriesCheck,
			status: statusWarn,
			detail: fmt.Sprintf("latest delivery (%s) returned HTTP %d (%s)", event, code, firstNonEmpty(latest.Status, "unexpected response")),
			fix:    "inspect recent webhook deliveries in the GitHub App settings (Advanced, Recent Deliveries)",
		})
	}
}
