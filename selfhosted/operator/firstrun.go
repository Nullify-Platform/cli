package operator

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// githubAppKeys are the keys of the github.existingSecret Secret.
var githubAppKeys = []string{"private-key", "webhook-secret", "client-secret"}

const ownerQuery = "SELECT count(*) FROM admin_owner_providers WHERE tenant_id = :'tenant';\n"

// bootstrap checks the first-run path of a real install and prints what is
// missing: the release is ready, sign-in is configured, the GitHub App is
// configured and its installation webhook has registered the tenant owner.
func bootstrap(ctx context.Context, k *kube, values *chartValues, wait time.Duration) error {
	r := &report{out: k.stdout}
	if !checkRelease(ctx, k, r) {
		return r.result()
	}
	checkRolledOut(ctx, k, values.managedPullRegistry(), r)
	checkIdentity(values, r)
	checkBootstrapGitHubApp(ctx, k, values, r)

	box, err := startOperatorToolbox(ctx, k, values)
	if err != nil {
		r.fail("toolbox Pod", err.Error())
		return r.result()
	}
	defer box.stop(ctx)
	if values.Advanced.InternalTLS.Enabled {
		status, _, err := getForwarded(ctx, k, "svc/"+name(k.release, "api"), "8080", "/readyz")
		if err != nil || status != http.StatusOK {
			detail := fmt.Sprintf("GET /readyz returned HTTP %d", status)
			if err != nil {
				detail = "GET /readyz failed: " + err.Error()
			}
			r.fail("api ready", detail)
		} else {
			r.pass("api ready", "")
		}
	} else if _, err := box.output(ctx, "wget", "-q", "-T", "10", "-O", "/dev/null", "http://"+name(k.release, "api")+":8080/readyz"); err != nil {
		r.fail("api ready", "GET /readyz failed: "+err.Error())
	} else {
		r.pass("api ready", "")
	}
	if values.GitHub.Enabled {
		deadline := time.Now().Add(wait)
		for _, tenant := range values.tenants() {
			if tenant.provider == "GitHub" && tenant.ownerID != "" {
				checkOwner(ctx, box, tenant, deadline, r)
			}
		}
	}

	printNextSteps(k, values)
	return r.result()
}

// checkRolledOut checks the rollout, and says why a Pod does not start when it is
// not complete.
func checkRolledOut(ctx context.Context, k *kube, managedPullRegistry string, r *report) {
	failed := r.failed
	checkRollout(ctx, k, r)
	if r.failed == failed {
		return
	}
	if pods, err := releasePods(ctx, k); err == nil {
		if why := podStartupResult(pods, time.Now(), managedPullRegistry); why.status == statusFail {
			r.add(why)
		}
	}
}

func checkBootstrapGitHubApp(ctx context.Context, k *kube, values *chartValues, r *report) {
	if !values.GitHub.Enabled {
		return
	}
	if values.GitHub.AppID == "" {
		r.fail("github.appId", "empty: create the GitHub App and set its id")
	}
	secret := values.GitHub.ExistingSecret
	if secret == "" {
		r.fail("github.existingSecret", "empty: create a Secret with "+strings.Join(githubAppKeys, ", "))
		return
	}
	var object struct {
		Data map[string]string `json:"data"`
	}
	if err := k.getJSON(ctx, &object, "secret", secret); err != nil {
		r.fail("github.existingSecret", err.Error())
		return
	}
	var missing []string
	for _, key := range githubAppKeys {
		if object.Data[key] == "" {
			missing = append(missing, key)
		}
	}
	if len(missing) > 0 {
		r.fail("github.existingSecret", fmt.Sprintf("Secret %s has no %s", secret, strings.Join(missing, ", ")))
		return
	}
	r.pass("github app", "app "+string(values.GitHub.AppID)+", Secret "+secret)
}

// checkOwner checks that the GitHub App installation webhook has stored the
// tenant owner. It polls until the row exists or the deadline is over.
func checkOwner(ctx context.Context, box *toolbox, tenant installTenant, deadline time.Time, r *report) {
	for {
		var out bytes.Buffer
		err := box.psql(ctx, strings.NewReader(ownerQuery), &out, "-XAtq", "-v", "ON_ERROR_STOP=1", "-v", "tenant="+tenant.id)
		if err != nil {
			r.fail("tenant owner", "read admin_owner_providers: "+err.Error())
			return
		}
		count, err := strconv.Atoi(strings.TrimSpace(out.String()))
		if err != nil {
			r.fail("tenant owner", "unexpected count "+strings.TrimSpace(out.String()))
			return
		}
		if count > 0 {
			r.pass("tenant owner", tenant.name+" is registered")
			return
		}
		if !time.Now().Before(deadline) {
			r.fail("tenant owner", tenant.name+" is not registered: install the GitHub App on the owner. The api registers a new installation within 10 minutes; if it does not, check the api log for installation sync errors, or redeliver the installation event in the App settings")
			return
		}
		select {
		case <-ctx.Done():
			r.fail("tenant owner", ctx.Err().Error())
			return
		case <-time.After(10 * time.Second):
		}
	}
}

// publicWebhookHost reports whether the values have a public webhook ingress.
// The chart serves only the routes of senders on the internet there: GitHub
// Enterprise Server and GitLab Self-Managed send their events to the private
// host.
func (v *chartValues) publicWebhookHost() bool {
	public, ok := v.Exposure.Webhooks.Public.(bool)
	return v.Exposure.Webhooks.Host != "" && (!ok || public)
}

var githubGHEComPattern = regexp.MustCompile(`^https://[a-z0-9-]+\.ghe\.com$`)

func isGitHubCom(baseURL string) bool {
	return strings.TrimSuffix(firstNonEmpty(baseURL, githubCom), "/") == githubCom
}

func isGitHubDataResidency(baseURL string) bool {
	return githubGHEComPattern.MatchString(strings.TrimSuffix(baseURL, "/"))
}

func isHostedGitHub(baseURL string) bool {
	return isGitHubCom(baseURL) || isGitHubDataResidency(baseURL)
}

// isGitLabCom reports whether the chart takes the base URL of the GitLab
// settings for GitLab.com, which an empty one is too.
func isGitLabCom(baseURL string) bool {
	return strings.HasPrefix(firstNonEmpty(baseURL, gitlabCom)+"/", gitlabCom+"/")
}

// githubWebhookURL is the GitHub App webhook URL: on the webhook host when
// hosted GitHub sends the events in direct mode and the values have a public
// webhook ingress, else on the app origin.
func (v *chartValues) githubWebhookURL(app string) string {
	if v.Webhooks != "relay" && v.publicWebhookHost() && isHostedGitHub(v.GitHub.BaseURL) {
		return "https://" + v.Exposure.Webhooks.Host + githubWebhookPath
	}
	return app + githubWebhookPath
}

// gitlabWebhookURL is the GitLab webhook URL of the token path: on the
// webhook host when GitLab.com sends the events and the values have a public
// webhook ingress, else on the API origin.
func (v *chartValues) gitlabWebhookURL(api string) string {
	if v.publicWebhookHost() && isGitLabCom(v.Advanced.SCM.GitLab.BaseURL) {
		return "https://" + v.Exposure.Webhooks.Host + gitlabWebhookPath
	}
	return api + "/core/gitlab/webhook"
}

// gitlabWebhookPath is the route of GitLab webhooks.
const gitlabWebhookPath = "/api/core/gitlab/webhook"

// gitlabCom is the base URL of GitLab.com.
const gitlabCom = "https://gitlab.com"

// connectionSettings lists what the operator registers at the source control
// system and at the identity provider: the webhook URL and the callback or
// redirect URLs. Setup prints them before the install, so that the GitHub
// App or the OAuth application can have them from the start.
func connectionSettings(values *chartValues) []string {
	app := values.appURL()
	if app == "" {
		return nil
	}
	api := firstNonEmpty(values.facts.PublicURL["api"], app+"/api")
	var lines []string
	if values.GitHub.Enabled {
		webhook := "GitHub App webhook URL: " + values.githubWebhookURL(app) + " (its secret is key webhook-secret of Secret " + values.GitHub.ExistingSecret + ")"
		if values.Webhooks == "relay" {
			webhook = "GitHub App: " + relayWebhookSetting(values.githubWebhookURL(app)) + ", secret: key webhook-secret of Secret " + values.GitHub.ExistingSecret
		}
		lines = append(lines, webhook)
	}
	if values.Advanced.SCM.GitLab.Enabled && values.Webhooks == "direct" && values.Advanced.SCM.GitLab.ExistingSecret != "" {
		lines = append(lines, "GitLab webhook URL (token path): "+values.gitlabWebhookURL(api))
	}
	return append(lines, redirectStep(values, api))
}

func printNextSteps(k *kube, values *chartValues) {
	app := values.appURL()
	api := firstNonEmpty(values.facts.PublicURL["api"], app+"/api")
	lines := []string{
		"",
		"First run:",
		"  1. " + redirectStep(values, api),
	}
	webhook := "  2. GitHub App: set the webhook URL to " + values.githubWebhookURL(app) + " with the webhook-secret of " + values.GitHub.ExistingSecret + ","
	if values.Webhooks == "relay" {
		webhook = "  2. GitHub App: " + relayWebhookSetting(values.githubWebhookURL(app)) + ", with the webhook-secret of " + values.GitHub.ExistingSecret + ";"
	}
	if values.GitHub.Enabled {
		lines = append(lines, webhook, "     then install the App on "+strings.Join(githubOwners(values), ", ")+".")
	}
	if values.Advanced.SCM.GitLab.Enabled {
		step := "  2. GitLab: authorize the connector as a group owner and enroll a repository for code scanning."
		if values.Webhooks == "direct" && values.Advanced.SCM.GitLab.ExistingSecret != "" {
			step = "  2. GitLab: for the token path, add a project or group webhook at " + values.gitlabWebhookURL(api) + " and test a delivery. Enroll a repository for code scanning."
		}
		if values.Webhooks == "relay" {
			step = "  2. GitLab: authorize the connector as a group owner for relay polling and enroll a repository for code scanning."
		}
		lines = append(lines, step)
	}
	lines = append(lines,
		"  3. Sign in at "+app+" as "+firstNonEmpty(values.Admin.Email, "a user of an admin role mapping")+" and finish onboarding.",
		"  4. Run nullify selfhosted test, then open a pull request on a connected repository to see the first scan and review.",
		"",
		"Optional:",
	)
	for _, step := range optionalSteps(values) {
		lines = append(lines, "  - "+step)
	}
	_, _ = fmt.Fprintln(k.stdout, strings.Join(lines, "\n"))
}

// githubOwners names the GitHub organizations of the install.
func githubOwners(values *chartValues) []string {
	var owners []string
	for _, tenant := range values.tenants() {
		if tenant.provider == "GitHub" {
			owners = append(owners, tenant.name)
		}
	}
	return owners
}

// optionalSteps are the commands that connect the optional integrations of
// the release, and the sign-in through an identity provider when people
// sign in through Dex.
func optionalSteps(values *chartValues) []string {
	names := "slack linear teams jira"
	if values.Advanced.SCM.GitLab.Enabled {
		names += " gitlab"
	}
	steps := []string{"Connect integrations: nullify selfhosted integrations setup, with one or more of " + names + ", does several in one run. nullify selfhosted integrations list shows what each one needs."}
	if values.Identity.Mode != "oidc" {
		steps = append(steps, "Sign people in through your identity provider instead of Dex: nullify selfhosted integrations setup <entra|okta|google|keycloak|oidc>.")
	}
	return steps
}

// githubAppStep says what the GitHub App needs from the install: the webhook
// URL, and the Dex callback URL when people sign in
// with GitHub through Dex. It returns "" when the App needs neither.
func githubAppStep(values *chartValues) string {
	needs := "the webhook URL"
	if values.Identity.Mode == "dex" {
		needs += " and the callback URL of Dex"
	}
	return "Make sure that the GitHub App has " + needs + " of this install: nullify selfhosted bootstrap prints them."
}

// redirectStep names the redirect URIs to register at the identity provider.
// With Dex, the upstream provider of each connector (the GitHub App with the
// GitHub connector) sends people back to Dex, not to the API: the chart
// registers the API callbacks in Dex itself.
func redirectStep(values *chartValues, api string) string {
	if values.Identity.Mode != "dex" {
		return "Identity provider: register the redirect URIs " + api + "/auth/oidc/callback and " + api + "/auth/cli/callback."
	}
	dex := firstNonEmpty(values.facts.PublicURL["dex"], "https://dex."+values.Domain)
	return "Sign-in through Dex: register the callback URL " + dex + "/dex/callback at the identity provider of each connector " +
		"(with the GitHub connector, in the callback URLs of the GitHub App)."
}

// smokeTest checks a real install from inside the cluster: the release and
// its workloads are ready, the migrations of the installed chart are done,
// and the chart's health test passes.
func smokeTest(ctx context.Context, k *kube, timeout string) error {
	r := &report{out: k.stdout}
	if checkRelease(ctx, k, r) {
		values, err := installedRelease(ctx, k)
		if err != nil {
			return err
		}
		checkRolledOut(ctx, k, values.managedPullRegistry(), r)
		checkMigrations(ctx, k, values.facts.MigrationKey, r)
	}
	if err := r.result(); err != nil {
		return err
	}
	if err := runHelmTest(ctx, k, timeout); err != nil {
		return fmt.Errorf("%w: %w: %w", ErrChecksFailed, errHelmTest, err)
	}
	return nil
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

// isTestInstall reports whether the installed release is the chart's test
// profile, which runs with the mocks of the chart.
func isTestInstall(ctx context.Context, k *kube) (bool, error) {
	values, _, err := installedValues(ctx, k)
	if err != nil {
		return false, err
	}
	return values.Advanced.Install.TestInstall && values.Advanced.Mocks.Enabled, nil
}

// runHelmTest runs the helm tests of the release. When a test fails, it
// prints the logs of the retained test Pods.
func runHelmTest(ctx context.Context, k *kube, timeout string) error {
	err := k.helmStream(ctx, "test", k.release, "--timeout", timeout)
	if err == nil || ctx.Err() != nil {
		return err
	}

	logCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	selector := ownedSelector(k.release) + ",app.kubernetes.io/component=test"
	logs, logErr := k.kubectlIn(logCtx, "logs", "--selector", selector, "--all-containers", "--prefix", "--tail=100", "--limit-bytes=65536", "--ignore-errors")
	if len(logs) > 0 {
		_, _ = fmt.Fprintln(k.stderr, "nullify selfhosted: retained Helm test Pod logs")
		_, _ = k.stderr.Write(redactBundleOutput(logs))
	}
	if logErr != nil || len(logs) == 0 {
		_, _ = fmt.Fprintln(k.stderr, "nullify selfhosted: could not read all Helm test logs. Check for retained test Pods and permission to read their logs.")
	}
	return err
}
