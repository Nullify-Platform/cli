package operator

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// githubAppAnswers runs when setup comes to the GitHub App questions. It
// takes the App of the GitHub App Secret in the cluster (from github create or
// an earlier setup), offers to create the App on a terminal, creates it with
// --apply, and reads from GitHub what the App id and key do not say: the
// slug, the client id, the owner and the installation.
func (r *setupRun) githubAppAnswers(ctx context.Context) error {
	a := r.a
	if !a.githubApp() {
		return nil
	}
	if a.githubAppID == "" || (*a.secretInput("github-private-key") == "" && a.knownSecrets["github-private-key"] == "") {
		if err := r.githubAppFromCluster(ctx); err != nil {
			return err
		}
	}
	if a.githubAppID == "" && !a.githubCreate && r.p != nil {
		_, _ = fmt.Fprintf(r.p.out, "No GitHub App id is given. Setup can create the private GitHub App now: it opens GitHub in your browser, "+
			"you confirm the App there, and setup reads its ids and keys. Answer no to give the ids of an App that exists.\n")
		answer, err := r.p.askValid(question{flag: "github-create", prompt: "Create the private GitHub App", choices: []string{"yes", "no"}, fallback: "yes"})
		if err != nil {
			return err
		}
		a.githubCreate = answer == "yes"
		if !a.githubCreate {
			if err := r.askGitHubApp(); err != nil {
				return err
			}
		}
	}
	if a.githubCreatePlanned() {
		org, named := githubAppOwner(a.githubOrg, a.dexGitHubOrg)
		if !named && r.p == nil {
			r.say("NOTE: %v", errGitHubOwner)
		}
		appName, err := githubAppName(a.githubAppName, org, a.domain, "")
		if err != nil {
			return err
		}
		if !r.apply {
			if a.githubAppName == "" && (!named || org == "" && a.domain == "") {
				appName = "(its name comes from the owner)"
			}
			r.say("GitHub App: setup --apply creates the private GitHub App %s in your browser (the manifest flow of nullify selfhosted github create) and keeps its keys in Secret %s. --github-app-name gives it another name.", appName, githubAppSecret)
			return nil
		}
		if err := admitSource(r.lic.claims.SCMProviders(), "GitHub"); err != nil {
			return fmt.Errorf("%w. Nothing changed", err)
		}
		if err := r.createGitHubApp(ctx); err != nil {
			return err
		}
	}
	return r.completeGitHubApp(ctx)
}

// askGitHubApp asks for the id and the private key of an App that exists.
// Setup reads its other ids from GitHub with them.
func (r *setupRun) askGitHubApp() error {
	_, _ = fmt.Fprintf(r.p.out, "%s.\n", r.a.githubAppSteps())
	for _, q := range []question{
		{field: &r.a.githubAppID, flag: "github-app-id", prompt: "GitHub App id"},
		{field: r.a.secretInput("github-private-key"), flag: "github-private-key", prompt: "GitHub App private key PEM file"},
	} {
		if *q.field != "" || r.a.knownSecrets[q.flag] != "" {
			continue
		}
		answer, err := r.p.askValid(q)
		if err != nil {
			return err
		}
		*q.field = answer
	}
	return nil
}

// githubPersonal is the value of --github-org that makes the App on the
// personal account of the person who confirms it. GitHub logins cannot hold
// "@", so no organization has this name.
const githubPersonal = "@me"

// errGitHubOwner stops a setup without a terminal that would create the App
// without a named owner.
var errGitHubOwner = fmt.Errorf("%w: setup creates the GitHub App, and no owner is named: give --github-org <organization> (or --dex-github-org), "+
	"or --github-org %s to make it on your personal account. Nothing changed", ErrInvalidOption, githubPersonal)

// githubAppOwner returns the organization of the App that setup creates, ""
// for the personal account, and whether a flag names the owner: --github-org,
// else --dex-github-org.
func githubAppOwner(flag, dexOrg string) (string, bool) {
	switch {
	case flag == githubPersonal:
		return "", true
	case flag != "":
		return flag, true
	case dexOrg != "":
		return dexOrg, true
	}
	return "", false
}

// githubAppFromCluster takes the App of the GitHub App Secret of the release
// namespace when it names its App id (github create writes it): the ids, and
// the keys as known secrets. A Secret of another App than --github-app-id is
// not used.
func (r *setupRun) githubAppFromCluster(ctx context.Context) error {
	_, data, found, err := readSecret(ctx, r.k, githubAppSecret)
	if err != nil || !found {
		return err
	}
	appID := strings.TrimSpace(string(data["app-id"]))
	if appID == "" || len(data["private-key"]) == 0 {
		return nil
	}
	if r.a.githubAppID != "" && r.a.githubAppID != appID {
		r.say("NOTE: Secret %s holds GitHub App %s, not App %s of --github-app-id. Setup keeps the Secret as it is: delete it, or give the App of the Secret.", githubAppSecret, appID, r.a.githubAppID)
		return nil
	}
	githubAnswersFromSecret(r.a, data)
	r.say("GitHub App: Secret %s in namespace %s holds App %s (id %s); setup uses it.", githubAppSecret, r.k.namespace, firstNonEmpty(r.a.githubAppSlug, "?"), appID)
	return nil
}

// githubAnswersFromSecret fills the empty App answers and the known secrets
// from the keys of a GitHub App Secret that github create wrote.
func githubAnswersFromSecret(a *answers, data map[string][]byte) {
	for field, key := range map[*string]string{
		&a.githubAppID: "app-id", &a.githubAppSlug: "app-slug", &a.githubClientID: "client-id",
		&a.githubOwnerID: "owner-id", &a.githubOwnerType: "owner-type",
	} {
		if *field == "" {
			*field = strings.TrimSpace(string(data[key]))
		}
	}
	if a.knownSecrets == nil {
		a.knownSecrets = map[string]string{}
	}
	for flag, key := range map[string]string{"github-private-key": "private-key", "github-webhook-secret": "webhook-secret", "github-client-secret": "client-secret"} {
		if value := string(data[key]); value != "" && *a.secretInput(flag) == "" {
			a.knownSecrets[flag] = value
		}
	}
}

// createGitHubApp creates the private GitHub App through the manifest flow,
// keeps its keys in the GitHub App Secret at once, so that a setup that
// stops later uses the same App when it runs again, and waits for the
// installation on the owner.
func (r *setupRun) createGitHubApp(ctx context.Context) error {
	a := r.a
	org, named := githubAppOwner(a.githubOrg, a.dexGitHubOrg)
	switch {
	case named:
	case r.p != nil:
		answer, err := r.p.askValid(question{flag: "github-org", prompt: "GitHub organization that owns the App (empty: your personal account)", optional: true})
		if err != nil {
			return err
		}
		org = answer
	default:
		return errGitHubOwner
	}
	r.say("GitHub App: setup creates it on %s.", firstNonEmpty(org, "your personal account"))
	if a.saasWebhooks() && a.webhookHost == "" {
		host := question{field: &a.webhookHost, flag: "webhook-host", prompt: "Public DNS name of the webhook ingress, the only address on the internet", fallback: webhookHostDefault(a.domain)}
		if r.p != nil {
			answer, err := r.p.askValid(host)
			if err != nil {
				return err
			}
			a.webhookHost = answer
		}
		a.webhookHost = firstNonEmpty(a.webhookHost, host.fallback)
	}
	webhookHost := ""
	if a.exposureValues() != nil {
		webhookHost = a.webhookHost
	}
	cfg, err := resolveGitHubCreateConfig(&githubCreateOptions{
		org: org, name: a.githubAppName, githubBaseURL: a.githubBaseURL, domain: a.domain, webhookHost: webhookHost,
		webhooks: firstNonEmpty(a.webhooks, "direct"), identityMode: firstNonEmpty(a.identityMode, "dex"), secretName: githubAppSecret,
	}, nil)
	if err != nil {
		return err
	}
	client, err := r.githubClient()
	if err != nil {
		return err
	}

	handoff := githubHandoff{codeFlag: "--github-code", nameFlag: "--github-app-name", listen: "127.0.0.1:0", code: a.githubCode, pageFile: "nullify-github-app.html", wait: browserWait(0, r.cmd.InOrStdin())}
	conv, err := registerGitHubApp(ctx, r.cmd, client, cfg, handoff)
	if errors.Is(err, ErrPersonNeeded) {
		return err
	}
	if err != nil {
		return fmt.Errorf("create the GitHub App: %w. Nothing else changed; run setup again, or create the App with nullify selfhosted github create", err)
	}
	if err := ensureNamespace(ctx, r.k); err != nil {
		return err
	}
	if err := upsertSecret(ctx, r.k, githubAppSecret, githubAppSecretData(conv), true, false); err != nil {
		return fmt.Errorf("GitHub App %s (id %d) is created, but %w. Write its keys with nullify selfhosted github create, or delete the App in its settings and run setup again", conv.Slug, conv.ID, err)
	}
	if err := setGitHubWebhook(ctx, client, cfg.baseURL, conv, cfg.webhookOrigin()+githubWebhookPath); err != nil {
		r.say("%s", webhookNotSet(conv.Slug, err))
	}
	r.say("GitHub App: created the private App %s (id %d) of %s; its keys are in Secret %s.", conv.Slug, conv.ID, conv.Owner.Login, githubAppSecret)
	githubAnswersFromSecret(a, githubAppSecretData(conv))

	installURL := cfg.baseURL + "/apps/" + url.PathEscape(conv.Slug) + "/installations/new"
	_, _ = fmt.Fprintf(r.cmd.ErrOrStderr(), "Install the GitHub App on %s and choose its repositories: %s\n%s\nWaiting for the installation (up to %s)...\n", conv.Owner.Login, installURL, githubInstallNote, handoff.wait)
	id, err := waitForGitHubInstallation(ctx, client, cfg.baseURL, conv, handoff.wait)
	if err != nil {
		return err
	}
	a.githubInstallationID = strconv.FormatInt(id, 10)
	return nil
}

// githubClient is the HTTP client of the GitHub API, with --scm-ca-file on
// GitHub Enterprise Server.
func (r *setupRun) githubClient() (*http.Client, error) {
	return (&setupCheck{a: r.a}).githubClient()
}

// completeGitHubApp reads from GitHub, as the App, what the App id and the
// key do not give: the slug, the client id, the owner and the installation.
// An answer that a flag gives stays, and the github app check compares it
// with GitHub. With no installation, or several, it names them and leaves
// the question to the operator.
func (r *setupRun) completeGitHubApp(ctx context.Context) error {
	a := r.a
	if a.githubAppID == "" || (a.githubAppSlug != "" && a.githubClientID != "" && a.githubOwnerID != "" && a.githubOwnerType != "" && a.githubInstallationID != "") {
		return nil
	}
	raw, err := a.githubPrivateKey()
	if err != nil {
		r.say("NOTE: setup cannot read --github-private-key (%v), so it asks for the ids that the flags do not give; the GitHub App check reports the key.", err)
		return nil
	}
	if raw == "" {
		return nil
	}
	key, err := parseGitHubAppKey([]byte(raw))
	if err != nil {
		return fmt.Errorf("%w: --github-private-key: %w", ErrInvalidOption, err)
	}
	token, err := githubAppJWT(key, a.githubAppID, r.s.now())
	if err != nil {
		return err
	}
	client, err := r.githubClient()
	if err != nil {
		return err
	}
	api := githubAPIURL(a.githubBaseURL)

	var app githubApp
	status, err := githubGet(ctx, client, api+"/app", token, &app)
	if err != nil || status != http.StatusOK {
		r.say("NOTE: setup cannot read GitHub App %s from %s (%s), so it asks for the ids that the flags do not give.", a.githubAppID, api, githubReadProblem(status, err))
		return nil
	}
	var installations []githubInstallation
	status, err = githubGet(ctx, client, api+"/app/installations?per_page=100", token, &installations)
	if err != nil || status != http.StatusOK {
		r.say("NOTE: setup cannot list the installations of GitHub App %s (%s), so it asks for the installation id.", a.githubAppID, githubReadProblem(status, err))
		installations = nil
	}

	found, candidates := completeGitHubAnswers(a, app, installations)
	if len(found) > 0 {
		r.say("GitHub App %s, read from GitHub as the App: %s.", a.githubAppID, strings.Join(found, ", "))
	}
	if a.githubInstallationID != "" {
		return nil
	}
	installURL := firstNonEmpty(a.githubBaseURL, githubCom) + "/apps/" + url.PathEscape(a.githubAppSlug) + "/installations/new"
	if len(candidates) == 0 {
		r.say("GitHub App %s has no installation that setup can use. Install it on the organization at %s, then give its id (--github-installation-id) or run setup again.", a.githubAppSlug, installURL)
		return nil
	}
	var owners []string
	for _, inst := range candidates {
		owners = append(owners, fmt.Sprintf("%s (%s, owner id %d, installation %d)", inst.Account.Login, inst.Account.Type, inst.Account.ID, inst.ID))
	}
	if r.p == nil {
		r.say("GitHub App %s is installed on more than one owner: %s. Choose the tenant with --github-owner-id or --github-installation-id.", a.githubAppSlug, strings.Join(owners, "; "))
		return nil
	}
	logins := make([]string, len(candidates))
	for i, inst := range candidates {
		logins[i] = inst.Account.Login
	}
	_, _ = fmt.Fprintf(r.p.out, "GitHub App %s is installed on: %s.\n", a.githubAppSlug, strings.Join(owners, "; "))
	answer, err := r.p.askValid(question{flag: "github-owner", prompt: "Owner that is the tenant of this install", choices: logins})
	if err != nil {
		return err
	}
	for _, inst := range candidates {
		if inst.Account.Login == answer {
			setInstallation(a, inst)
		}
	}
	return nil
}

// completeGitHubAnswers fills the empty App answers from the App and its
// installations as GitHub gives them, and returns what it filled. The
// installation is the one of --github-installation-id, else the one on the
// owner of --github-owner-id, else the only one. With no match it returns
// the installations that the operator chooses from.
func completeGitHubAnswers(a *answers, app githubApp, installations []githubInstallation) ([]string, []githubInstallation) {
	var found []string
	if a.githubAppSlug == "" && app.Slug != "" {
		a.githubAppSlug = app.Slug
		found = append(found, "slug "+app.Slug)
	}
	if a.githubClientID == "" && app.ClientID != "" {
		a.githubClientID = app.ClientID
		found = append(found, "client id "+app.ClientID)
	}

	var candidates []githubInstallation
	for _, inst := range installations {
		switch {
		case inst.SuspendedAt != nil:
		case a.githubInstallationID != "" && strconv.FormatInt(inst.ID, 10) != a.githubInstallationID:
		case a.githubInstallationID == "" && a.githubOwnerID != "" && strconv.FormatInt(inst.Account.ID, 10) != a.githubOwnerID:
		default:
			candidates = append(candidates, inst)
		}
	}
	if len(candidates) != 1 {
		if a.githubInstallationID != "" {
			return found, nil
		}
		return found, candidates
	}
	before := *a
	setInstallation(a, candidates[0])
	if before.githubOwnerID == "" {
		found = append(found, fmt.Sprintf("owner %s (id %s)", candidates[0].Account.Login, a.githubOwnerID))
	}
	if before.githubOwnerType == "" {
		found = append(found, "owner type "+a.githubOwnerType)
	}
	if before.githubInstallationID == "" {
		found = append(found, "installation "+a.githubInstallationID)
	}
	return found, nil
}

// setInstallation fills the empty owner and installation answers from an
// installation of the App.
func setInstallation(a *answers, inst githubInstallation) {
	a.githubOwnerID = firstNonEmpty(a.githubOwnerID, strconv.FormatInt(inst.Account.ID, 10))
	a.githubOwnerType = firstNonEmpty(a.githubOwnerType, inst.Account.Type)
	a.githubInstallationID = firstNonEmpty(a.githubInstallationID, strconv.FormatInt(inst.ID, 10))
}

// githubReadProblem says why a GitHub API read failed.
func githubReadProblem(status int, err error) string {
	switch {
	case err != nil:
		return err.Error()
	case status == http.StatusUnauthorized:
		return "GitHub refuses the key for this App id"
	}
	return fmt.Sprintf("HTTP %d", status)
}
