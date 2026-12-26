package operator

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"time"

	"github.com/spf13/cobra"
)

// GitHubRepairSummary is the result of github repair. It holds no secret.
type GitHubRepairSummary struct {
	Apply          bool     `json:"apply"`
	AppID          string   `json:"appId"`
	AppSlug        string   `json:"appSlug"`
	WebhookURL     string   `json:"webhookURL"`
	WantWebhookURL string   `json:"wantWebhookURL"`
	RotateSecret   bool     `json:"rotateWebhookSecret"`
	Changes        []string `json:"changes"`
	// Person are the steps that GitHub lets only a person do.
	Person []string `json:"person,omitempty"`
}

func githubRepairCommand(s *settings) *cobra.Command {
	var apply, rotate bool
	var scmCAFile string
	cmd := &cobra.Command{
		Use:   "repair",
		Short: "Set the webhook of the GitHub App to the address of this release, and rotate its webhook secret",
		Long: "repair compares the webhook of the GitHub App with the release and sets the URL, the content type JSON, TLS\n" +
			"verification and the webhook secret of the Secret. GitHub has no API for the permissions, the events, the private\n" +
			"key and the client secret of an App: repair names the page where a person changes them. Without --apply it\n" +
			"prints what it would change.\n\n" +
			"An App sends its events to one address only: repair of an App that another install uses takes the events from it.",
		Example: "  nullify selfhosted github repair\n" +
			"  nullify selfhosted github repair --apply\n" +
			"  nullify selfhosted github repair --rotate-webhook-secret --apply",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := interruptible(cmd.Context())
			defer stop()
			return runGitHubRepair(ctx, cmd, s, apply, rotate, scmCAFile)
		},
	}
	f := cmd.Flags()
	f.BoolVar(&apply, "apply", false, "change the App (default: print the preview only)")
	f.BoolVar(&rotate, "rotate-webhook-secret", false, "make a new webhook secret, give it to the App and the Secret, and restart the Deployments")
	f.StringVar(&scmCAFile, "scm-ca-file", "", "extra PEM CA bundle for GitHub Enterprise Server")
	return cmd
}

func runGitHubRepair(ctx context.Context, cmd *cobra.Command, s *settings, apply, rotate bool, scmCAFile string) error {
	k, err := s.installedRelease(cmd)
	if err != nil {
		return err
	}
	if apply && rotate {
		return repairUnderLease(ctx, k, operationGitHubRepair, func(ctx context.Context) error {
			return repairGitHubApp(ctx, cmd, s, k, apply, rotate, scmCAFile)
		})
	}
	return repairGitHubApp(ctx, cmd, s, k, apply, rotate, scmCAFile)
}

// repairGitHubApp compares the App with the release, and with apply changes it.
// With rotate, the caller holds the maintenance Lease.
func repairGitHubApp(ctx context.Context, cmd *cobra.Command, s *settings, k *kube, apply, rotate bool, scmCAFile string) error {
	e, err := readIntegrationEnv(ctx, k)
	if err != nil {
		return err
	}
	if !e.values.GitHub.Enabled {
		return fmt.Errorf("%w: github.enabled is false on release %s. Nothing changed", ErrInvalidOption, k.release)
	}
	secretName := githubAppSecretName(k, e.values)
	current, data, found, err := readSecret(ctx, k, secretName)
	if err != nil {
		return err
	}
	key, keyErr := parseGitHubAppKey(data["private-key"])
	appID := firstNonEmpty(strings.TrimSpace(string(e.values.GitHub.AppID)), strings.TrimSpace(string(data["app-id"])))
	webhookSecret := strings.TrimSpace(string(data["webhook-secret"]))
	if !found || keyErr != nil || appID == "" || (webhookSecret == "" && !rotate) {
		return fmt.Errorf("%w: Secret %s needs a private-key and a webhook-secret of the App. Run nullify selfhosted github create --apply", ErrSecretIncomplete, secretName)
	}

	client, err := githubHTTPClient(ctx, k, e.values, scmCAFile)
	if err != nil {
		return err
	}
	baseURL := strings.TrimSuffix(firstNonEmpty(e.values.GitHub.BaseURL, githubCom), "/")
	api := githubAPIURL(baseURL)
	token, err := githubAppJWT(key, appID, time.Now())
	if err != nil {
		return err
	}
	var app githubApp
	if status, err := githubGet(ctx, client, api+"/app", token, &app); err != nil || status != http.StatusOK {
		return fmt.Errorf("read GitHub App %s: %s. Nothing changed", appID, githubReadProblem(status, err))
	}
	var hook githubHookConfig
	if status, err := githubGet(ctx, client, api+"/app/hook/config", token, &hook); err != nil || (status != http.StatusOK && status != http.StatusNotFound) {
		return fmt.Errorf("read the webhook of GitHub App %s: %s. Nothing changed", appID, githubReadProblem(status, err))
	}

	_, _, usesDex := dexGitHubConnectorSecret(e.values, !strings.EqualFold(baseURL, githubCom))
	summary := GitHubRepairSummary{Apply: apply, AppID: appID, AppSlug: app.Slug, WebhookURL: hook.URL, WantWebhookURL: expectedGitHubWebhookURL(e.values), RotateSecret: rotate}
	summary.Changes = webhookChanges(hook, summary.WantWebhookURL, secretName, rotate)
	summary.Person = githubPersonSteps(app, requiredGitHubPermissions(usesDex), githubAppSettingsURL(baseURL, app.Owner.Login, app.Owner.Type, app.Slug))

	if rotate {
		if err := refuseManagedSecret(current, k.release, secretName, []string{"webhook-secret"}); err != nil {
			return fmt.Errorf("%w. Nothing changed", err)
		}
	}
	if apply && len(summary.Changes) > 0 {
		if rotate {
			if err := refuseLostKeys(ctx, k, e.values); err != nil {
				return err
			}
			if webhookSecret, err = newWebhookSecret(); err != nil {
				return err
			}
			if err := patchSecret(ctx, k, secretName, map[string][]byte{"webhook-secret": []byte(webhookSecret)}); err != nil {
				return err
			}
		}
		if err := patchGitHubWebhook(ctx, client, api, token, summary.WantWebhookURL, webhookSecret); err != nil {
			if rotate && errors.Is(err, errAnswerLost) {
				return fmt.Errorf("%w. GitHub can have the new webhook secret, and Secret %s has it. Run nullify selfhosted github repair --rotate-webhook-secret --apply%s again: it makes one that both have", err, secretName, s.targetFlags())
			}
			if rotate {
				if back := patchSecret(context.WithoutCancel(ctx), k, secretName, map[string][]byte{"webhook-secret": data["webhook-secret"]}); back != nil {
					return fmt.Errorf("%w. Secret %s keeps a webhook-secret that the App does not have (%w): run nullify selfhosted github repair --rotate-webhook-secret --apply", err, secretName, back)
				}
			}
			return fmt.Errorf("%w. Secret %s is as before", err, secretName)
		}
	}
	if err := emit(cmd, summary, func(w io.Writer) error {
		printGitHubRepair(w, summary)
		return nil
	}); err != nil {
		return err
	}
	if apply && rotate {
		return restartDeployments(ctx, k, cmd.ErrOrStderr(), s.timeoutValue())
	}
	return nil
}

// webhookChanges says what repair changes on the webhook of the App. GitHub
// never shows the secret, so repair sets it with every other change.
func webhookChanges(hook githubHookConfig, wantURL, secretName string, rotate bool) []string {
	var changes []string
	if !strings.EqualFold(strings.TrimRight(hook.URL, "/"), wantURL) {
		changes = append(changes, fmt.Sprintf("webhook URL: %s -> %s", firstNonEmpty(hook.URL, "(none)"), wantURL))
	}
	if !strings.EqualFold(hook.ContentType, "json") {
		changes = append(changes, fmt.Sprintf("content type: %s -> json", firstNonEmpty(hook.ContentType, "(none)")))
	}
	if hook.InsecureSSL == "1" {
		changes = append(changes, "TLS verification: off -> on")
	}
	switch {
	case rotate:
		changes = append(changes, "webhook secret: a new one (not shown), in the App and in Secret "+secretName+"; then the Deployments restart")
	case hook.Secret == "" || len(changes) > 0:
		changes = append(changes, "webhook secret: the one of Secret "+secretName)
	}
	return changes
}

// githubPersonSteps are the repairs that GitHub gives no API for.
func githubPersonSteps(app githubApp, required map[string]string, settingsURL string) []string {
	var steps []string
	if missing := missingPermissionsFor(app.Permissions, required); len(missing) > 0 {
		steps = append(steps, "Grant "+strings.Join(missing, ", ")+" at "+settingsURL+"/permissions, then accept them in the installation.")
	}
	if missing := missingEvents(app.Events); len(missing) > 0 {
		steps = append(steps, "Subscribe to "+strings.Join(missing, ", ")+" at "+settingsURL+"/permissions.")
	}
	return steps
}

// githubAppSettingsURL is the settings page of the App.
func githubAppSettingsURL(baseURL, ownerLogin, ownerType, slug string) string {
	if ownerType == "Organization" && ownerLogin != "" {
		return baseURL + "/organizations/" + ownerLogin + "/settings/apps/" + slug
	}
	return baseURL + "/settings/apps/" + slug
}

func printGitHubRepair(w io.Writer, summary GitHubRepairSummary) {
	_, _ = fmt.Fprintf(w, "GitHub App %s (%s)\n", summary.AppSlug, summary.AppID)
	switch {
	case len(summary.Changes) == 0:
		_, _ = fmt.Fprintf(w, "The webhook is right: %s. GitHub does not show whether its secret is the one of the Secret; nullify selfhosted github verify reads the last deliveries.\n", summary.WebhookURL)
	case summary.Apply:
		_, _ = fmt.Fprintln(w, "Changed:")
	default:
		_, _ = fmt.Fprintln(w, "Preview only: nothing changed. With --apply:")
	}
	for _, change := range summary.Changes {
		_, _ = fmt.Fprintf(w, "  - %s\n", change)
	}
	if len(summary.Person) > 0 {
		_, _ = fmt.Fprintln(w, "A person must do the rest, because GitHub has no API for it:")
		for _, step := range summary.Person {
			_, _ = fmt.Fprintf(w, "  - %s\n", step)
		}
	}
}

func newWebhookSecret() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("make a webhook secret: %w", err)
	}
	return hex.EncodeToString(raw), nil
}

// setGitHubWebhook gives a new App the webhook of the release. GitHub
// records deliveries, which the relay mode reads, only for an App with a
// webhook.
func setGitHubWebhook(ctx context.Context, client *http.Client, baseURL string, conv *githubManifestConversion, webhookURL string) error {
	key, err := parseGitHubAppKey([]byte(conv.PEM))
	if err != nil {
		return err
	}
	token, err := githubAppJWT(key, fmt.Sprint(conv.ID), time.Now())
	if err != nil {
		return err
	}
	return patchGitHubWebhook(ctx, client, githubAPIURL(baseURL), token, webhookURL, conv.WebhookSecret)
}

// errAnswerLost marks a change that GitHub can have made: the request went out,
// and no answer says what became of it.
var errAnswerLost = errors.New("nothing shows whether GitHub made the change")

func patchGitHubWebhook(ctx context.Context, client *http.Client, api, token, webhookURL, secret string) error {
	body, err := json.Marshal(githubHookConfig{URL: webhookURL, ContentType: "json", Secret: secret, InsecureSSL: "0"})
	if err != nil {
		return fmt.Errorf("encode the webhook: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, api+"/app/hook/config", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build the webhook request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")
	var sent atomic.Bool
	req = req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{WroteRequest: func(httptrace.WroteRequestInfo) { sent.Store(true) }}))
	resp, err := withoutRedirects(client).Do(req)
	if err != nil {
		err = fmt.Errorf("set the webhook of the GitHub App: %w", err)
		if sent.Load() {
			err = errors.Join(err, errAnswerLost)
		}
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= http.StatusInternalServerError {
		return fmt.Errorf("%w: GitHub answered PATCH /app/hook/config with HTTP %d: %w", ErrCommand, resp.StatusCode, errAnswerLost)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: GitHub answered PATCH /app/hook/config with HTTP %d", ErrCommand, resp.StatusCode)
	}
	return nil
}
