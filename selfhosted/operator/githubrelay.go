package operator

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// Relay reads the deliveries that GitHub records for the App. GitHub records
// them only while the webhook of the App is active and has a URL, so relay
// needs the same webhook settings as direct mode.

const (
	githubWebhookPlace = "App settings, General, Webhook"
	// githubActiveNote is what the API of GitHub does not show or change.
	githubActiveNote = "the GitHub API does not show whether the webhook is active"
)

// relayWebhookSetting says what the webhook of the GitHub App must have in
// relay mode.
func relayWebhookSetting(hookURL string) string {
	return "webhook active, URL " + hookURL + ", content type application/json (relay: GitHub cannot reach this URL, and that is expected; " +
		"GitHub records events for relay only while the webhook is active with a URL)"
}

// shownURL is a URL of another system without its credentials and query,
// which can hold a secret.
func shownURL(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "a URL that does not parse"
	}
	return parsed.Scheme + "://" + parsed.Host + parsed.Path
}

func sameURL(a, b string) bool {
	return strings.EqualFold(strings.TrimRight(a, "/"), strings.TrimRight(b, "/"))
}

// webhookFault is a fault of the webhook settings of the App.
type webhookFault struct {
	status, detail, fix string
}

// webhookFaults returns what is wrong with the webhook settings of the App
// for a release whose webhook URL is want. status is the answer of
// GET /app/hook/config.
func webhookFaults(hook githubHookConfig, status int, want, secretName string, relay, forwardsDelivered bool) []webhookFault {
	if status == http.StatusNotFound || strings.TrimSpace(hook.URL) == "" {
		detail := "the GitHub App has no webhook URL"
		if relay {
			detail += ", so GitHub records no event and relay gets none"
		}
		return []webhookFault{{statusFail, detail, "turn on the webhook of the App (Active) with the URL " + want + ", content type application/json and the value of key webhook-secret of Secret " + secretName + " as its secret (" + githubWebhookPlace + ")"}}
	}

	var faults []webhookFault
	if strings.TrimSpace(hook.Secret) == "" {
		faults = append(faults, webhookFault{statusFail, "the GitHub App webhook has no secret", "set the Webhook secret of the App to key webhook-secret of Secret " + secretName + " (" + githubWebhookPlace + ")"})
	}
	if want != "" && !sameURL(hook.URL, want) {
		fault := webhookFault{statusFail, fmt.Sprintf("the App sends webhooks to %s, not to %s", shownURL(hook.URL), want), "set the Webhook URL of the App to " + want + " (" + githubWebhookPlace + ")"}
		if relay {
			fault.fix += ", or give this install its own GitHub App"
			fault.detail += ": that server also gets the code events of your organization"
			if forwardsDelivered {
				fault.status = statusWarn
			} else {
				fault.detail += ", and relay of this release loses each event that it accepts"
			}
		}
		faults = append(faults, fault)
	}
	if hook.ContentType != "" && !strings.EqualFold(hook.ContentType, "json") {
		faults = append(faults, webhookFault{statusWarn, fmt.Sprintf("the content type of the webhook is %q", hook.ContentType), "set Content type to application/json (" + githubWebhookPlace + ")"})
	}
	return faults
}

// webhookResult is one row for the faults.
func webhookResult(check string, faults []webhookFault) checkResult {
	result := checkResult{check: check, status: statusWarn}
	var details, fixes []string
	for _, fault := range faults {
		if fault.status == statusFail {
			result.status = statusFail
		}
		details, fixes = append(details, fault.detail), append(fixes, fault.fix)
	}
	result.detail, result.fix = strings.Join(details, "; "), strings.Join(fixes, "; ")
	return result
}

// relayDeliveriesResult says whether GitHub recorded events that relay can
// read. An empty list has two causes that GitHub does not tell apart.
func relayDeliveriesResult(deliveries []githubHookDelivery, created bool) checkResult {
	if len(deliveries) == 0 {
		result := checkResult{check: githubDeliveriesCheck, status: statusFail,
			detail: "GitHub has no recorded delivery for the App. Either the webhook is not active, or the App had no event in the last days: " + githubActiveNote,
			fix:    "check that Active is on (" + githubWebhookPlace + "), push a commit to a repository of the App, wait a few minutes and run nullify selfhosted github verify. If the list is still empty, the webhook is not active"}
		if created {
			result.status = statusWarn
		}
		return result
	}
	latest := deliveries[0]
	return checkResult{check: githubDeliveriesCheck, status: statusPass,
		detail: fmt.Sprintf("relay mode: GitHub recorded the delivery of event %s (HTTP %d), and relay reads it from the GitHub API", firstNonEmpty(latest.Event, "webhook"), latest.StatusCode)}
}

// checkGitHubRelay adds the webhook rows of the GitHub App to the health of a
// release in relay mode, where a wrong setting loses events with no error.
func checkGitHubRelay(ctx context.Context, k *kube, r *report) {
	values, err := installedRelease(ctx, k)
	if err != nil || values.Webhooks != "relay" {
		return
	}
	all := &report{table: true}
	checkGitHubApp(ctx, k, values, all)
	for _, result := range all.results {
		if result.check == githubWebhookCheck || result.check == githubDeliveriesCheck || result.status != statusPass {
			r.add(result)
		}
	}
}
