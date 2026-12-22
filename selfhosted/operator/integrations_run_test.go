package operator

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestChosenIntegrations(t *testing.T) {
	names := []string{"slack", "linear", "entra", "okta"}
	items := map[string]*integrationItem{}
	for _, name := range names {
		items[name] = &integrationItem{spec: integrationSpec{name: name, identity: name == "entra" || name == "okta"}}
	}
	tests := []struct {
		name    string
		args    []string
		want    []string
		wantErr error
	}{
		{name: "each one once, the sign-in provider last", args: []string{"entra", "linear", "slack", "linear"}, want: []string{"slack", "linear", "entra"}},
		{name: "a name that is not an integration", args: []string{"slack", "github"}, wantErr: ErrInvalidOption},
		{name: "two sign-in providers", args: []string{"entra", "okta"}, wantErr: ErrInvalidOption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			chosen, err := chosenIntegrations(tt.args, items, names)

			require.ErrorIs(t, err, tt.wantErr)
			var got []string
			for _, item := range chosen {
				got = append(got, item.spec.name)
			}
			require.Equal(t, tt.want, got)
		})
	}
}

func TestIntegrationFlag(t *testing.T) {
	tests := []struct {
		app, flag string
		prefixed  bool
		want      string
	}{
		{app: "slack", flag: "client-id", prefixed: true, want: "slack-client-id"},
		{app: "slack", flag: slackTokenFlag, prefixed: true, want: "slack-config-token"},
		{app: "jira", flag: "use-forge-cli", prefixed: true, want: "jira-use-forge-cli"},
		{app: "slack", flag: "client-id", want: "client-id"},
	}
	for _, tt := range tests {
		require.Equal(t, tt.want, integrationFlag(tt.app, tt.flag, tt.prefixed))
	}
}

func TestTakeStoredAnswers(t *testing.T) {
	linear, okta := specNamed(integrationSpecs, "linear"), specNamed(ssoSpecs, "okta")
	keys := map[string][]byte{"client-id": []byte("lin-1"), "client-secret": []byte("cs"), "webhook-signing-secret": []byte("ws")}
	oktaKeys := map[string][]byte{"integration": []byte("okta"), "client-id": []byte("okta-1"), "client-secret": []byte("cs")}
	entraKeys := map[string][]byte{"integration": []byte("entra"), "client-id": []byte("app-1"), "client-secret": []byte("cs")}
	tests := []struct {
		name       string
		spec       integrationSpec
		existing   map[string][]byte
		given      string
		rotate     bool
		wantClient string
		wantStored string
		wantKnown  map[string]string
	}{
		{name: "an earlier run", spec: linear, existing: keys, wantClient: "lin-1", wantStored: "lin-1", wantKnown: map[string]string{"client-secret": "cs", "webhook-signing-secret": "ws"}},
		{name: "another client id does not get the secrets", spec: linear, existing: keys, given: "lin-2", wantClient: "lin-2", wantStored: "lin-1"},
		{name: "--rotate asks for new secrets of the same app", spec: linear, existing: keys, rotate: true, wantClient: "lin-1", wantStored: "lin-1", wantKnown: map[string]string{}},
		{name: "the sign-in provider of an earlier run", spec: okta, existing: oktaKeys, wantClient: "okta-1", wantStored: "okta-1", wantKnown: map[string]string{"client-secret": "cs"}},
		{name: "the keys of another sign-in provider", spec: okta, existing: entraKeys},
		{name: "a Secret that does not name its provider", spec: okta, existing: keys, wantStored: "lin-1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := &integrationOptions{app: tt.spec.name, existing: tt.existing, integrationRun: integrationRun{rotate: tt.rotate}}
			*o.answer("client-id") = tt.given

			takeStoredAnswers(tt.spec, testIntegrationEnv("oidc"), o)

			require.Equal(t, tt.wantClient, *o.answer("client-id"))
			require.Equal(t, tt.wantStored, o.clientID)
			require.Equal(t, tt.wantKnown, o.known)
		})
	}
}

func TestJoinStopped(t *testing.T) {
	slack := &personNeeded{text: "Slack: open the page", flags: "--slack-client-id <client-id>"}
	teams := &personNeeded{text: "Teams: sign in"}
	tests := []struct {
		name      string
		stopped   []error
		wantErr   error
		wantText  string
		wantFlags string
	}{
		{name: "nothing stopped", wantText: "<nil>"},
		{name: "people are needed twice", stopped: []error{slack, teams}, wantErr: ErrPersonNeeded, wantText: "Slack: open the page\nTeams: sign in", wantFlags: "--slack-client-id <client-id>"},
		{name: "a failure is a failure, also beside a person", stopped: []error{fmt.Errorf("gitlab: %w", ErrInvalidOption), teams}, wantErr: ErrInvalidOption, wantText: "Teams: sign in"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := joinStopped(tt.stopped)

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, fmt.Sprint(err), tt.wantText)
			person, _ := err.(*personNeeded)
			require.Equal(t, tt.wantFlags, fmt.Sprint(append(flagsOf(person), "")[0]))
		})
	}
}

func flagsOf(person *personNeeded) []string {
	if person == nil {
		return nil
	}
	return []string{person.flags}
}

// secretsKubectl sends the calls for the Secrets of the integrations to the
// stateful fake, and answers the others as fakeTool does.
const secretsKubectl = `#!/usr/bin/env bash
case "$*" in
*"get secret nullify-slack "*|*"get secret nullify-linear "*|*"get secret nullify-gitlab"*|*"patch secret"*|*"create -f -"*) exec "$SECRETS_KUBECTL" "$@" ;;
esac
`

func TestIntegrationsSetup(t *testing.T) {
	t.Setenv("TEST_SLACK_TOKEN", "xoxe-config-token")
	t.Setenv("TEST_LINEAR_SECRET", "linear-secret")
	t.Setenv("TEST_LINEAR_SIGNING", "linear-signing")
	const (
		before = `{"domain":"nullify.example.com","exposure":{"webhooks":{"host":"hooks.example.com"}}`
		slack  = `"slack":{"clientId":"1.2","existingSecret":"nullify-slack","scopes":"chat:write"}`
		linear = `"linear":{"clientId":"lin-1","existingSecret":"nullify-linear"}`
	)
	slackArgs := []string{"slack", "--slack-config-token", "env:TEST_SLACK_TOKEN"}
	linearArgs := []string{"linear", "--linear-client-id", "lin-1", "--linear-client-secret", "env:TEST_LINEAR_SECRET", "--linear-webhook-signing-secret", "env:TEST_LINEAR_SIGNING"}
	vendorCalls := []string{"POST slack.com/api/apps.manifest.create", "POST slack.com/api/apps.manifest.update", "POST slack.com/api/oauth.v2.access", "POST hooks.example.com/api/core/slack/webhook",
		"POST api.linear.app/oauth/token", "POST hooks.example.com/api/core/linear/webhook"}
	tests := []struct {
		name         string
		args         []string
		stored       map[string]string
		after        string
		wantUpgrades int
		wantVendor   []string
		wantSlack    map[string]string
		wantOutput   []string
		wantErr      error
	}{
		{name: "a preview registers and writes nothing", args: append(append([]string{}, slackArgs...), linearArgs...),
			wantSlack: map[string]string{}, wantOutput: []string{"advanced.integrations.linear.clientId: lin-1", "advanced.integrations.slack.clientId: <from --slack-client-id>"}},
		{name: "two apps get one upgrade, and the one that needs a person says how to go on", args: append(append(append([]string{"--apply", "gitlab"}, slackArgs...), linearArgs...), "--yes"),
			after: before + `,"advanced":{"integrations":{` + slack + "," + linear + `}}}`, wantUpgrades: 1, wantVendor: vendorCalls,
			wantSlack: map[string]string{"integration": "slack", "app-id": "A1", "client-id": "1.2", "client-secret": "made-secret", "signing-secret": "made-signing"},
			wantErr:   ErrPersonNeeded},
		{name: "a second run reuses the app of the Secret", args: append(append([]string{"--apply"}, slackArgs...), "--yes"),
			stored: map[string]string{"integration": "slack", "app-id": "A1", "client-id": "1.2", "client-secret": "made-secret", "signing-secret": "made-signing"},
			after:  before + `,"advanced":{"integrations":{` + slack + `}}}`, wantUpgrades: 1, wantVendor: vendorCalls[1:4],
			wantSlack: map[string]string{"integration": "slack", "app-id": "A1", "client-id": "1.2", "client-secret": "made-secret", "signing-secret": "made-signing"}},
		{name: "no name and no terminal", wantSlack: map[string]string{}, wantErr: ErrInvalidOption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			stateDir := t.TempDir()
			seedStoredSecret(t, stateDir, "nullify-slack", tt.stored)
			t.Setenv("SECRETS_KUBECTL", filepath.Join(filepath.Dir(fakeToolsStatefulSecrets(t, stateDir)), "kubectl"))
			calls := fakeTools(t, []response{
				{match: "helm*list*", out: installed},
				{match: "helm*get values*", out: before + "}"},
				{match: "helm*get metadata*", out: deployed},
				{match: "helm*status nullify --output json", out: `{"version":3,"info":{"status":"deployed"}}`},
				{match: "helm*--dry-run=client*", out: strings.Replace(plannedExternal, `"chart":{`, `"chart":{"metadata":{"version":"1.2.0"},`, 1)},
				{match: "kubectl*version --output=json*", out: `{"serverVersion":{"gitVersion":"v1.32.2"}}`},
				{match: "kubectl*get secret nullify-generated*", out: generatedSecret(t, secretLabels("nullify"))},
			})
			require.NoError(t, os.WriteFile(filepath.Join(filepath.Dir(calls), "after.json"), []byte(tt.after), 0o600))
			addFakeTool(t, calls, "helm", strings.Replace(fakeTool, "i=0\n", `[[ "$call" == *" upgrade "*" --timeout "* ]] && cp "$FAKE_DIR/after.json" "$FAKE_DIR/out.1"`+"\ni=0\n", 1))
			addFakeTool(t, calls, "kubectl", secretsKubectl+fakeTool)
			fake := &fakeVendor{answers: map[string][]vendorAnswer{
				vendorCalls[0]: answer(`{"ok":true,"app_id":"A1","credentials":{"client_id":"1.2","client_secret":"made-secret","signing_secret":"made-signing"}}`),
				vendorCalls[1]: answer(`{"ok":true}`),
				vendorCalls[2]: answer(`{"ok":false,"error":"invalid_code"}`),
				vendorCalls[4]: {{status: http.StatusBadRequest, body: `{"error":"invalid_grant"}`}},
				vendorCalls[5]: {{status: http.StatusUnauthorized}},
			}}

			stdout, stderr, err := runSelfhosted(t, Options{VendorClient: &http.Client{Transport: fake}}, append([]string{"--kube-context", "prod", "--chart", "/chart", "integrations", "setup"}, tt.args...)...)

			require.ErrorIs(t, err, tt.wantErr, stdout+stderr)
			require.Equal(t, tt.wantVendor, fake.calls)
			logged, _ := os.ReadFile(calls)
			require.Equal(t, tt.wantUpgrades, strings.Count(string(logged), "upgrade nullify /chart")-strings.Count(string(logged), "--dry-run=client"))
			require.Equal(t, tt.wantSlack, readStoredSecret(t, stateDir, "nullify-slack"))
			for _, want := range tt.wantOutput {
				require.Contains(t, stdout, want)
			}
			for _, secret := range []string{"made-secret", "made-signing", "xoxe-config-token", "linear-secret", "linear-signing"} {
				require.NotContains(t, stdout+stderr+fmt.Sprint(err)+string(logged), secret)
			}
		})
	}
}
