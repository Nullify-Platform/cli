package operator

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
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

func TestFlagOfAnIntegration(t *testing.T) {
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
		{name: "the secrets of a run that had no client id", spec: linear, existing: map[string][]byte{"client-secret": []byte("cs")}, given: "lin-1", wantClient: "lin-1", wantKnown: map[string]string{"client-secret": "cs"}},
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

func TestUnusedKeys(t *testing.T) {
	linear := specNamed(integrationSpecs, "linear")
	live := map[string][]byte{"client-id": []byte("lin-1"), "client-secret": []byte("cs")}
	with := func(unused string) map[string][]byte {
		return map[string][]byte{"client-id": []byte("lin-1"), "client-secret": []byte("cs"), "next-linear": []byte(unused)}
	}
	tests := []struct {
		name    string
		data    map[string][]byte
		rotate  bool
		want    storedKeys
		wantErr error
	}{
		{name: "the keys of the release", data: live, want: storedKeys{keys: live}},
		{name: "an empty record of the write check", data: with("{}"), want: storedKeys{keys: with("{}")}},
		{name: "the keys of another app are not mixed with those of the release", data: with(`{"client-id":"lin-2"}`), want: storedKeys{keys: map[string][]byte{"client-id": []byte("lin-2")}}},
		{name: "an interrupted rotation", data: with(`{"client-id":"lin-1","client-secret":"new","rotated":"true","replaced":"true"}`), rotate: true,
			want: storedKeys{keys: map[string][]byte{"client-id": []byte("lin-1"), "client-secret": []byte("new")}, rotated: true, replaced: true}},
		{name: "a rotation that somebody gave up does not hide the keys of the release", data: with(`{"client-id":"lin-1","rotated":"true"}`), want: storedKeys{keys: with(`{"client-id":"lin-1","rotated":"true"}`)}},
		{name: "a key that somebody changed", data: with("cs"), wantErr: ErrInvalidOption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := unusedKeys(linear, tt.data, tt.rotate)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestKeepReplaced(t *testing.T) {
	tests := []struct {
		name         string
		replaced     bool
		secretName   string
		liveID       string
		wantSecret   string
		wantRestarts int
	}{
		{name: "the vendor refuses the earlier secret", replaced: true, secretName: "nullify-gitlab", liveID: "app-7", wantSecret: "new", wantRestarts: 1},
		{name: "the release uses another app", replaced: true, secretName: "nullify-gitlab", liveID: "app-9", wantSecret: "earlier"},
		{name: "the earlier secret still works", secretName: "nullify-gitlab", liveID: "app-7", wantSecret: "earlier"},
		{name: "the release does not use the Secret", replaced: true, secretName: "nullify-other", liveID: "app-7", wantSecret: "earlier"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stateDir := t.TempDir()
			seedStoredSecret(t, stateDir, "nullify-gitlab", map[string]string{"client-secret": "earlier"})
			t.Setenv("SECRETS_KUBECTL", filepath.Join(filepath.Dir(fakeToolsStatefulSecrets(t, stateDir)), "kubectl"))
			calls := fakeTools(t, []response{{match: "kubectl*get deployment*", out: "deployment.apps/nullify-api"}})
			addFakeTool(t, calls, "kubectl", secretsKubectl+fakeTool)
			cmd, _ := quietCommand()
			e := integrationEnv{computed: map[string]any{"configured": "app-7", "secret": tt.secretName}}
			item := &integrationItem{spec: integrationSpec{name: "gitlab", configured: "configured", secretValue: "secret"}, secret: "nullify-gitlab",
				o: &integrationOptions{replaced: tt.replaced}, liveID: tt.liveID, data: map[string][]byte{"client-id": []byte("app-7"), "client-secret": []byte("new")}}

			err := keepReplaced(t.Context(), cmd, &settings{}, testKube(), e, []*integrationItem{item})

			require.ErrorIs(t, err, nil)
			require.Equal(t, tt.wantSecret, readStoredSecret(t, stateDir, "nullify-gitlab")["client-secret"])
			logged, _ := os.ReadFile(calls)
			require.Equal(t, tt.wantRestarts, strings.Count(string(logged), "rollout restart"))
		})
	}
}

func TestPrompterStopsAtAnInterrupt(t *testing.T) {
	in, typed := io.Pipe()
	t.Cleanup(func() { _ = typed.Close() })
	interrupted := make(chan struct{})
	close(interrupted)
	p := &prompter{reader: bufio.NewReader(in), out: io.Discard, fd: -1, interrupted: interrupted}

	_, err := p.askValid(question{flag: "client-id", prompt: "Client id"})

	require.ErrorIs(t, err, ErrInterrupted)
}

func TestJoinStopped(t *testing.T) {
	slack := &personNeeded{text: "Slack: open the page"}
	teams := &personNeeded{text: "Teams: sign in"}
	failed := fmt.Errorf("gitlab: %w", ErrInvalidOption)
	action := &outcomeError{code: ExitNeedsAction, err: errors.New("the release serves")}
	tests := []struct {
		name     string
		stopped  []error
		wantErr  error
		wantText []string
		// wantCoded is true for an error with its own exit code.
		wantCoded bool
	}{
		{name: "people are needed twice", stopped: []error{slack, teams}, wantErr: ErrPersonNeeded, wantCoded: true,
			wantText: []string{"Slack: open the page\nTeams: sign in"}},
		{name: "a failure is a failure, also beside a person", stopped: []error{slack, failed}, wantErr: ErrInvalidOption, wantText: []string{"gitlab: ", "Slack: open the page"}},
		{name: "an upgrade that needs an action", stopped: []error{action}, wantErr: action, wantCoded: true},
		{name: "a person is needed after an upgrade that needs an action", stopped: []error{action, teams}, wantErr: ErrPersonNeeded, wantCoded: true, wantText: []string{"the release serves", "Teams: sign in"}},
		{name: "a failure after an upgrade that needs an action", stopped: []error{action, failed}, wantErr: ErrInvalidOption, wantText: []string{"the release serves"}},
		{name: "no error is not a failure", stopped: []error{nil, teams}, wantErr: ErrPersonNeeded, wantCoded: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := joinStopped(tt.stopped)

			require.ErrorIs(t, err, tt.wantErr)
			for _, want := range tt.wantText {
				require.ErrorContains(t, err, want)
			}
			var coded interface{ ExitCode() int }
			require.Equal(t, tt.wantCoded, errors.As(err, &coded))
		})
	}
	require.ErrorIs(t, joinStopped(nil), nil)
	require.Equal(t, ExitNeedsPerson, (&personNeeded{}).ExitCode())
}

// secretsKubectl sends the calls for the Secrets of the integrations to the
// stateful fake, and answers the others as fakeTool does.
const secretsKubectl = `#!/usr/bin/env bash
[[ -n "$FAKE_DROP_EXIT" && "$*" == *"patch secret"* ]] && grep -q ':null' "${@: -1}" && exit "$FAKE_DROP_EXIT"
case "$*" in
*"get secret nullify-slack "*|*"get secret nullify-linear "*|*"get secret nullify-gitlab"*|*"get secret nullify-github-app "*|*"get secret nullify-dex-connectors "*|*"patch secret"*|*"create -f -"*) exec "$SECRETS_KUBECTL" "$@" ;;
esac
`

// healthyRelease answers the calls of a config change of an installed release
// with values: its preflight, its health checks and its smoke test pass.
func healthyRelease(t *testing.T, values string) []response {
	return []response{
		{match: "helm*list*", out: installed},
		{match: "helm*get values*", out: values},
		{match: "helm*get metadata*", out: deployed},
		{match: "helm*status nullify --output json", out: `{"version":3,"info":{"status":"deployed"}}`},
		{match: "helm*--dry-run=client*", out: `{"manifest":"kind: ConfigMap\nmetadata: {name: nullify-operator}\ndata: {facts.json: '{\"publicURL\":{\"ui\":\"https://nullify.example.com\"}}'}\n","chart":{"metadata":{"version":"1.2.0"},"values":` + values + `}}`},
		{match: "kubectl*version --output=json*", out: `{"serverVersion":{"major":"1","minor":"32","gitVersion":"v1.32.2"}}`},
		{match: "kubectl*get configmap nullify-operator*", out: operator},
		{match: "kubectl*get secret nullify-generated*", out: generatedSecret(t, secretLabels("nullify"))},
		{match: "kubectl*get secret nullify-license*", out: licenseSecretJSON(t, euGatewayLicense)},
		{match: "kubectl*get nodes*", out: `{"items":[` + readyNode("n1", "", "32") + `]}`},
		{match: "kubectl*get runtimeclass gvisor*", out: "runsc"},
		{match: "kubectl*get namespace kube-system*", out: "5f3b9c1e-0000-4000-8000-000000000001"},
		{match: "kubectl*get *--ignore-not-found --output=name*", out: "found"},
		{match: "kubectl*get *--ignore-not-found*"},
		{match: "kubectl*get *-o json", out: `{"items":[]}`},
	}
}

// lostKeysRelease answers for a release whose Pods use an encryption key that
// its Secret lost.
var lostKeysRelease = []response{
	{match: "kubectl*get secret nullify-generated*", out: `{"metadata":{"name":"nullify-generated"},"data":{"install-id":"YQ=="}}`},
	{match: "helm*get manifest*", out: "kind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n        - env:\n            - name: ENC\n              valueFrom:\n                secretKeyRef:\n                  name: nullify-generated\n                  key: integrations-encryption-key\n"},
}

// fakeIntegrationRelease fakes a release with values, whose upgrade gives it
// the values after, and its Secrets. The answers of first win. It returns the folder of the Secrets and
// the log of the calls.
func fakeIntegrationRelease(t *testing.T, values, after string, stored map[string]string, upgradeExit int, first ...response) (string, string) {
	t.Helper()
	stateDir := t.TempDir()
	seedStoredSecret(t, stateDir, "nullify-slack", stored)
	seedStoredSecret(t, stateDir, "nullify-linear", map[string]string{"client-id": "lin-1", "client-secret": "linear-secret", "webhook-signing-secret": "linear-signing"})
	t.Setenv("SECRETS_KUBECTL", filepath.Join(filepath.Dir(fakeToolsStatefulSecrets(t, stateDir)), "kubectl"))
	calls := fakeTools(t, append(slices.Concat(first, healthyRelease(t, values)), response{match: "helm*upgrade nullify*--timeout*", exit: upgradeExit}))
	require.NoError(t, os.WriteFile(filepath.Join(filepath.Dir(calls), "after.json"), []byte(after), 0o600))
	addFakeTool(t, calls, "helm", strings.Replace(fakeTool, "i=0\n", `[[ "$call" == *" upgrade "*" --timeout "* ]] && cp "$FAKE_DIR/after.json" "$FAKE_DIR/out.1"`+"\ni=0\n", 1))
	addFakeTool(t, calls, "kubectl", secretsKubectl+fakeTool)
	return stateDir, calls
}

func TestSetUpIntegrations(t *testing.T) {
	t.Setenv("TEST_SLACK_TOKEN", "xoxe-config-token")
	t.Setenv("TEST_LINEAR_SECRET", "linear-secret")
	t.Setenv("TEST_LINEAR_SIGNING", "linear-signing")
	const (
		before = `{"domain":"nullify.example.com","admin":{"email":"admin@example.com"},"exposure":{"webhooks":{"host":"hooks.example.com"}},"platform":"onprem","webhooks":"direct",` +
			`"postgresql":{"mode":"external","external":{"host":"db.example.com"}},"objectStore":{"mode":"external"},"observability":{"mode":"off"},"advanced":{"install":{"testInstall":true}`
		slack  = `"slack":{"clientId":"1.2","existingSecret":"nullify-slack","scopes":"chat:write"}`
		linear = `"linear":{"clientId":"lin-1","existingSecret":"nullify-linear"}`
	)
	const madeSlack = `{"app-id":"A1","client-id":"1.2","client-secret":"made-secret","integration":"slack","signing-secret":"made-signing"}`
	slackArgs := []string{"slack", "--slack-config-token", "env:TEST_SLACK_TOKEN"}
	linearArgs := []string{"linear", "--linear-client-id", "lin-1", "--linear-client-secret", "env:TEST_LINEAR_SECRET", "--linear-webhook-signing-secret", "env:TEST_LINEAR_SIGNING"}
	vendorCalls := []string{"POST slack.com/api/apps.manifest.create", "POST slack.com/api/apps.manifest.update", "POST slack.com/api/oauth.v2.access", "POST hooks.example.com/api/core/slack/webhook",
		"POST api.linear.app/oauth/token", "POST hooks.example.com/api/core/linear/webhook"}
	tests := []struct {
		name         string
		args         []string
		stored       map[string]string
		upgradeExit  int
		dropExit     string
		cluster      []response
		after        string
		wantPlans    int
		wantUpgrades int
		wantVendor   []string
		wantSlack    map[string]string
		wantLinear   string
		wantOutput   []string
		wantEnd      string
		wantErr      error
	}{
		{name: "a preview registers and writes nothing", args: append(append([]string{}, slackArgs...), linearArgs...),
			wantPlans: 2, wantSlack: map[string]string{}, wantOutput: []string{"advanced.integrations.linear.clientId: lin-1", "advanced.integrations.slack.clientId: <this command gets it>"}},
		{name: "two apps get one upgrade, and the one that needs a person says how to go on", args: append(append(append([]string{"--apply", "gitlab"}, slackArgs...), linearArgs...), "--yes"),
			after: before + `,"integrations":{` + slack + "," + linear + `}}}`, wantUpgrades: 1, wantVendor: vendorCalls,
			wantSlack: map[string]string{"integration": "slack", "app-id": "A1", "client-id": "1.2", "client-secret": "made-secret", "signing-secret": "made-signing"},
			wantOutput: []string{"  slack: Created the Slack app A1", "  slack: Updated the Slack app A1", "  slack: Release nullify in namespace nullify uses the client id 1.2 and Secret nullify-slack", "  linear: Release nullify in namespace nullify uses the client id lin-1",
				"\nChecks:\n  PASS  slack client: ", "\nStill to do by a person:\n  1. slack: Open https://api.slack.com/apps/A1/event-subscriptions", "  2. slack: An administrator connects Slack on https://nullify.example.com/settings?tab=connectors", "  3. linear: ",
				"  4. gitlab: In GitLab, add an application", "     - Redirect URI: https://nullify.example.com/api/admin/integrations/gitlab/connect/callback\n", "     Page: https://gitlab.com/-/user_settings/applications\n"},
			wantEnd: "\nNot finished: gitlab\n\nRun next:\n  nullify selfhosted integrations setup gitlab --apply --chart=/chart --kube-context=prod --yes --gitlab-client-id <client-id> --gitlab-client-secret file:<path>\n",
			wantErr: ErrPersonNeeded},
		{name: "a failed upgrade keeps the keys of the new app for the next run", args: append(append([]string{"--apply"}, slackArgs...), "--yes"), upgradeExit: 1, wantUpgrades: 1, wantVendor: vendorCalls[:1],
			wantSlack: map[string]string{"next-slack": madeSlack}, wantErr: ErrCommand,
			wantEnd: "\nDone:\n  slack: Created the Slack app A1 with its scopes and its redirect URL (its secrets are not shown).\n\nNot finished: slack\n\nRun next:\n  nullify selfhosted integrations setup slack --apply --chart=/chart --kube-context=prod --slack-config-token=env:TEST_SLACK_TOKEN --yes\n"},
		{name: "a stop after the upgrade needs the same command again", args: append(append([]string{"--apply"}, slackArgs...), "--yes"), dropExit: "1",
			after: before + `,"integrations":{` + slack + `}}}`, wantUpgrades: 1, wantVendor: vendorCalls[:1],
			wantSlack: map[string]string{"integration": "slack", "app-id": "A1", "client-id": "1.2", "client-secret": "made-secret", "signing-secret": "made-signing", "next-slack": madeSlack}, wantErr: ErrCommand,
			wantEnd: "\nNot finished: slack\n\nRun next:\n  nullify selfhosted integrations setup slack --apply --chart=/chart --kube-context=prod --slack-config-token=env:TEST_SLACK_TOKEN --yes\n"},
		{name: "the next run uses these keys", args: append(append([]string{"--apply"}, slackArgs...), "--yes"), stored: map[string]string{"next-slack": madeSlack},
			after: before + `,"integrations":{` + slack + `}}}`, wantUpgrades: 1, wantVendor: vendorCalls[1:4],
			wantSlack: map[string]string{"integration": "slack", "app-id": "A1", "client-id": "1.2", "client-secret": "made-secret", "signing-secret": "made-signing"}},
		{name: "no terminal and no --yes registers nothing", args: append([]string{"--apply"}, slackArgs...), wantSlack: map[string]string{}, wantErr: ErrNotConfirmed},
		{name: "another client id does not get the secrets beside it", args: []string{"--apply", "linear", "--linear-client-id", "lin-2"}, wantSlack: map[string]string{},
			wantLinear: `{"client-id":"lin-2","integration":"linear"}`, wantErr: ErrPersonNeeded,
			wantEnd: "\nRun next:\n  nullify selfhosted integrations setup linear --apply --chart=/chart --kube-context=prod --linear-client-id=lin-2 --linear-client-secret file:<path> --linear-webhook-signing-secret file:<path>\n"},
		{name: "a second run reuses the app of the Secret", args: append(append([]string{"--apply"}, slackArgs...), "--yes"),
			stored: map[string]string{"integration": "slack", "app-id": "A1", "client-id": "1.2", "client-secret": "made-secret", "signing-secret": "made-signing"},
			after:  before + `,"integrations":{` + slack + `}}}`, wantUpgrades: 1, wantVendor: vendorCalls[1:4],
			wantSlack: map[string]string{"integration": "slack", "app-id": "A1", "client-id": "1.2", "client-secret": "made-secret", "signing-secret": "made-signing"}},
		{name: "a release that lost its encryption keys registers nothing", args: append(append([]string{"--apply"}, slackArgs...), "--yes"), cluster: lostKeysRelease, wantSlack: map[string]string{}, wantErr: ErrKeysLost},
		{name: "no name and no terminal", wantSlack: map[string]string{}, wantErr: ErrInvalidOption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			t.Setenv("FAKE_DROP_EXIT", tt.dropExit)
			stateDir, calls := fakeIntegrationRelease(t, before+"}}", tt.after, tt.stored, tt.upgradeExit, tt.cluster...)
			fake := &fakeVendor{answers: map[string][]vendorAnswer{
				vendorCalls[0]: answer(`{"ok":true,"app_id":"A1","credentials":{"client_id":"1.2","client_secret":"made-secret","signing_secret":"made-signing"}}`),
				vendorCalls[1]: answer(`{"ok":true}`),
				vendorCalls[2]: answer(`{"ok":false,"error":"invalid_code"}`),
				vendorCalls[3]: answer("$request"),
				vendorCalls[4]: {{status: http.StatusBadRequest, body: `{"error":"invalid_grant"}`}},
				vendorCalls[5]: {{status: http.StatusUnauthorized}},
			}}

			stdout, stderr, err := runSelfhosted(t, Options{VendorClient: &http.Client{Transport: fake}}, append([]string{"--kube-context", "prod", "--chart", "/chart", "integrations", "setup"}, tt.args...)...)

			require.ErrorIs(t, err, tt.wantErr, stdout+stderr)
			require.Equal(t, tt.wantVendor, fake.calls)
			logged, _ := os.ReadFile(calls)
			require.Equal(t, tt.wantUpgrades, strings.Count(string(logged), "upgrade nullify /chart")-strings.Count(string(logged), "--dry-run=client"))
			require.Equal(t, tt.wantSlack, readStoredSecret(t, stateDir, "nullify-slack"))
			require.Equal(t, tt.wantLinear, readStoredSecret(t, stateDir, "nullify-linear")["next-linear"])
			for _, want := range tt.wantOutput {
				require.Contains(t, stdout, want)
			}
			require.True(t, strings.HasSuffix(stdout, tt.wantEnd), stdout)
			require.Equal(t, tt.wantPlans, strings.Count(stdout+stderr, "Register these in the app:"))
			require.Equal(t, tt.wantPlans, strings.Count(stdout+stderr, "then the Deployments of the release restart"))
			for _, secret := range []string{"made-secret", "made-signing", "xoxe-config-token", "linear-secret", "linear-signing"} {
				require.NotContains(t, stdout+stderr+fmt.Sprint(err)+string(logged), secret)
			}
		})
	}
}

func TestResultOfSetUpIntegrations(t *testing.T) {
	const (
		values = `{"domain":"nullify.example.com","admin":{"email":"admin@example.com"},"exposure":{"webhooks":{"host":"hooks.example.com"}},"platform":"onprem","webhooks":"direct",` +
			`"postgresql":{"mode":"external","external":{"host":"db.example.com"}},"objectStore":{"mode":"external"},"observability":{"mode":"off"},"advanced":{"install":{"testInstall":true}`
		connect = "An admin of the Linear workspace connects Linear on https://nullify.example.com/settings?tab=connectors, if nobody did that yet."
	)
	t.Setenv("TEST_LINEAR_SECRET", "linear-secret")
	t.Setenv("TEST_LINEAR_SIGNING", "linear-signing")
	_, _ = fakeIntegrationRelease(t, values+"}}", values+`,"integrations":{"linear":{"clientId":"lin-1","existingSecret":"nullify-linear"}}}}`, nil, 0)
	fake := &fakeVendor{answers: map[string][]vendorAnswer{
		"POST api.linear.app/oauth/token":                {{status: http.StatusBadRequest, body: `{"error":"invalid_grant"}`}},
		"POST hooks.example.com/api/core/linear/webhook": {{status: http.StatusUnauthorized}},
	}}

	stdout, _, err := runSelfhosted(t, Options{VendorClient: &http.Client{Transport: fake}}, "--kube-context", "prod", "--chart", "/chart", "--output", "json", "integrations", "setup", "linear", "gitlab",
		"--linear-client-id", "lin-1", "--linear-client-secret", "env:TEST_LINEAR_SECRET", "--linear-webhook-signing-secret", "env:TEST_LINEAR_SIGNING", "--apply", "--yes")

	require.ErrorIs(t, err, ErrPersonNeeded)
	var result map[string]any
	dataOf(t, decodeEnvelope(t, stdout), &result)
	require.Equal(t, []string{"checks", "done", "next", "remaining", "unfinished"}, sortedKeys(result))
	require.Equal(t, []any{map[string]any{"integration": "linear", "action": "connected",
		"detail": "Release nullify in namespace nullify uses the client id lin-1 and Secret nullify-linear (advanced.integrations.linear.clientId, advanced.integrations.linear.existingSecret)."}}, result["done"])
	require.Len(t, result["checks"], 2)
	require.Equal(t, []any{"gitlab"}, result["unfinished"])
	require.Equal(t, "nullify selfhosted integrations setup gitlab --apply --chart=/chart --kube-context=prod --output=json --yes --gitlab-client-id <client-id> --gitlab-client-secret file:<path>", result["next"])
	remaining, _ := result["remaining"].([]any)
	require.Len(t, remaining, 2)
	require.Equal(t, map[string]any{"integration": "linear", "do": []any{connect}, "page": "https://nullify.example.com/settings?tab=connectors", "blocking": false}, remaining[0])
	require.Subset(t, remaining[1], map[string]any{"integration": "gitlab", "page": "https://gitlab.com/-/user_settings/applications", "blocking": true,
		"flags": "--gitlab-client-id <client-id> --gitlab-client-secret file:<path>"})
}

func TestResultOfARun(t *testing.T) {
	linear := specNamed(integrationSpecs, "linear")
	person := &personNeeded{text: "make a new secret at https://api.slack.com/apps/A1/general.", flags: "--slack-client-secret file:<path>", without: "--slack-config-token"}
	tests := []struct {
		name     string
		args     []string
		items    []*integrationItem
		checks   []checkResult
		failed   bool
		wantText string
	}{
		{name: "nothing left", items: []*integrationItem{{spec: linear, o: &integrationOptions{}, connected: true}}, wantText: "\nNothing left to do.\n"},
		{name: "a rotation connects nothing again", items: []*integrationItem{{spec: linear, plan: integrationPlan{next: []string{"connect Linear."}}, o: &integrationOptions{}, connected: true, rotated: true}},
			wantText: "\nStill to do by a person:\n  1. linear: Delete the earlier secret of the app at https://linear.app/settings/api when the page still lists it: the release uses the new one.\n"},
		{name: "a rotation at a vendor that refuses the earlier secret", items: []*integrationItem{{spec: linear, o: &integrationOptions{replaced: true}, connected: true, rotated: true}},
			wantText: "\nNothing left to do.\n"},
		{name: "a check that fails names the check, not the setup", args: []string{"--namespace", "apps", "--yes"}, items: []*integrationItem{{spec: linear, o: &integrationOptions{}, connected: true}}, failed: true,
			checks:   []checkResult{{check: "linear client", status: statusFail, detail: "refused", fix: "rotate"}},
			wantText: "\nChecks:\n  FAIL  linear client: refused (fix: rotate)\n\nRun next:\n  nullify selfhosted integrations check --namespace=apps\n"},
		{name: "an error after the upgrade is not nothing left", items: []*integrationItem{{spec: linear, o: &integrationOptions{}, connected: true}}, failed: true},
		{name: "the next command leaves out the token that the step replaces, and quotes", args: []string{"--slack-config-token", "env:TOKEN", "--slack-secret-name", "my secret", "--linear-client-id", "lin-1", "--apply"},
			items: []*integrationItem{{spec: linear, o: &integrationOptions{}, connected: true}, {spec: specNamed(integrationSpecs, "slack"), o: &integrationOptions{}, person: person}}, failed: true,
			wantText: "\nStill to do by a person:\n  1. slack: Make a new secret at https://api.slack.com/apps/A1/general.\n\nNot finished: slack\n\n" +
				"Run next:\n  nullify selfhosted integrations setup slack --apply --slack-secret-name='my secret' --slack-client-secret file:<path>\n"},
		{name: "a first connection beside a rotation stays a step", items: []*integrationItem{{spec: linear, plan: integrationPlan{next: []string{"connect Linear."}}, o: &integrationOptions{integrationRun: integrationRun{rotate: true}}, connected: true}},
			wantText: "\nStill to do by a person:\n  1. linear: Connect Linear.\n"},
		{name: "an app that needs its last step again keeps its new secrets", args: []string{"--slack-config-token", "env:TOKEN", "--rotate", "--apply"}, items: []*integrationItem{{spec: specNamed(integrationSpecs, "slack"), o: &integrationOptions{}, connected: true, again: true}}, failed: true,
			wantText: "\nNot finished: slack\n\nRun next:\n  nullify selfhosted integrations setup slack --apply --slack-config-token=env:TOKEN\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := New(Options{})
			cmd, args, err := root.Find(append([]string{"integrations", "setup"}, tt.args...))
			require.NoError(t, err)
			require.NoError(t, cmd.ParseFlags(args))
			out := &strings.Builder{}

			(&integrationRun{prefixed: true}).result(cmd, tt.items, tt.checks).print(out, tt.failed)

			require.Equal(t, tt.wantText, out.String())
		})
	}
}

func TestGivenFlags(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want []string
	}{
		{name: "names, switches and a reference to a secret", args: []string{"--apply", "--kube-context", "prod", "--slack-config-token", "env:TOKEN"},
			want: []string{"--apply", "--kube-context=prod", "--slack-config-token=env:TOKEN"}},
		{name: "a flag that the next command leaves out", args: []string{"--apply", "--rotate"}, want: []string{"--apply"}},
		{name: "the API token of every command", args: []string{"--nullify-token", "example-password"}, want: []string{"--nullify-token='<value>'"}},
		{name: "an installation link with its signature", args: []string{"--jira-install-url", "https://developer.example.com/install/1?signature=abc"},
			want: []string{"--jira-install-url='https://developer.example.com/install/1?signature=abc'"}},
		{name: "the address of the API", args: []string{"--host", "https://nullify.example.com/api"}, want: []string{"--host=https://nullify.example.com/api"}},
		{name: "a chart address with a login and a signature", args: []string{"--chart", "https://user:example-password@charts.example.com/nullify.tgz?sig=example-password"},
			want: []string{"--chart=https://charts.example.com/nullify.tgz"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root, cmd := &cobra.Command{Use: "nullify"}, &cobra.Command{Use: "setup"}
			root.AddCommand(cmd)
			for _, name := range []string{"kube-context", "chart", "host", "nullify-token"} {
				root.PersistentFlags().String(name, "", "")
			}
			cmd.Flags().Bool("apply", false, "")
			cmd.Flags().Bool("rotate", false, "")
			cmd.Flags().String("slack-config-token", "", "")
			cmd.Flags().String("jira-install-url", "", "")
			require.NoError(t, cmd.ParseFlags(tt.args))

			require.Equal(t, tt.want, givenFlags(cmd, map[string]bool{"rotate": true}))
		})
	}
}
