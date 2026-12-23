package operator

import (
	"bytes"
	"encoding/json"
	"regexp"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCommandText(t *testing.T) {
	target := settings{kubeContext: "east", namespace: "team-a", release: "acme", targetGiven: true}
	for _, tt := range []struct {
		name     string
		settings settings
		text     string
		want     string
	}{
		{name: "the current install", text: "run nullify selfhosted health", want: "run nullify selfhosted health"},
		{name: "a command of the CLI", settings: target, text: "run nullify selfhosted health, then nullify selfhosted doctor --fix",
			want: "run nullify selfhosted --kube-context east --namespace team-a --release acme health, then nullify selfhosted --kube-context east --namespace team-a --release acme doctor --fix"},
		{name: "an install profile", settings: settings{g: globalOptions{install: "prod"}}, text: "run nullify selfhosted health", want: "run nullify selfhosted --install prod health"},
		{name: "an install profile and another target", settings: settings{g: globalOptions{install: "prod"}, kubeContext: "west", namespace: "team-a", targetGiven: true}, text: "run nullify selfhosted health",
			want: "run nullify selfhosted --install prod --kube-context west --namespace team-a health"},
		{name: "kubectl with an install profile, which it does not read", settings: settings{g: globalOptions{install: "prod"}, kubeContext: "east", namespace: "team-a"}, text: "kubectl get pods shows them",
			want: "kubectl --context east --namespace team-a get pods shows them"},
		{name: "kubectl in the default namespace", settings: settings{kubeContext: "east"}, text: "kubectl get pods shows them", want: "kubectl --context east --namespace nullify get pods shows them"},
		{name: "kubectl with a namespace only", settings: target, text: "kubectl get pods --namespace jobs", want: "kubectl --context east get pods --namespace jobs"},
		{name: "kubectl in each namespace", settings: target, text: "kubectl get pods -A", want: "kubectl --context east get pods -A"},
		{name: "prose about helm", settings: target, text: "Before helm upgrade starts, Ctrl-C stops it; helm upgrade did not start", want: "Before helm upgrade starts, Ctrl-C stops it; helm upgrade did not start"},
		{name: "kubectl without a target", settings: target, text: "kubectl get pods shows them", want: "kubectl --context east --namespace team-a get pods shows them"},
		{name: "helm without a target", settings: target, text: "helm rollback acme", want: "helm --kube-context east --namespace team-a rollback acme"},
		{name: "a command with its target", settings: target, text: "kubectl --context west --namespace nullify get pods", want: "kubectl --context west --namespace nullify get pods"},
		{name: "a part of the target after the verb", settings: target, text: "nullify selfhosted health --kube-context west", want: "nullify selfhosted --namespace team-a --release acme health --kube-context west"},
		{name: "an install after the verb", settings: target, text: "nullify selfhosted health --install prod", want: "nullify selfhosted health --install prod"},
		{name: "a release that is a version, with an install profile", settings: settings{g: globalOptions{install: "prod"}}, text: "nullify selfhosted images mirror --release 1.2.3", want: "nullify selfhosted --install prod images mirror --release 1.2.3"},
		{name: "a release that is a version", settings: target, text: "nullify selfhosted images mirror --release 1.2.3", want: "nullify selfhosted --kube-context east --namespace team-a images mirror --release 1.2.3"},
		{name: "prose", settings: target, text: "install kubectl and helm first", want: "install kubectl and helm first"},
		{name: "a command that uses no cluster", settings: target, text: "nullify selfhosted install list", want: "nullify selfhosted install list"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("NULLIFY_SELFHOSTED_INSTALL", "")

			got := tt.settings.commandText(tt.text)

			require.Equal(t, tt.want, got)
			require.Equal(t, tt.want, tt.settings.commandText(got))
		})
	}
}

func TestCommandJSONKeepsTheDocument(t *testing.T) {
	s := &settings{kubeContext: `a "b" context`, targetGiven: true}
	var got struct {
		Error string `json:"error"`
		Count int    `json:"count"`
	}

	require.NoError(t, json.Unmarshal([]byte(s.commandJSON(`{"error":"say \"no\": run nullify selfhosted health","count":3}`)), &got))

	require.Equal(t, `say "no": run nullify selfhosted`+s.targetFlags()+` health`, got.Error)
	require.Equal(t, 3, got.Count)
}

// TestNextStepsNameTheTarget checks each kind of source control: every
// command of config init goes to the namespace that the person selected.
func TestNextStepsNameTheTarget(t *testing.T) {
	k := testKube()
	k.context, k.namespace = "east", "team-a"
	for _, tt := range []struct {
		name string
		a    answers
		want []string
	}{
		{name: "GitHub", a: answers{scm: scmGitHub, scmCAFile: "ca.pem"}, want: []string{"kubectl --context east create namespace team-a", "kubectl --context east --namespace team-a create secret"}},
		{name: "GitLab", a: answers{scm: scmGitLab}, want: []string{"kubectl --context east --namespace team-a get secret " + gitlabSCMSecret}},
		{name: "a key file", a: answers{scm: scmGitHub, keysSecret: "keys.yaml"}, want: []string{"kubectl --context east --namespace team-a apply -f keys.yaml"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.a.domain, tt.a.output, tt.a.webhooks = "nullify.acme.example", "values.yaml", "direct"

			steps := tt.a.nextSteps(k)

			for _, want := range tt.want {
				require.Contains(t, steps, want)
			}
			require.NotRegexp(t, `kubectl (create|get|apply|label|-n)`, steps)
		})
	}
}

// TestCommandsPrintTheirTarget runs a command against another release: each
// command in its table and its JSON names that release.
func TestCommandsPrintTheirTarget(t *testing.T) {
	for _, tt := range []struct {
		name string
		args []string
	}{
		{name: "table"},
		{name: "JSON", args: []string{"--output", "json"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: "helm*list*", out: "[]"}})
			var out bytes.Buffer
			cmd := New(Options{})
			cmd.SetOut(&out)
			cmd.SetErr(&out)
			cmd.SetArgs(append([]string{"health", "--kube-context", "east", "--namespace", "team-a", "--release", "acme"}, tt.args...))

			require.Error(t, cmd.ExecuteContext(t.Context()))

			commands := regexp.MustCompile("nullify selfhosted [^:\n\"`]+").FindAllString(out.String(), -1)
			require.NotEmpty(t, commands)
			for _, command := range commands {
				require.Contains(t, command, "--kube-context east --namespace team-a --release acme")
			}
		})
	}
}

// TestDataOfAnEnvelopeIsNotChanged renders a chart with commands in its
// objects, as the alert runbooks have.
func TestDataOfAnEnvelopeIsNotChanged(t *testing.T) {
	testHome(t)
	const manifest = "kind: ConfigMap\ndata:\n  runbook: run nullify selfhosted health, then kubectl get pods\n"
	fakeTools(t, []response{{match: "helm template *", out: manifest}})
	args := []string{"config", "render", "--chart", "./chart", "--kube-context", "east"}

	text, _, err := runSelfhosted(t, Options{}, args...)
	require.NoError(t, err)
	stdout, _, err := runSelfhosted(t, Options{}, append(args, "--output", "json")...)
	require.NoError(t, err)

	var data struct {
		Manifest string `json:"manifest"`
	}
	dataOf(t, decodeEnvelope(t, stdout), &data)
	require.Equal(t, manifest, text)
	require.Equal(t, manifest, data.Manifest)
}

func TestEnvelopeJSONKeepsOnlyTheData(t *testing.T) {
	s := &settings{kubeContext: "east", targetGiven: true}

	got := s.envelopeJSON(`{"error":"run nullify selfhosted health","data":{"a":"run nullify selfhosted health"},"output":"kubectl get pods","nextCommand":"nullify selfhosted doctor"}`)

	require.JSONEq(t, `{"error":"run nullify selfhosted --kube-context east health","data":{"a":"run nullify selfhosted health"},"output":"kubectl get pods","nextCommand":"nullify selfhosted --kube-context east doctor"}`, got)
}
