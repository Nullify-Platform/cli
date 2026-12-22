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
		{name: "kubectl without a target", settings: target, text: "kubectl get pods shows them", want: "kubectl --context east --namespace team-a get pods shows them"},
		{name: "helm without a target", settings: target, text: "helm rollback acme", want: "helm --kube-context east --namespace team-a rollback acme"},
		{name: "a command with its target", settings: target, text: "kubectl --context west --namespace nullify get pods", want: "kubectl --context west --namespace nullify get pods"},
		{name: "a target after the verb", settings: target, text: "nullify selfhosted health --kube-context west", want: "nullify selfhosted health --kube-context west"},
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
