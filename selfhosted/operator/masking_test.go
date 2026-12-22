package operator

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestCommandsMaskCredentials runs the commands that print values, objects
// and logs of the cluster: no credential reaches the output.
func TestCommandsMaskCredentials(t *testing.T) {
	const credential = "cluster-credential-1"
	const values = `{"ingress":{"className":"nginx"},"advanced":{"proxy":{"httpsProxy":"http://user:` + credential + `@proxy.acme.example:3128"},"secrets":{"values":{"db":"` + credential + `"}}}}`
	target := []string{"--kube-context", "east"}
	for _, tt := range []struct {
		name string
		args []string
		want string
	}{
		{name: "config show", args: []string{"config", "show"}, want: "nginx"},
		{name: "config show as JSON", args: []string{"config", "show", "--output", "json"}, want: "nginx"},
		{name: "logs", args: []string{"logs", "api"}, want: "connected"},
		{name: "logs as JSON", args: []string{"logs", "api", "--output", "json"}, want: "connected"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			fakeTools(t, []response{
				{match: "helm*get values*", out: values},
				{match: "kubectl*get pods*", out: "pod/nullify-api-1\n"},
				{match: "kubectl*logs *", out: "connected\nDATABASE_PASSWORD=" + credential},
			})

			stdout, stderr, err := runSelfhosted(t, Options{}, append(tt.args, target...)...)

			require.NoError(t, err)
			require.Contains(t, stdout, tt.want)
			require.NotContains(t, stdout+stderr, credential)
		})
	}
}

func TestConfigShowPrintsOnlyTheKey(t *testing.T) {
	testHome(t)
	fakeTools(t, []response{{match: "helm*get values*", out: `{"ingress":{"className":"nginx"},"domain":"nullify.acme.example"}`}})

	stdout, _, err := runSelfhosted(t, Options{}, "config", "show", "ingress.className", "--output", "json", "--kube-context", "east")

	require.NoError(t, err)
	require.Contains(t, stdout, `"value":"nginx"`)
	require.NotContains(t, stdout, "nullify.acme.example")
}

func TestMaskSecretObjects(t *testing.T) {
	const configMap = "kind: ConfigMap\ndata: {a: b}\n"
	for _, tt := range []struct {
		name, manifest, want string
		wantMasked           bool
	}{
		{name: "no Secret", manifest: configMap, want: configMap},
		{name: "a Secret without data", manifest: "kind: Secret\n", want: "kind: Secret\n"},
		{name: "a Secret with data", manifest: "kind: Secret\nstringData: {key: value}\n", want: "kind: Secret\nstringData:\n    key: " + redacted + "\n", wantMasked: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, masked, err := maskSecretObjects([]byte(tt.manifest))

			require.NoError(t, err)
			require.Equal(t, tt.wantMasked, masked)
			require.Equal(t, tt.want, string(got))
		})
	}
}
