package operator

import (
	"bytes"
	"fmt"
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
	const chartVariables = "kind: Pod\nspec: {containers: [{env: [{name: NULLIFY_BLOB_CREDENTIALS, value: workloadIdentity}, {name: NULLIFY_BLOB_USERS_SECRET, value: a}, {name: NULLIFY_LICENSE_SYNC_SECRET, value: b}, {name: MASTER_SECRET, value: c}, {name: NULLIFY_CLOUD_AWS_CREDENTIALS, value: webIdentity}]}]}\n"
	for _, tt := range []struct {
		name, manifest, want string
		wantMasked           bool
	}{
		{name: "no Secret", manifest: configMap, want: configMap},
		{name: "a Secret without data", manifest: "kind: Secret\n", want: "kind: Secret\n"},
		{name: "a credential in a container variable", manifest: "kind: Pod\nspec: {containers: [{env: [{name: DB_PASSWORD, value: private-canary}, {name: MODE, value: fast}]}]}\n",
			want: "kind: Pod\nspec:\n    containers:\n        - env:\n            - name: DB_PASSWORD\n              value: " + redacted + "\n            - name: MODE\n              value: fast\n", wantMasked: true},
		{name: "variables that hold a mode or the name of a Secret", manifest: chartVariables, want: chartVariables},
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

// TestConfigDiffMasksContainerVariables changes a credential whose name and
// value are on two lines.
func TestConfigDiffMasksContainerVariables(t *testing.T) {
	const object = "kind: Pod\nmetadata: {name: api}\nspec: {containers: [{env: [{name: DB_PASSWORD, value: %s}, {name: MODE, value: %s}]}]}\n"
	before, err := manifestObjects(fmt.Appendf(nil, object, "private-canary-1", "slow"), "nullify")
	require.NoError(t, err)
	after, err := manifestObjects(fmt.Appendf(nil, object, "private-canary-2", "fast"), "nullify")
	require.NoError(t, err)
	rotated, err := manifestObjects(fmt.Appendf(nil, object, "private-canary-2", "slow"), "nullify")
	require.NoError(t, err)

	var out, masked bytes.Buffer
	require.NoError(t, printConfigDiff(&out, diffObjects(before, after), before, after, true))
	require.NoError(t, printConfigDiff(&masked, diffObjects(before, rotated), before, rotated, true))

	require.NotContains(t, out.String(), "private-canary")
	require.Contains(t, out.String(), "value: fast")
	require.Equal(t, "change  Pod/nullify/api\n        (only masked values change)\n", masked.String())
}
