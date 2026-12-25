package operator

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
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

// TestMaskedValuesDoNotReachTheRelease saves config show as an operator does,
// and gives the file to each command that takes values.
func TestMaskedValuesDoNotReachTheRelease(t *testing.T) {
	const values = `{"domain":"nullify.acme.example","identity":{"dex":{"connectors":[{"config":{"bindPW":"ldap-credential-1","clientSecret":"$GITHUB_CLIENT_SECRET"}}]}},` +
		`"advanced":{"proxy":{"httpsProxy":"http://user:proxy-credential-2@proxy.acme.example:3128"},"images":{"pullCredentials":{"tokenServiceURL":"https://dist.acme.example"}}}}`
	masked := []string{"advanced.proxy.httpsProxy", "identity.dex.connectors[0].config.bindPW"}
	testHome(t)
	calls := fakeTools(t, []response{{match: "helm*list*", out: installed}, {match: "helm*get values*", out: values}, {match: "helm*get metadata*", out: deployed},
		{match: "kubectl*get secret nullify-license*", out: licenseSecretJSON(t, euGatewayLicense)}})
	target := []string{"--kube-context", "prod"}

	shown, notes, err := runSelfhosted(t, Options{}, append([]string{"config", "show"}, target...)...)
	require.NoError(t, err)
	require.Contains(t, notes, "2 masked: "+strings.Join(masked, ", "))
	require.Contains(t, shown, "tokenServiceURL: https://dist.acme.example")
	require.Contains(t, shown, "clientSecret: $GITHUB_CLIENT_SECRET")
	file := writeOverlay(t, shown)

	asJSON, _, err := runSelfhosted(t, Options{}, append([]string{"config", "show", "--output", "json"}, target...)...)
	require.NoError(t, err)
	require.Contains(t, asJSON, `"masked":["advanced.proxy.httpsProxy","identity.dex.connectors[0].config.bindPW"]`)

	revealed, notes, err := runSelfhosted(t, Options{}, append([]string{"config", "show", "--reveal"}, target...)...)
	require.NoError(t, err)
	require.Contains(t, revealed, "ldap-credential-1")
	require.NotContains(t, notes, "masked")
	require.NoError(t, refuseMaskedInput([]string{writeOverlay(t, revealed)}, nil))

	for _, tt := range []struct {
		name string
		args []string
		want []string
	}{
		{name: "the preview of upgrade", args: []string{"upgrade", "-f", file}, want: masked},
		{name: "upgrade", args: []string{"upgrade", "-f", file, "--apply", "--yes"}, want: masked},
		{name: "install", args: []string{"install", "-f", file, "--apply", "--yes"}, want: masked},
		{name: "setup", args: []string{"setup", "-f", file, "--apply", "--yes"}, want: masked},
		{name: "secrets init", args: []string{"secrets", "init", "-f", file, "--apply"}, want: masked},
		{name: "doctor", args: []string{"doctor", "-f", file}, want: masked},
		{name: "config validate", args: []string{"config", "validate", "-f", file}, want: masked},
		{name: "config diff", args: []string{"config", "diff", "-f", file}, want: masked},
		{name: "--set", args: []string{"upgrade", "--set", "a.password=" + redacted}, want: []string{"a.password"}},
		{name: "--set with two keys", args: []string{"upgrade", "--set", "domain=x,a.password=" + redacted + ",b=1"}, want: []string{"a.password"}},
		{name: "--set with a list", args: []string{"upgrade", "--set", "a.tokens={one," + redacted + "}"}, want: []string{"a.tokens[1]"}},
		{name: "config set", args: []string{"config", "set", "a.password=" + redacted, "--apply", "--yes"}, want: []string{"a.password"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := runSelfhosted(t, Options{}, append(tt.args, target...)...)

			require.ErrorIs(t, err, ErrInvalidOption)
			for _, key := range tt.want {
				require.ErrorContains(t, err, key)
			}
			require.ErrorContains(t, err, "config show --reveal")
			require.NotRegexp(t, `helm .*(upgrade|install) |kubectl .*(apply|create|patch|replace) `, strings.Join(loggedCalls(t, calls), "\n"))
		})
	}
}

// TestALaterFileReplacesTheMask repairs a release that has the mask.
func TestALaterFileReplacesTheMask(t *testing.T) {
	shown := writeOverlay(t, "a: {password: "+redacted+", user: b}\n")
	repair := writeOverlay(t, "a: {password: credential-1}\n")

	require.NoError(t, refuseMaskedInput([]string{shown, repair}, nil))
	require.ErrorIs(t, refuseMaskedInput([]string{repair, shown}, nil), ErrInvalidOption)
}

// TestMaskInTheReleaseIsNamed reads a release that already has the mask.
func TestMaskInTheReleaseIsNamed(t *testing.T) {
	for _, tt := range []struct {
		name       string
		args       []string
		wantMasked string
	}{
		{name: "config show", args: []string{"config", "show"}, wantMasked: "1 masked: b.token"},
		{name: "config show --reveal", args: []string{"config", "show", "--reveal"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			fakeTools(t, []response{{match: "helm*get values*", out: `{"a.b":{"password":"` + redacted + `"},"b":{"token":"credential-1"}}`}})

			_, notes, err := runSelfhosted(t, Options{}, append(tt.args, "--kube-context", "prod")...)

			require.NoError(t, err)
			require.Contains(t, notes, `itself has the mask REDACTED instead of the value of a\.b.password.`)
			require.Contains(t, notes, "helm get values nullify --revision <n> --namespace nullify --kube-context prod")
			require.Contains(t, notes, tt.wantMasked)
		})
	}
}

// TestResumeRefusesTheMask continues an upgrade that a CLI without the check
// started.
func TestResumeRefusesTheMask(t *testing.T) {
	masked := writeOverlay(t, "a: {password: "+redacted+"}\n")
	for _, tt := range []struct {
		name    string
		journal journal
		wantErr error
		want    string
	}{
		{name: "a values file, before helm upgrade", journal: journal{Values: []string{masked}}, wantErr: ErrInvalidOption, want: "a.password.*Do not continue the unfinished upgrade: end it with " + startAndUnlock},
		{name: "--set, before helm upgrade", journal: journal{Set: []string{"b=1,a.password=" + redacted}}, wantErr: ErrInvalidOption, want: "a.password.*Do not continue"},
		{name: "a killed run that did not start helm", journal: journal{Set: []string{"a.password=" + redacted}, Killed: true, BackupDir: "/backup", FromRevision: 3, FromDeployed: "2026-12-01T00:00:00Z"},
			wantErr: ErrInvalidOption, want: "Do not continue the unfinished upgrade: end it with " + startAndUnlock},
		{name: "a killed run that started helm", journal: journal{Set: []string{"a.password=" + redacted}, Killed: true, BackupDir: "/backup", Steps: []journalStep{{Name: stepBackup, State: stepDone}, {Name: stepUpgrade, State: stepStarted}}},
			wantErr: ErrInvalidOption, want: "Do not continue the unfinished upgrade: revert data and chart with nullify selfhosted rollback --backup /backup"},
		{name: "a run that failed in helm upgrade", journal: journal{Set: []string{"a.password=" + redacted}, BackupDir: "/backup", Steps: []journalStep{{Name: stepBackup, State: stepDone}, {Name: stepUpgrade, State: stepFailed}}},
			wantErr: ErrInvalidOption, want: "Do not continue the unfinished upgrade: revert data and chart with nullify selfhosted rollback --backup /backup .*, or end it with " + startAndUnlock + ". That is not safe here: it starts the workloads, and the databases can be half migrated"},
		{name: "a killed run without a backup or a revision", journal: journal{Set: []string{"a.password=" + redacted}, Killed: true},
			wantErr: ErrInvalidOption, want: "Do not continue the unfinished upgrade: see nullify selfhosted maintenance status"},
		{name: "after helm upgrade", journal: journal{Values: []string{masked}, Steps: []journalStep{{Name: stepUpgrade, State: stepDone}}}},
		{name: "real values", journal: journal{Set: []string{"a.password=credential-1"}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			tt.journal.Operation, tt.journal.State = operationUpgrade, journalFailed
			fakeTools(t, []response{{match: "kubectl*get configmap nullify-maintenance*", out: journalConfigMap(t, tt.journal)},
				{match: "helm*status*", out: `{"version":3,"info":{"last_deployed":"2026-12-01T00:00:00Z"}}`}})

			_, err := resumableJournal(t.Context(), testKube(), operationUpgrade)

			require.ErrorIs(t, err, tt.wantErr)
			require.Regexp(t, tt.want, fmt.Sprint(err))
		})
	}
}

// TestValuesFromAPipe gives the values as <(command) does: the content can be
// read only once.
func TestValuesFromAPipe(t *testing.T) {
	const content = "a: {password: credential-1}\n"
	for _, tt := range []struct {
		name    string
		command []string
		wantErr error
		reads   []string
	}{
		{name: "config render", command: []string{"config", "render"}, reads: []string{content, content}},
		{name: "the preview of upgrade", command: []string{"upgrade"}, reads: []string{content, content}},
		{name: "upgrade --apply", command: []string{"upgrade", "--apply"}, wantErr: ErrInvalidOption},
	} {
		t.Run(tt.name, func(t *testing.T) {
			reader, writer, err := os.Pipe()
			require.NoError(t, err)
			defer func() { _ = reader.Close() }()
			_, err = writer.WriteString(content)
			require.NoError(t, err)
			require.NoError(t, writer.Close())
			pipe := fmt.Sprintf("/dev/fd/%d", reader.Fd())
			s := &settings{values: []string{pipe}}
			root := &cobra.Command{Use: "nullify"}
			root.AddCommand(New(Options{}))
			cmd, flags, err := root.Find(append([]string{"selfhosted"}, tt.command...))
			require.NoError(t, err)
			require.NoError(t, cmd.ParseFlags(flags))
			cmd.SetContext(t.Context())

			restore, err := s.copyPipes(cmd)

			require.ErrorIs(t, err, tt.wantErr)
			var reads []string
			for range tt.reads {
				reads = append(reads, string(mustRead(t, s.values[0])))
			}
			require.Equal(t, tt.reads, reads)
			private := s.values[0]
			restore()
			require.Equal(t, private == pipe, tt.wantErr != nil)
			require.NoDirExists(t, filepath.Join(os.TempDir(), filepath.Base(filepath.Dir(private))))
			require.Equal(t, []string{pipe}, s.values)
		})
	}
}

// TestConfigShowMasksNoAnswerOfSetup makes the values of each choice that setup
// offers. Setup puts the credentials in Secrets, so config show masks nothing.
func TestConfigShowMasksNoAnswerOfSetup(t *testing.T) {
	for _, platform := range platforms {
		for name, choices := range profileCases(platform) {
			t.Run(platform+"/"+strings.ReplaceAll(name, ",", "+"), func(t *testing.T) {
				a := &answers{platform: platform, output: filepath.Join(t.TempDir(), "values.yaml")}
				if choices["profile"] == "airgapped" {
					a.objectStoreCIDRs = []string{"10.20.0.0/24"}
				}
				answerAll(t, a, choices)
				require.NoError(t, valuesInit(testKube(), nil, &bytes.Buffer{}, a))
				want, err := readValuesFiles([]string{a.output})
				require.NoError(t, err)
				got, err := readValuesFiles([]string{a.output})
				require.NoError(t, err)

				require.Equal(t, want, maskValues(got))
			})
		}
	}
}

func TestMaskValuesKeepsWhatIsNoCredential(t *testing.T) {
	for _, tt := range []struct{ name, plain, credential string }{
		{name: "an address", plain: `{"advanced":{"images":{"pullCredentials":{"tokenServiceURL":"https://dist.acme.example"}}}}`,
			credential: `{"advanced":{"images":{"pullCredentials":{"tokenServiceURL":"https://user:canary@dist.acme.example"}}}}`},
		{name: "times and limits", plain: `{"advanced":{"aiGateway":{"maxTokens":32000,"tokenTTL":"20m"},"gitmirror":{"tokenLifetime":"24h"},"identity":{"session":{"accessTokenTTL":"1h"}}}}`,
			credential: `{"advanced":{"aiGateway":{"token":"canary"},"api":{"env":{"WEBHOOK_TOKEN_URL":"https://hooks.acme.example/canary"}}}}`},
		{name: "names of Secrets", plain: `{"advanced":{"sbom":{"registryAuthSecret":"a","imageMirror":{"credentialsSecret":"b"}},"sandbox":{"firecracker":{"clientCertSecret":"c"}},"tenants":[{"azureAppSecret":"d"}]},` +
			`"observability":{"otlp":{"tls":{"clientSecret":"e"}}},"postgresql":{"external":{"bootstrap":{"masterSecret":"f","masterPasswordSecretArn":"arn:aws:secretsmanager:us-east-1:111122223333:secret:g"}}}}`,
			credential: `{"observability":{"clientSecret":"canary"}}`},
		{name: "a kind of sign-in", plain: `{"advanced":{"cloud":{"aws":{"credentials":"webIdentity"}}},"postgresql":{"cloudnativepg":{"backup":{"credentials":"workloadIdentity"}}}}`,
			credential: `{"advanced":{"cloud":{"aws":{"credentials":"canary"}}}}`},
		{name: "a variable of Dex", plain: `{"identity":{"dex":{"connectors":[{"config":{"clientSecret":"$GITLAB_CLIENT_SECRET","bindPW":"${LDAP_PASSWORD}"}}]}}}`,
			credential: `{"identity":{"dex":{"connectors":[{"config":{"clientSecret":"$canary"}}]}}}`},
		{name: "a name in an environment", plain: `{"advanced":{"api":{"env":{"SECRETS_BUCKET_NAME":"secrets","DB_PASSWORD_FILE":"/etc/db"}}}}`,
			credential: `{"advanced":{"api":{"env":{"DB_PASSWORD":"$CANARY","API_TOKENS":"canary"}}}}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, mustMap(t, tt.plain), maskValues(mustMap(t, tt.plain)))

			masked := maskValues(mustMap(t, tt.credential))
			require.NotContains(t, strings.ToLower(fmt.Sprint(masked)), "canary")
			require.NotEmpty(t, maskedKeys("", masked))
		})
	}
}
