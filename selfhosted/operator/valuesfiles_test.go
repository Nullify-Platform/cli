package operator

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// eksOverlay is the shape of the values that the Terraform module for eks
// writes: the infrastructure, and nothing about the domain, source control
// or AI.
const eksOverlay = `platform: eks
advanced:
  keys: {provider: awsKms, awsKms: {keyArn: arn:aws:kms:us-east-1:111111111111:key/k}}
  workloadIdentity: {aws: {roleArn: arn:aws:iam::111111111111:role/r}}
  jobs: {sandbox: {securityGroupIds: [sg-0123456789abcdef0]}}
ingress:
  className: alb
  allowFrom:
  - ipBlock: {cidr: 10.0.1.0/24}
  - ipBlock: {cidr: 10.0.2.0/24}
exposure:
  webhooks:
    host: hooks.acme.example
    allowFrom:
    - ipBlock: {cidr: 10.0.3.0/24}
objectStore:
  mode: external
  bucketPrefix: acme-nullify
  external: {provider: s3, region: us-east-1, auth: workloadIdentity, createBuckets: false}
postgresql:
  mode: external
  external: {provider: aurora, host: db.acme.example, port: 5432, auth: rdsIam, awsRegion: us-east-1, ownerUser: nullify_owner, provision: false, sslMode: verify-full}
`

func writeOverlay(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "values-infra.yaml")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func TestPrefillFromValues(t *testing.T) {
	var values map[string]any
	require.NoError(t, yaml.Unmarshal([]byte(eksOverlay), &values))
	a := &answers{postgresHost: "flag.acme.example"}

	a.prefillFromValues(values)

	require.Equal(t, "eks", a.platform)
	require.Equal(t, "external", a.postgresMode)
	require.Equal(t, "aurora", a.postgresProvider)
	require.Equal(t, "rdsIam", a.postgresAuth)
	require.Equal(t, "flag.acme.example", a.postgresHost, "a flag wins over the files")
	require.Equal(t, "5432", a.postgresPort)
	require.Equal(t, "false", a.postgresProvision)
	require.Equal(t, "workloadIdentity", a.storeAuth)
	require.Equal(t, "acme-nullify", a.bucketPrefix)
	require.Equal(t, "alb", a.ingressClass)
	require.Equal(t, "10.0.1.0/24,10.0.2.0/24", a.ingressPeerCIDRs)
	require.Equal(t, "hooks.acme.example", a.webhookHost)
	require.True(t, a.valuesAnswered["ingress-peer-namespace"], "a peer list answers the namespace question too")
}

func TestServerValuesAnswerOnlyWithConfiguredRanges(t *testing.T) {
	for _, tt := range []struct {
		server string
		flag   string
		value  string
	}{
		{"bitbucketDataCenter", "scm-host", "bitbucket.example.com"},
		{"azureDevOpsServer", "azure-collection-url", "https://azure.example.com/DefaultCollection"},
	} {
		t.Run(tt.server, func(t *testing.T) {
			files := map[string]any{}
			path := "advanced.scm." + tt.server
			setPath(files, path+".hosts", []any{})
			setPath(files, path+".privateCIDRs", []any{})
			a := &answers{}
			a.prefillFromValues(files)
			require.False(t, a.valuesAnswered[tt.flag])

			setPath(files, path+".privateCIDRs", []any{"10.20.0.0/24"})
			a.prefillFromValues(files)
			require.True(t, a.valuesAnswered[tt.flag])
			require.Empty(t, *a.answerFields()[tt.flag])
			require.Equal(t, "10.20.0.0/24", a.scmCIDRs)

			cmd := &cobra.Command{}
			answerFlags(cmd.Flags(), a)
			require.NoError(t, cmd.Flags().Set(tt.flag, tt.value))
			a.prefillFromValues(files)
			require.Equal(t, tt.value, *a.answerFields()[tt.flag])
			wizard := map[string]any{}
			setPath(wizard, path+".privateCIDRs", a.serverCIDRs())
			require.Empty(t, a.flagOverrides(cmd.Flags(), files, wizard))
		})
	}
}

// setupWithFlags returns a setup run whose answer flags are parsed from args.
// The cluster answers with the responses.
func setupWithFlags(t *testing.T, responses []response, args ...string) *setupRun {
	t.Helper()
	fakeTools(t, responses)
	cmd := &cobra.Command{}
	cmd.SetErr(&bytes.Buffer{})
	a := &answers{}
	answerFlags(cmd.Flags(), a)
	secretInputFlags(cmd.Flags(), a)
	require.NoError(t, cmd.Flags().Parse(args))
	r := &setupRun{cmd: cmd, a: a, k: &kube{namespace: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}}
	t.Cleanup(r.close)
	return r
}

var eksAnswerFlags = []string{
	"--domain", "acme.example", "--tls-mode", "upstream", "--ai-providers", "fireworks", "--fireworks-api-key", "fw-key",
	"--dex-github-org", "acme", "--github-app-id", "1", "--github-client-id", "Iv1", "--github-owner-id", "2", "--github-installation-id", "101",
	"--github-private-key", "file:app.pem", "--github-webhook-secret", "hook", "--github-client-secret", "client",
	"--admin-email", "admin@acme.example", "--kube-api-cidrs", "10.0.0.1/32", "--postgres-temporal-password", "temporal",
}

func TestSetupValuesFilesComeAfterTheAnswers(t *testing.T) {
	overlay := writeOverlay(t, eksOverlay)
	r := setupWithFlags(t, nil, append(eksAnswerFlags, "--object-store-region", "eu-west-1")...)

	files, err := r.answerValues(t.Context(), []string{overlay})
	require.NoError(t, err)

	require.Len(t, files, 3)
	require.Equal(t, overlay, files[1], "the files of -f come after the values of the answers")
	wizard, err := readValuesFiles(files[:1])
	require.NoError(t, err)
	require.Equal(t, "acme.example", wizard["domain"])
	providers, _ := valuesAt(wizard, "ai.providers")
	require.Equal(t, "fireworks", asMap(providers.([]any)[0])["type"])
	flags, err := readValuesFiles(files[2:])
	require.NoError(t, err)
	region, _ := valuesAt(flags, "objectStore.external.region")
	require.Equal(t, "eu-west-1", region, "a flag that a file also sets wins over the file")

	var names []string
	for _, spec := range r.a.secrets() {
		names = append(names, spec.name)
	}
	require.ElementsMatch(t, []string{githubAppSecret, dexConnectorSecret, aiSecret, "nullify-temporal-postgres"}, names, "rdsIam and workload identity need no Secret, but Temporal signs in with a password")
}

func TestSetupMakesNoSecretThatTheFilesReplace(t *testing.T) {
	overlay := writeOverlay(t, eksOverlay+"github:\n  existingSecret: acme-github-app\n")
	r := setupWithFlags(t, nil, eksAnswerFlags...)

	_, err := r.answerValues(t.Context(), []string{overlay})
	require.NoError(t, err)

	for _, spec := range r.a.secrets() {
		require.NotEqual(t, githubAppSecret, spec.name)
	}
}

// TestSetupMakesTheSecretOfAChangedAnswer runs setup again after a run that
// finished the step secrets.
func TestSetupMakesTheSecretOfAChangedAnswer(t *testing.T) {
	first := []string{githubAppSecret, dexConnectorSecret, aiSecret, "nullify-temporal-postgres"}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	appKey := encodeRSAKeyPEM(t, key)
	flags := append(slices.Clone(eksAnswerFlags), "--github-app-slug", "nullify", "--github-owner-type", "Organization")
	flags[slices.Index(flags, "--github-private-key")+1] = "file:" + writeRSAKey(t, key)
	made := []response{
		secretGetResponse(githubAppSecret, map[string]string{"private-key": appKey, "webhook-secret": "hook", "client-secret": "client"}),
		secretGetResponse(dexConnectorSecret, map[string]string{"GITHUB_CLIENT_SECRET": "client"}),
		secretGetResponse(aiSecret, map[string]string{"fireworks-api-key": "fw-key"}),
		secretGetResponse("nullify-temporal-postgres", map[string]string{temporalPasswordKey: "temporal"}),
	}
	for _, name := range first {
		made = append(made, response{match: "kubectl*get secret " + name + " *", out: "secret/" + name + "\n"})
	}
	made = append(made, response{match: "kubectl*create secret generic " + postgresSecretName + " *", out: "secret/" + postgresSecretName + " created\n"})
	tests := []struct {
		name    string
		args    []string
		want    []string
		creates bool
	}{
		{name: "the same answers", want: first},
		{name: "a password where the first run used IAM", args: []string{"--postgres-auth", "password", "--postgres-provision", "true", "--postgres-owner-password", "owner"}, want: []string{postgresSecretName}, creates: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := setupWithFlags(t, made, append(slices.Clone(flags), tt.args...)...)
			r.state = &setupState{Steps: map[string]string{setupStepSecrets: stepDone}}

			_, err := r.answerValues(t.Context(), []string{writeOverlay(t, eksOverlay)})
			require.NoError(t, err)

			var names []string
			for _, spec := range r.a.secrets() {
				names = append(names, spec.name)
			}
			require.ElementsMatch(t, tt.want, names)
			require.Equal(t, tt.creates, r.a.createSecrets)
			require.Equal(t, tt.creates, !r.state.done(setupStepSecrets))
		})
	}
}

func TestSetupAsksOnlyWhatTheFilesDoNotAnswer(t *testing.T) {
	overlay := writeOverlay(t, eksOverlay)
	r := setupWithFlags(t, nil)

	_, err := r.answerValues(t.Context(), []string{overlay})

	require.ErrorIs(t, err, ErrInvalidOption)
	for _, flag := range []string{"--domain", "--github-app-id", "--admin-email", "--kube-api-cidrs"} {
		require.ErrorContains(t, err, flag)
	}
	for _, flag := range []string{"--postgres-host", "--bucket-prefix", "--ingress-peer-cidrs", "--postgres-aws-region", "--object-store-region"} {
		require.NotContains(t, err.Error(), flag)
	}
	require.ErrorContains(t, err, "set them in your -f values files")
}

var kubeAPIResponses = []response{
	{match: "kubectl --namespace default get service kubernetes -o json", out: `{"spec":{"clusterIP":"172.20.0.1","clusterIPs":["172.20.0.1","fd00::1"]}}`},
	{match: "kubectl --namespace default get endpointslices --selector kubernetes.io/service-name=kubernetes -o json",
		out: `{"items":[{"endpoints":[{"addresses":["10.0.36.112"]},{"addresses":["10.0.38.89"]}]}]}`},
}

func TestSetupDetectsTheKubernetesAPIAddresses(t *testing.T) {
	overlay := writeOverlay(t, eksOverlay)
	flags := slices.DeleteFunc(slices.Clone(eksAnswerFlags), func(arg string) bool { return arg == "--kube-api-cidrs" || arg == "10.0.0.1/32" })
	r := setupWithFlags(t, kubeAPIResponses, flags...)

	_, err := r.answerValues(t.Context(), []string{overlay})

	require.NoError(t, err)
	require.Equal(t, "172.20.0.1/32,fd00::1/128,10.0.36.112/32,10.0.38.89/32", r.a.kubeAPICIDRs)
	require.Contains(t, r.cmd.ErrOrStderr().(*bytes.Buffer).String(), "detected from the kubernetes Service")
}

// vpcCNIAlone are the answers of a cluster whose only network plugin is the
// Amazon VPC CNI with network policy on.
var vpcCNIAlone = []response{
	{match: "kubectl*get pods --all-namespaces --output=jsonpath*", out: "aws-node-7xk2p\naws-node\naws-eks-nodeagent\ncoredns-5d78c9869d-abcde\ncoredns\n"},
	{match: "kubectl*get daemonset aws-node*", out: awsNode("true", "true")},
	{match: "kubectl*get configmap amazon-vpc-cni*", out: vpcCNIConfigMap("true")},
}

// withPlugin are the answers of a cluster that runs the pods and containers
// of names next to the Amazon VPC CNI.
func withPlugin(names string) []response {
	cluster := slices.Clone(vpcCNIAlone)
	cluster[0].out += names
	return cluster
}

// TestSetupNeedsTheSandboxNetworkOnEKS proves that setup without a terminal
// stops with the refusal of the chart, unless a flag or a values file says
// what keeps the sandbox Pods from the nodes, and that it refuses
// coversNodeAddresses where the Amazon VPC CNI runs alone.
func TestSetupNeedsTheSandboxNetworkOnEKS(t *testing.T) {
	const (
		eks     = "platform: eks\ningress: {className: alb, allowFrom: [{ipBlock: {cidr: 10.0.1.0/24}}]}\nexposure: {webhooks: {allowFrom: [{ipBlock: {cidr: 10.0.3.0/24}}]}}\npostgresql: {mode: internal}\nobjectStore: {mode: internal}\n"
		groups  = "advanced.jobs.sandbox.securityGroupIds"
		covered = "advanced.networkPolicy.coversNodeAddresses"
	)
	for _, tt := range []struct {
		name    string
		cluster []response
		values  string
		flags   []string
		want    map[string]any
		wantErr error
		message string
	}{
		{name: "no answer", values: eks, wantErr: ErrInvalidOption, message: sandboxNetworkRefusal},
		{name: "the network does not cover the nodes", values: eks, flags: []string{"--network-policy-covers-nodes", "false"}, wantErr: ErrInvalidOption, message: sandboxNetworkRefusal},
		{name: "a file says that the network does not cover the nodes", values: eks + "advanced: {networkPolicy: {coversNodeAddresses: false}}\n", wantErr: ErrInvalidOption, message: sandboxNetworkRefusal},
		{name: "not a security group", values: eks, flags: []string{"--sandbox-security-group-ids", "sandbox"}, wantErr: ErrInvalidOption, message: "--sandbox-security-group-ids"},
		{name: "security groups in a flag", values: eks, flags: []string{"--sandbox-security-group-ids", "sg-0a, sg-0b"}, want: map[string]any{groups: []any{"sg-0a", "sg-0b"}, covered: nil}},
		{name: "security groups in a file", values: eks + "advanced: {jobs: {sandbox: {securityGroupIds: [sg-0a]}}}\n", want: map[string]any{groups: []any{"sg-0a"}, covered: nil}},
		{name: "the network covers the nodes, in a flag", values: eks, flags: []string{"--network-policy-covers-nodes", "true"}, want: map[string]any{groups: nil, covered: true}},
		{name: "the network covers the nodes, in a file", values: eks + "advanced: {networkPolicy: {coversNodeAddresses: true}}\n", want: map[string]any{groups: nil, covered: true}},
		{name: "the Cilium policies of the chart", values: eks + "advanced: {networkPolicy: {fqdnPolicies: cilium}}\n", want: map[string]any{groups: nil, covered: nil}},
		{name: "the VPC CNI alone, the network covers the nodes in a flag", cluster: vpcCNIAlone, values: eks, flags: []string{"--network-policy-covers-nodes", "true"}, wantErr: ErrInvalidOption, message: vpcCNIAloneRefusal},
		{name: "the VPC CNI alone, the network covers the nodes in a file", cluster: vpcCNIAlone, values: eks + "advanced: {networkPolicy: {coversNodeAddresses: true}}\n", wantErr: ErrInvalidOption, message: vpcCNIAloneRefusal},
		{name: "Calico next to the VPC CNI", cluster: withPlugin("calico-node-4k2xv\ncalico-node\n"), values: eks, flags: []string{"--network-policy-covers-nodes", "true"}, want: map[string]any{groups: nil, covered: true}},
		{name: "Cilium next to the VPC CNI", cluster: withPlugin("cilium-7q9wd\ncilium-agent\n"), values: eks, flags: []string{"--network-policy-covers-nodes", "true"}, want: map[string]any{groups: nil, covered: true}},
		{name: "the VPC CNI alone, the Cilium policies of the chart", cluster: vpcCNIAlone, values: eks + "advanced: {networkPolicy: {fqdnPolicies: cilium}}\n", wantErr: ErrInvalidOption, message: vpcCNIAloneRefusal},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := setupWithFlags(t, tt.cluster, append(slices.Clone(eksAnswerFlags), tt.flags...)...)

			files, err := r.answerValues(t.Context(), []string{writeOverlay(t, tt.values)})

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, fmt.Sprint(err), tt.message)
			merged, err := readValuesFiles(files)
			require.NoError(t, err)
			for path, want := range tt.want {
				got, _ := valuesAt(merged, path)
				require.Equal(t, want, got, path)
			}
		})
	}
}

func TestDetectKubeAPIKeepsTheFlag(t *testing.T) {
	fakeTools(t, kubeAPIResponses)
	a := &answers{kubeAPICIDRs: "10.0.0.0/16"}

	a.detectKubeAPI(t.Context(), &kube{namespace: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}, &bytes.Buffer{})

	require.Equal(t, "10.0.0.0/16", a.kubeAPICIDRs)
}

func TestDetectKubeAPIFailureLeavesTheQuestion(t *testing.T) {
	fakeTools(t, nil)
	a := &answers{}
	var out bytes.Buffer

	a.detectKubeAPI(t.Context(), &kube{namespace: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}, &out)

	require.Empty(t, a.kubeAPICIDRs)
	require.Contains(t, out.String(), "not detected")
}

func TestSetupAddsTheServiceAddressToTheCIDRsOfTheFiles(t *testing.T) {
	overlay := writeOverlay(t, eksOverlay+"\n")
	subnets := writeOverlay(t, "advanced: {networkPolicy: {kubeAPICIDRs: [10.0.32.0/20]}}\n")
	flags := slices.DeleteFunc(slices.Clone(eksAnswerFlags), func(arg string) bool { return arg == "--kube-api-cidrs" || arg == "10.0.0.1/32" })
	r := setupWithFlags(t, kubeAPIResponses, flags...)

	files, err := r.answerValues(t.Context(), []string{overlay, subnets})

	require.NoError(t, err)
	merged, err := readValuesFiles(files)
	require.NoError(t, err)
	cidrs, _ := valuesAt(merged, "advanced.networkPolicy.kubeAPICIDRs")
	require.Equal(t, []any{"10.0.32.0/20", "172.20.0.1/32", "fd00::1/128"}, cidrs)
}

func TestRolesOfTheValuesFiles(t *testing.T) {
	const mapped = "identity: {roleMapping: [{group: admins, role: admin}, {group: security, role: auditor}]}\n"
	group := func(name, role string) map[string]any { return map[string]any{"group": name, "role": role} }
	for _, tt := range []struct {
		name         string
		files        string
		args         []string
		wantRole     string
		wantAnswered bool
		wantMapping  any
	}{
		{name: "no identity in the files", files: "domain: a.example\n"},
		{name: "a default role", files: "identity: {defaultRole: member}\n", wantRole: "member"},
		{name: "a mapping without a default role", files: mapped, wantRole: defaultRoleNone, wantAnswered: true},
		{name: "a member group beside the groups of the files", files: mapped, args: []string{"--member-group", "developers"}, wantRole: defaultRoleNone, wantAnswered: true,
			wantMapping: []any{group("admins", "admin"), group("security", "auditor"), group("developers", "member")}},
		{name: "another administrator group", files: mapped, args: []string{"--admin-group", "owners", "--member-group", "developers"}, wantRole: defaultRoleNone, wantAnswered: true,
			wantMapping: []any{group("security", "auditor"), group("owners", "admin"), group("developers", "member")}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var files map[string]any
			require.NoError(t, yaml.Unmarshal([]byte(tt.files), &files))
			r := setupWithFlags(t, nil, tt.args...)

			r.a.prefillFromValues(files)
			overrides := r.a.flagOverrides(r.cmd.Flags(), files, map[string]any{})

			require.Equal(t, tt.wantRole, r.a.defaultRole)
			require.Equal(t, tt.wantAnswered, r.a.valuesAnswered["member-group"])
			mapping, _ := valuesAt(overrides, roleMappingPath)
			require.Equal(t, tt.wantMapping, mapping)
		})
	}
}
