package operator

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/release"
)

func nodeWith(providerID string, labels ...string) node {
	var n node
	n.Spec.ProviderID = providerID
	n.Metadata.Labels = map[string]string{}
	for _, label := range labels {
		n.Metadata.Labels[label] = "x"
	}
	return n
}

func TestPlatformOf(t *testing.T) {
	for _, tt := range []struct {
		name          string
		node          node
		platform      string
		cloud         string
		wantNoCloudOK bool
	}{
		{name: "eks", node: nodeWith("aws:///us-east-1a/i-1", "eks.amazonaws.com/nodegroup"), platform: "eks", cloud: "aws"},
		{name: "self-managed on aws", node: nodeWith("aws:///us-east-1a/i-1"), platform: "onprem", cloud: "aws"},
		{name: "gke", node: nodeWith("gce://project/zone/vm", "cloud.google.com/gke-nodepool"), platform: "gke", cloud: "gcp"},
		{name: "aks", node: nodeWith("azure:///subscriptions/x", "kubernetes.azure.com/agentpool"), platform: "aks", cloud: "azure"},
		{name: "oke", node: nodeWith("oci://ocid1.instance", "oci.oraclecloud.com/fault-domain"), platform: "oke", cloud: "oci"},
		{name: "iks", node: nodeWith("ibm://account///zone/id", "ibm-cloud.kubernetes.io/worker-id"), platform: "iks", cloud: "ibm"},
		{name: "ack", node: nodeWith("alicloud://cn-hangzhou.i-1", "alibabacloud.com/nodepool-id"), platform: "ack", cloud: "alibaba"},
		{name: "openshift on aws", node: nodeWith("aws:///us-east-1a/i-1", "node.openshift.io/os_id"), platform: "openshift", cloud: "aws"},
		{name: "kind", node: nodeWith("kind://docker/kind/kind-control-plane"), platform: "onprem", cloud: ""},
		{name: "bare metal", node: nodeWith(""), platform: "onprem", cloud: ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			platform, cloud := platformOf(nodeList{Items: []node{tt.node}})
			require.Equal(t, tt.platform, platform)
			require.Equal(t, tt.cloud, cloud)
		})
	}
}

func TestLoadBalancerInternal(t *testing.T) {
	lb := func(annotations map[string]string, ips ...string) loadBalancerService {
		var s loadBalancerService
		s.Metadata.Annotations = annotations
		for _, ip := range ips {
			s.Status.LoadBalancer.Ingress = append(s.Status.LoadBalancer.Ingress, struct {
				IP       string `json:"ip"`
				Hostname string `json:"hostname"`
			}{IP: ip})
		}
		return s
	}
	require.True(t, lb(map[string]string{"networking.gke.io/load-balancer-type": "Internal"}).internal())
	require.True(t, lb(map[string]string{"service.beta.kubernetes.io/aws-load-balancer-scheme": "internal"}).internal())
	require.True(t, lb(nil, "10.0.0.5").internal())
	require.False(t, lb(nil, "203.0.113.9").internal())
	require.False(t, lb(nil).internal())
}

func TestChartRules(t *testing.T) {
	for _, tt := range []struct {
		name   string
		values map[string]any
		want   string
	}{
		{name: "accepted", values: map[string]any{"tls": map[string]any{"mode": "certManager", "certManagerIssuer": "letsencrypt"}}},
		{name: "cert-manager without issuer", values: map[string]any{"ingress": map[string]any{"mode": "ingress"}, "tls": map[string]any{"mode": "certManager"}}, want: "tls.mode=certManager needs tls.certManagerIssuer"},
		{name: "network policy off", values: map[string]any{"advanced": map[string]any{"networkPolicy": map[string]any{"enabled": false}}}, want: "advanced.networkPolicy.enabled=false is not supported"},
		{name: "grace period", values: map[string]any{"advanced": map[string]any{"pipelineworker": map[string]any{"terminationGracePeriodSeconds": 30}}}, want: "at least 990"},
		{name: "postgres auth", values: map[string]any{"postgresql": map[string]any{"mode": "external", "external": map[string]any{"host": "db", "auth": "cloudSqlIam"}}},
			want: "postgresql.external.auth=cloudSqlIam is not supported yet"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := refuseChartRules(withAdmin(tt.values))
			if tt.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrChartRefuses)
			require.ErrorContains(t, err, tt.want)
		})
	}
}

// TestChartRulesMatchTheChart checks that each message of chartRules is a
// message of the chart. NULLIFY_CHART_DIR names the chart directory.
func TestChartRulesMatchTheChart(t *testing.T) {
	dir := os.Getenv("NULLIFY_CHART_DIR")
	if dir == "" {
		t.Skip("NULLIFY_CHART_DIR is not set")
	}
	var templates strings.Builder
	err := filepath.WalkDir(filepath.Join(dir, "templates"), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(path)
		templates.Write(raw)
		return err
	})
	require.NoError(t, err)
	verb := regexp.MustCompile(`%[sdvq]`)
	for _, rule := range chartRules {
		head := verb.Split(rule.format, -1)[0]
		require.Contains(t, templates.String(), head, "the chart has no refusal %q", rule.format)
	}
	require.Contains(t, templates.String(), sandboxNetworkRefusal)
}

func TestConfirmDestructive(t *testing.T) {
	const (
		value  = "nullify/acme@3f2a9c1b"
		target = "release acme in namespace nullify of cluster context east"
	)
	noInput, err := os.Open(os.DevNull)
	require.NoError(t, err)
	t.Cleanup(func() { _ = noInput.Close() })
	for _, tt := range []struct {
		name    string
		in      io.Reader
		given   string
		yes     bool
		uid     response
		wantErr error
		// want is in the error, and wantPrompt in the prompt.
		want, wantPrompt string
		// printed reports that the message or the prompt gives the value.
		printed bool
	}{
		{name: "the flag names the install", in: noInput, given: value, yes: true},
		{name: "the release name alone, which every install shares", in: noInput, given: "acme", yes: true, wantErr: ErrInvalidOption, printed: true,
			want: "--confirm-release acme is no longer enough, because most installs share the release name. The value now names one install, here " + target + ". Nothing changed. If you mean this install, run: nullify selfhosted uninstall --apply --purge --confirm-release " + value},
		{name: "the value of another cluster", in: noInput, given: "nullify/acme@99999999", yes: true, wantErr: ErrInvalidOption, want: "without --apply: the preview shows"},
		{name: "--yes does not confirm", in: strings.NewReader(""), yes: true, wantErr: ErrNotConfirmable, want: target},
		{name: "a standard input that is not a terminal", in: noInput, wantErr: ErrNotConfirmable, want: "without --apply: the preview shows"},
		{name: "the typed value", in: strings.NewReader(value + "\n"), wantPrompt: target, printed: true},
		{name: "the typed release name", in: strings.NewReader("acme\n"), wantErr: ErrNotConfirmed, wantPrompt: target, printed: true},
		{name: "a cluster that does not answer", in: noInput, given: value, uid: response{match: "kubectl*get namespace nullify *", exit: 1, stderr: "i/o timeout"}, wantErr: ErrClusterUnreachable},
		{name: "an account that reads only the release namespace", in: noInput, given: value, uid: response{match: "kubectl*get namespace kube-system *", exit: 1, stderr: "Forbidden"}},
		{name: "an account that cannot read the release namespace", in: noInput, given: value, uid: response{match: "kubectl*get namespace nullify *", exit: 1, stderr: "Forbidden"}, wantErr: ErrCommand, want: "your account needs get on this namespace"},
		{name: "a cluster without the release namespace", in: noInput, given: value, uid: response{match: "kubectl*get namespace nullify *"}, wantErr: ErrNamespaceMissing, want: "kubectl --context east create namespace nullify"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{tt.uid})
			var stderr bytes.Buffer
			k := &kube{context: "east", namespace: "nullify", release: "acme", command: "nullify selfhosted uninstall", commandLine: "nullify selfhosted uninstall --apply --purge", stderr: &stderr}

			err := confirmDestructive(t.Context(), k, tt.in, tt.yes, tt.given, "Purge")

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, fmt.Sprint(err), tt.want)
			require.Contains(t, stderr.String(), tt.wantPrompt)
			require.Equal(t, tt.printed, strings.Contains(fmt.Sprint(err)+stderr.String(), value))
		})
	}
}

func TestCommandLine(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "switches, names and files", args: []string{"--apply", "--wait=false", "--release", "acme", "--values", "a b.yaml", "--values", "it's.yaml"},
			want: `nullify selfhosted upgrade --apply --release acme --values 'a b.yaml' --values 'it'\''s.yaml' --wait=false`},
		{name: "the earlier confirmation", args: []string{"--confirm-release", "acme"}, want: "nullify selfhosted upgrade"},
		{name: "a chart value", args: []string{"--set", "ai.key=example-password"}, want: "nullify selfhosted upgrade --set 'ai.key=<value>'"},
		{name: "a chart value without its key", args: []string{"--set", "example-password"}, want: "nullify selfhosted upgrade --set '<value>'"},
		{name: "the API token", args: []string{"--nullify-token", "example-password"}, want: "nullify selfhosted upgrade --nullify-token '<value>'"},
		{name: "the GitHub token", args: []string{"--github-token", "example-password"}, want: "nullify selfhosted upgrade --github-token '<value>'"},
		{name: "a chart address with a login and a signature", args: []string{"--chart", "https://user:example-password@charts.example.com/nullify-1.3.0.tgz?sig=example-password"},
			want: "nullify selfhosted upgrade --chart https://charts.example.com/nullify-1.3.0.tgz"},
		{name: "a chart address with a digest", args: []string{"--chart", "oci://registry.example.com/nullify@sha256:0123"}, want: "nullify selfhosted upgrade --chart oci://registry.example.com/nullify@sha256:0123"},
		{name: "a values address with a token", args: []string{"--values", "https://example.com/values.yaml?token=example-password"}, want: "nullify selfhosted upgrade --values https://example.com/values.yaml"},
		{name: "a reference to a secret", args: []string{"--api-key", "file:key.txt"}, want: "nullify selfhosted upgrade --api-key file:key.txt"},
		{name: "a secret in place of its reference", args: []string{"--api-key", "example-password"}, want: "nullify selfhosted upgrade --api-key '<value>'"},
		{name: "a flag that nobody listed", args: []string{"--added-later", "example-password"}, want: "nullify selfhosted upgrade --added-later '<value>'"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			flags := pflag.NewFlagSet("upgrade", pflag.ContinueOnError)
			flags.Bool("apply", false, "")
			flags.Bool("wait", true, "")
			flags.StringArray("values", nil, "")
			flags.StringArray("set", nil, "")
			for _, name := range []string{"release", "chart", "confirm-release", "nullify-token", "github-token", "added-later"} {
				flags.String(name, "", "")
			}
			var key string
			secretFlag(flags, &key, "api-key", "")
			require.NoError(t, flags.Parse(tt.args))

			require.Equal(t, tt.want, commandLine("nullify selfhosted upgrade", flags))
		})
	}
}

func TestUpgradePath(t *testing.T) {
	index := &release.Index{Releases: []release.IndexEntry{
		{Version: "1.0.0"},
		{Version: "1.1.0"},
		{Version: "1.2.0", MinUpgradeFrom: "1.1.0"},
		{Version: "2.0.0", MinUpgradeFrom: "1.2.0", SecurityFix: true},
	}}
	require.Equal(t, []string{"1.1.0", "1.2.0", "2.0.0"}, upgradePath(index, "1.0.0"))
	require.Equal(t, []string{"1.2.0", "2.0.0"}, upgradePath(index, "1.1.0"))
	require.Equal(t, []string{"2.0.0"}, upgradePath(index, "1.2.0"))
	require.Empty(t, upgradePath(index, "2.0.0"))
}

func TestOutcomeError(t *testing.T) {
	err := error(&outcomeError{code: ExitUpdateAvailable, err: errors.New("release 2.0.0 is available")})
	require.True(t, isOutcome(err))
	require.False(t, isOutcome(errors.New("x")))
	var coded interface{ ExitCode() int }
	require.ErrorAs(t, err, &coded)
	require.Equal(t, ExitUpdateAvailable, coded.ExitCode())

	sink := &jsonSink{}
	require.True(t, sink.envelope("selfhosted upgrade", err).OK)
	require.False(t, sink.envelope("selfhosted upgrade", errors.New("x")).OK)
}

func testCertificate(t *testing.T, hosts []string, notBefore, notAfter time.Time) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: hosts[0]}, DNSNames: hosts, NotBefore: notBefore, NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestCertificateFileResult(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	wildcard := testCertificate(t, []string{"*.example.com", "example.com"}, now.AddDate(0, -1, 0), now.AddDate(1, 0, 0))
	require.Equal(t, statusPass, certificateFileResult(wildcard, []string{"example.com", "dex.example.com"}, now, testRoots(wildcard)).status)

	other := certificateFileResult(wildcard, []string{"nullify.acme.test"}, now, testRoots(wildcard))
	require.Equal(t, statusFail, other.status)
	require.Contains(t, other.detail, "nullify.acme.test")
	child := certificateFileResult(wildcard, []string{"app.example.com", "dex.app.example.com"}, now, testRoots(wildcard))
	require.Equal(t, "the certificate does not cover dex.app.example.com", child.detail)
	require.Contains(t, child.fix, "names each of these hosts: app.example.com, dex.app.example.com.")

	soon := testCertificate(t, []string{"example.com"}, now.AddDate(0, -1, 0), now.AddDate(0, 0, 5))
	require.Equal(t, statusWarn, certificateFileResult(soon, []string{"example.com"}, now, testRoots(soon)).status)

	expired := testCertificate(t, []string{"example.com"}, now.AddDate(-1, 0, 0), now.AddDate(0, 0, -1))
	require.Equal(t, statusFail, certificateFileResult(expired, []string{"example.com"}, now, testRoots(expired)).status)

	require.Equal(t, statusFail, certificateFileResult([]byte("not pem"), nil, now, nil).status)

	private := certificateFileResult(wildcard, []string{"example.com"}, now, x509.NewCertPool())
	require.Equal(t, statusWarn, private.status)
	require.Contains(t, private.detail, "does not trust the certificate")
	require.Contains(t, private.fix, "intermediate certificates")
}

func testRoots(certificate []byte) *x509.CertPool {
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certificate)
	return roots
}

func TestSetupStateAnswers(t *testing.T) {
	a := &answers{platform: "gke", scm: scmGitLab, gitlabBaseURL: "https://gitlab.example.com", domain: "nullify.example.com", profile: "production",
		webhooks: "direct", objectStoreCIDRs: []string{"10.1.0.0/16"}}
	state := &setupState{}
	state.saveAnswers(a)
	require.Equal(t, "gke", state.Answers["platform"])
	require.Equal(t, "https://gitlab.example.com", state.Answers["gitlab-base-url"])
	for flag := range state.Answers {
		for _, secret := range secretFlags {
			require.NotEqual(t, secret.flag, flag, "saveAnswers kept a secret input")
		}
	}

	restored := &answers{domain: "other.example.com"}
	state.restoreAnswers(restored)
	require.Equal(t, "gke", restored.platform)
	require.Equal(t, scmGitLab, restored.scm)
	require.Equal(t, "https://gitlab.example.com", restored.gitlabBaseURL)
	require.Equal(t, "other.example.com", restored.domain, "a flag of this run wins over the earlier answer")
	require.Equal(t, []string{"10.1.0.0/16"}, restored.objectStoreCIDRs)
}

func TestWebhookExposure(t *testing.T) {
	github := &answers{scm: scmGitHub, webhooks: "direct", domain: "nullify.example.com", platform: "eks"}
	var asked []string
	for _, q := range github.questions() {
		asked = append(asked, q.flag)
	}
	require.Contains(t, asked, "webhook-host")
	require.NotContains(t, asked, "webhook-ingress-class", "eks has a public class")

	github.webhookHost = "hooks.nullify.example.com"
	require.Equal(t, map[string]any{"webhooks": map[string]any{"host": "hooks.nullify.example.com"}}, github.values()["exposure"])
	require.Equal(t, "https://hooks.nullify.example.com", github.webhookOrigin("https://nullify.example.com"))

	relay := &answers{scm: scmGitHub, webhooks: "relay", domain: "nullify.example.com", webhookHost: "hooks.nullify.example.com"}
	require.Nil(t, relay.values()["exposure"])

	server := &answers{scm: scmGitHubEnterprise, githubBaseURL: "https://github.example.com", webhooks: "direct", platform: "onprem"}
	for _, q := range server.questions() {
		require.NotEqual(t, "webhook-host", q.flag, "a server in your network needs no public ingress")
	}

	onprem := &answers{scm: scmGitHub, webhooks: "direct", platform: "onprem"}
	asked = nil
	for _, q := range onprem.questions() {
		asked = append(asked, q.flag)
	}
	require.Contains(t, asked, "webhook-ingress-class")
}

func TestEndpoints(t *testing.T) {
	values := &chartValues{}
	values.facts.PublicURL = map[string]string{"ui": "https://nullify.example.com", "dex": "https://dex.nullify.example.com"}
	list := endpoints(values, &answers{scm: scmGitHub, webhooks: "relay"})
	require.Len(t, list, 2)
	for _, e := range list {
		require.Equal(t, exposurePrivate, e.Exposure)
	}

	values.Exposure.Webhooks.Host = "hooks.nullify.example.com"
	values.Exposure.Webhooks.Public = "auto"
	list = endpoints(values, &answers{scm: scmGitHub, webhooks: "direct"})
	require.Len(t, list, 3)
	require.Equal(t, SetupEndpoint{Name: "webhooks", URL: "https://hooks.nullify.example.com", Exposure: exposurePublic,
		Detail: "only the webhook paths, for the source control service on the internet; every other path is 404"}, list[2])
	require.Equal(t, exposurePrivate, list[0].Exposure)

	values.Webhooks = "relay"
	require.Len(t, endpoints(values, &answers{scm: scmGitHub, webhooks: "relay"}), 2, "the chart makes no public ingress for the relay")
}

func TestConfigPaths(t *testing.T) {
	values := map[string]any{"ingress": map[string]any{"className": "nginx"}}
	setPath(values, "observability.otlp.endpoint", "https://otlp.example.com")
	setPath(values, "ingress.mode", "ingress")
	require.Equal(t, map[string]any{
		"ingress":       map[string]any{"className": "nginx", "mode": "ingress"},
		"observability": map[string]any{"otlp": map[string]any{"endpoint": "https://otlp.example.com"}},
	}, values)
	unsetPath(values, "ingress.className")
	unsetPath(values, "missing.key")
	require.Equal(t, map[string]any{"mode": "ingress"}, values["ingress"])
}

func TestConfigPathsWithDottedKeys(t *testing.T) {
	set := func(values map[string]any, key string) { setPath(values, key, "tasks") }
	for _, tt := range []struct {
		name   string
		key    string
		change func(map[string]any, string)
		want   map[string]any
	}{
		{name: "set a node selector", key: `advanced.jobs.nodeSelector.nullify\.io/pool`, change: set,
			want: map[string]any{"advanced": map[string]any{"jobs": map[string]any{"nodeSelector": map[string]any{"nullify.io/pool": "tasks", "zone": "a"}}}}},
		{name: "unset a node selector", key: `advanced.jobs.nodeSelector.nullify\.io/pool`, change: unsetPath,
			want: map[string]any{"advanced": map[string]any{"jobs": map[string]any{"nodeSelector": map[string]any{"zone": "a"}}}}},
		{name: "set an annotation", key: `ingress.annotations.alb\.ingress\.kubernetes\.io/scheme`, change: set,
			want: map[string]any{
				"advanced": map[string]any{"jobs": map[string]any{"nodeSelector": map[string]any{"nullify.io/pool": "jobs", "zone": "a"}}},
				"ingress":  map[string]any{"annotations": map[string]any{"alb.ingress.kubernetes.io/scheme": "tasks"}},
			}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			values := map[string]any{"advanced": map[string]any{"jobs": map[string]any{"nodeSelector": map[string]any{"nullify.io/pool": "jobs", "zone": "a"}}}}

			tt.change(values, tt.key)

			require.Equal(t, tt.want, values)
		})
	}
}

func TestValidKey(t *testing.T) {
	for _, tt := range []struct {
		key  string
		want bool
	}{
		{key: "features.dast", want: true},
		{key: `advanced.jobs.nodeSelector.nullify\.io/pool`, want: true},
		{key: `a.back\\slash`, want: true},
		{key: ""},
		{key: "features..dast"},
		{key: "a b"},
		{key: `advanced.jobs.nodeSelector.pool\`},
		{key: `advanced.jobs.nodeSelector.my\pool`},
	} {
		t.Run(tt.key, func(t *testing.T) {
			require.Equal(t, tt.want, validKey(tt.key))
		})
	}
}

func TestBackupRecipient(t *testing.T) {
	dir := t.TempDir()
	cert, keyPath, err := newBackupRecipient(dir, "acme", time.Now())
	require.NoError(t, err)
	block, _ := pem.Decode(cert)
	require.NotNil(t, block)
	_, err = x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	info, err := os.Stat(keyPath)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	_, _, err = newBackupRecipient(dir, "acme", time.Now())
	require.ErrorIs(t, err, ErrOutputExists, "setup never replaces a backup key")

	saved, savedPath := savedBackupRecipient(dir)
	require.Equal(t, cert, saved, "a later setup uses the key pair again")
	require.Equal(t, keyPath, savedPath)

	other, _, err := newBackupRecipient(t.TempDir(), "other", time.Now())
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "backup-recipient.pem"), other, 0o600))
	saved, _ = savedBackupRecipient(dir)
	require.Nil(t, saved, "the certificate is of another key")

	saved, _ = savedBackupRecipient(t.TempDir())
	require.Nil(t, saved)
}

func TestSetupNeedsConfirmedContext(t *testing.T) {
	testHome(t)
	fakeTools(t, []response{{match: "kubectl config current-context", out: "prod-cluster\n"}})
	license := writeLicenseFile(t, LicenseClaims{})
	_, _, err := runSelfhosted(t, Options{}, "setup", "--license", license)
	require.ErrorIs(t, err, ErrNoKubeContext)
	require.ErrorContains(t, err, "--kube-context prod-cluster")
}

func TestSetupRefusesADownloadLicenceBeforeTheQuestions(t *testing.T) {
	testHome(t)
	fakeTools(t, []response{
		{match: "kubectl *get namespace kube-system *", out: "uid"},
		{match: "kubectl *get nodes *", out: `{"items":[{}]}`},
		{match: "helm *list *", out: "[]"},
	})
	license := writeLicenseFile(t, LicenseClaims{ID: "lic-download", Customer: "acme"})

	_, _, err := runSelfhosted(t, Options{}, "setup", "--license", license, "--kube-context", "prod")

	require.ErrorIs(t, err, ErrLicenseWrongInstall)
	require.ErrorContains(t, err, "lic-download is a download licence")
	require.ErrorContains(t, err, "license request")
	require.NotContains(t, err.Error(), "--domain", "the questions come after the licence")
}

func TestClusterGuard(t *testing.T) {
	testHome(t)
	calls := fakeTools(t, []response{{match: "kubectl --context prod get namespace kube-system --request-timeout 30s --output jsonpath={.metadata.uid}", out: "uid-of-staging"}})
	_, _, err := runSelfhosted(t, Options{}, "install", "add", "prod", "--kube-context", "prod")
	require.NoError(t, err)
	require.Contains(t, loggedCalls(t, calls), "kubectl --context prod get namespace kube-system --request-timeout 30s --output jsonpath={.metadata.uid}")

	fakeTools(t, []response{{match: "kubectl --context prod get namespace kube-system --request-timeout 30s --output jsonpath={.metadata.uid}", out: "uid-of-another-cluster"}})
	_, _, err = runSelfhosted(t, Options{}, "status")
	require.ErrorIs(t, err, ErrClusterMismatch)
}

func TestDestructiveCommandsRefuseAProfileOfAnotherContext(t *testing.T) {
	commands := map[string][]string{
		"uninstall": {"uninstall", "--purge"},
		"restore":   {"restore", "--from", "./backup", "--secrets-only"},
		"rollback":  {"rollback", "--backup", "./backup"},
		"unlock":    {"maintenance", "unlock", "--force"},
	}
	tests := []struct {
		name    string
		current response
		args    []string
		want    bool
	}{
		{name: "the kubeconfig points at another cluster", current: response{out: "staging\n"}, want: true},
		{name: "the kubeconfig points at another cluster, with --apply", current: response{out: "staging\n"}, args: []string{"--apply", "--yes", "--confirm-release", testConfirmation}, want: true},
		{name: "the same context", current: response{out: "prod\n"}},
		{name: "no current context", current: response{exit: 1, stderr: "error: current-context is not set"}},
		{name: "the command names the cluster", current: response{out: "staging\n"}, args: []string{"--kube-context", "prod"}},
	}
	for command, args := range commands {
		for _, tt := range tests {
			t.Run(command+": "+tt.name, func(t *testing.T) {
				testHome(t)
				fakeTools(t, nil)
				_, _, err := runSelfhosted(t, Options{}, "install", "add", "prod", "--kube-context", "prod")
				require.NoError(t, err)
				tt.current.match = "kubectl config current-context*"
				calls := fakeTools(t, []response{tt.current, {match: "helm*list*", out: "[]"}})

				_, _, err = runSelfhosted(t, Options{}, append(slices.Clone(args), tt.args...)...)

				require.Equal(t, tt.want, errors.Is(err, ErrClusterMismatch), "%v", err)
				require.False(t, slices.ContainsFunc(loggedCalls(t, calls), regexp.MustCompile(writeCalls).MatchString))
			})
		}
	}
}

func TestOpenShiftAPI(t *testing.T) {
	fakeTools(t, []response{{match: "kubectl api-versions", out: "apps/v1\nroute.openshift.io/v1\nv1\n"}})
	require.True(t, openshiftAPI(t.Context(), &kube{stderr: &bytes.Buffer{}}))

	fakeTools(t, []response{{match: "kubectl api-versions", out: "apps/v1\nv1\n"}})
	require.False(t, openshiftAPI(t.Context(), &kube{stderr: &bytes.Buffer{}}))
}

func TestPlatformChartRules(t *testing.T) {
	store := func(platform string, external map[string]any) map[string]any {
		return map[string]any{"platform": platform, "objectStore": map[string]any{"mode": "external", "external": external}}
	}
	for _, tt := range []struct {
		name   string
		values map[string]any
		want   string
	}{
		{name: "store identity on oke", values: store("oke", map[string]any{"auth": "workloadIdentity"}),
			want: "objectStore.external.auth=workloadIdentity needs AWS, GCP or Azure workload identity: on oke"},
		{name: "store identity on eks", values: store("eks", map[string]any{"auth": "workloadIdentity", "provider": "s3", "region": "us-east-1"})},
		{name: "rds iam on ack", values: map[string]any{"platform": "ack", "postgresql": map[string]any{"mode": "external", "external": map[string]any{"host": "db", "auth": "rdsIam"}}},
			want: "postgresql.external.auth=rdsIam needs AWS workload identity: on ack use auth: password"},
		{name: "oss path style", values: store("ack", map[string]any{"provider": "s3Compatible", "endpoint": "https://s3.oss-cn-hangzhou-internal.aliyuncs.com", "pathStyle": true, "auth": "accessKey", "accessKey": map[string]any{"existingSecret": "s"}}),
			want: "pathStyle must be false for Alibaba Cloud OSS"},
		{name: "oci virtual hosted", values: store("oke", map[string]any{"provider": "s3Compatible", "endpoint": "https://ns.compat.objectstorage.us-ashburn-1.oci.customer-oci.com", "region": "us-ashburn-1", "pathStyle": false, "auth": "accessKey", "accessKey": map[string]any{"existingSecret": "s"}}),
			want: "pathStyle must be true for the OCI Object Storage endpoint"},
		{name: "oci region", values: store("oke", map[string]any{"provider": "s3Compatible", "endpoint": "https://ns.compat.objectstorage.us-ashburn-1.oci.customer-oci.com", "region": "us-phoenix-1", "pathStyle": true, "auth": "accessKey", "accessKey": map[string]any{"existingSecret": "s"}}),
			want: "objectStore.external.region must be the OCI region of the endpoint ns.compat.objectstorage.us-ashburn-1.oci.customer-oci.com (now us-phoenix-1)"},
		{name: "ai identity on iks", values: map[string]any{"platform": "iks", "ai": map[string]any{"providers": []any{map[string]any{"type": "bedrock", "auth": map[string]any{"workloadIdentity": true}}}}},
			want: "ai.providers: the bedrock provider uses auth.workloadIdentity, which needs platform eks, gke or aks: use apiKeySecret or credentialsSecret on iks"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := refuseChartRules(withAdmin(tt.values))
			if tt.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrChartRefuses)
			require.ErrorContains(t, err, tt.want)
		})
	}
}

func TestStoreDefaultsOfPlatform(t *testing.T) {
	require.Equal(t, "s3Compatible", storeProviderDefault("oke"))
	require.Equal(t, "s3", storeProviderDefault("eks"))
	require.Equal(t, "false", storePathStyleDefault("ack"))
	require.Equal(t, "true", storePathStyleDefault("iks"))
	require.Contains(t, storeEndpointHint("oke"), "compat.objectstorage")
	require.Equal(t, "native-ic-ingress-class", presetIngressClass("oke"))
}

// withAdmin adds admin.email, which the chart needs for every install.
func withAdmin(values map[string]any) map[string]any {
	if _, ok := values["admin"]; !ok {
		values["admin"] = map[string]any{"email": "admin@acme.example"}
	}
	return values
}

func TestBackupAdviceNamesASourceThatExists(t *testing.T) {
	tests := []struct {
		name           string
		mode           PostgresMode
		wantContain    string
		wantNotContain string
	}{
		{name: "internal", mode: PostgresModeInternal, wantContain: "nullify selfhosted backup", wantNotContain: "snapshots"},
		{name: "cloudnativepg", mode: PostgresModeCNPG, wantContain: "nullify selfhosted backup", wantNotContain: "snapshots"},
		{name: "empty mode", mode: "", wantContain: "nullify selfhosted backup", wantNotContain: "snapshots"},
		{name: "external", mode: PostgresModeExternal, wantContain: "snapshots", wantNotContain: "nullify selfhosted backup"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := backupAdvice(tt.mode)
			require.Contains(t, got, tt.wantContain)
			require.NotContains(t, got, tt.wantNotContain)
		})
	}
}

func TestSetupNextStepsAfterAGitHubInstall(t *testing.T) {
	fakeTools(t, []response{
		{match: "kubectl * get ingress *", out: `{"items":[
			{"spec":{"rules":[{"host":"nullify.example.com"}]},"status":{"loadBalancer":{"ingress":[{"ip":"10.0.4.10"}]}}},
			{"spec":{"rules":[{"host":"blob.nullify.example.com"}]},"status":{"loadBalancer":{"ingress":[{"hostname":"lb-2.example.com"}]}}}]}`},
	})
	values := &chartValues{}
	values.facts.PublicURL = map[string]string{"api": "https://nullify.example.com/api", "blob": "https://blob.nullify.example.com", "ui": "https://nullify.example.com"}
	a := &answers{scm: scmGitHub, webhooks: "relay", adminEmail: "admin@example.com"}
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	r := &setupRun{cmd: cmd, s: &settings{}, a: a, values: values,
		k: &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}}
	r.result.Endpoints = endpoints(values, a)
	r.result.URL = values.appURL()

	steps := strings.Join(r.nextSteps(), "\n")

	require.Contains(t, steps, "Point the DNS names nullify.example.com at 10.0.4.10 ", "each name one time")
	require.Contains(t, steps, "Point the DNS names blob.nullify.example.com at lb-2.example.com ", "each Ingress can have its own load balancer")
	require.Contains(t, steps, "Open https://nullify.example.com and sign in as admin@example.com.")
	require.Contains(t, steps, "Finish the onboarding in the web app")
	require.NotContains(t, steps, "Install the GitHub App", "setup needs an App that is already installed")
}

func TestSetupSummaryListsTheLicenceSecretOnlyWhenItWrites(t *testing.T) {
	tests := []struct {
		name  string
		write bool
		want  bool
	}{
		{name: "a licence that setup writes", write: true, want: true},
		{name: "a newer installed licence that stays", write: false, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := &cobra.Command{}
			cmd.SetContext(t.Context())
			cmd.SetOut(&bytes.Buffer{})
			r := &setupRun{cmd: cmd, s: &settings{opts: Options{Network: unresolvedNetwork{}}}, a: &answers{}, k: testKube(), values: &chartValues{},
				lic: &installLicenseFile{secret: "nullify-license", write: tt.write}}

			require.NoError(t, r.summary())

			require.Equal(t, tt.want, strings.Contains(strings.Join(r.result.Creates, "\n"), "Secret nullify-license (licence)"))
		})
	}
}

func TestSetupAsksWhereTheDataOfAManagedCloudGoes(t *testing.T) {
	for _, platform := range []string{"eks", "gke", "aks"} {
		a := &answers{platform: platform, profile: "minimal"}

		err := a.collect(nil)

		require.ErrorContains(t, err, "--postgres-mode")
		require.ErrorContains(t, err, "--object-store-mode")
		require.ErrorContains(t, err, "-f values-infra.yaml")
	}

	onPrem := &answers{platform: "onprem", profile: "minimal"}
	require.NotContains(t, onPrem.collect(nil).Error(), "--postgres-mode")
}

func TestUnusedInfraValues(t *testing.T) {
	t.Chdir(t.TempDir())
	require.False(t, unusedInfraValues(nil))

	require.NoError(t, os.WriteFile(infraValuesFile, []byte("platform: eks\n"), 0o600))

	require.True(t, unusedInfraValues([]string{"values.yaml"}))
	require.False(t, unusedInfraValues([]string{"./" + infraValuesFile}))
}

func TestCheckAdministratorNeedsAGroupWithEntra(t *testing.T) {
	const entra = "https://login.microsoftonline.com/tenant/v2.0"
	tests := []struct {
		name   string
		issuer string
		role   string
		person string
		claim  string
		want   string
	}{
		{name: "email alone", issuer: entra, want: statusFail},
		{name: "a person by object id", issuer: entra, person: "00000000-0000-0000-0000-000000000001", claim: "oid", want: statusPass},
		{name: "a person with the default subject claim", issuer: entra, person: "00000000-0000-0000-0000-000000000001", claim: "sub", want: statusFail},
		{name: "a group with another role", issuer: entra, role: "member", want: statusFail},
		{name: "an admin group", issuer: entra, role: "admin", want: statusPass},
		{name: "another issuer", issuer: "https://sso.acme.example"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			values := &chartValues{}
			values.Identity.Mode, values.Identity.IssuerURL = "oidc", tt.issuer
			values.Admin.Subject, values.Identity.Claims.Subject = tt.person, tt.claim
			if tt.role != "" {
				values.Identity.RoleMapping = append(values.Identity.RoleMapping, struct {
					Role string `json:"role"`
				}{Role: tt.role})
			}
			r := &report{table: true}

			(&setupCheck{values: values}).checkAdministrator(r)

			if tt.want == "" {
				require.Empty(t, r.results)
				return
			}
			require.Equal(t, tt.want, r.results[0].status)
		})
	}
}

func TestCheckIssuer(t *testing.T) {
	var issuer string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"issuer":%q}`, issuer)
	}))
	t.Cleanup(server.Close)
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600))

	tests := []struct {
		name    string
		issuer  string
		caFile  string
		address string
		cidrs   []string
		want    string
		fix     string
	}{
		{name: "a private CA that the install does not trust", issuer: server.URL, want: statusFail, fix: "--private-ca-file"},
		{name: "another issuer name", issuer: server.URL + "/", caFile: caFile, want: statusFail, fix: "--oidc-issuer " + server.URL + "/"},
		{name: "a blocked private address", issuer: server.URL, caFile: caFile, address: "10.1.2.3", want: statusFail, fix: "10.1.2.3/32"},
		{name: "a listed private address", issuer: server.URL, caFile: caFile, address: "10.1.2.3", cidrs: []string{"10.1.0.0/16"}, want: statusPass},
		{name: "a public address", issuer: server.URL, caFile: caFile, address: "203.0.113.9", want: statusPass},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			issuer = tt.issuer
			values := &chartValues{}
			values.Advanced.NetworkPolicy.Enabled, values.Advanced.NetworkPolicy.AllowedEgressCIDRs = true, tt.cidrs
			c := &setupCheck{a: &answers{identityMode: "oidc", oidcIssuer: server.URL, privateCAFile: tt.caFile}, values: values, net: fixedAddress(tt.address)}
			r := &report{table: true}

			c.checkIssuer(t.Context(), r)

			require.Equal(t, tt.want, r.results[0].status, r.results[0].detail)
			require.Contains(t, r.results[0].fix, tt.fix)
		})
	}
}

// fixedAddress resolves each name to one address.
type fixedAddress string

func (a fixedAddress) LookupHost(context.Context, string) ([]string, error) {
	return []string{string(a)}, nil
}
func (fixedAddress) TLS(context.Context, string, *tls.Config) error         { return nil }
func (fixedAddress) PostgresTLS(context.Context, string, *tls.Config) error { return nil }
func (fixedAddress) Get(context.Context, string) (int, error)               { return 200, nil }

func TestPrivateNetworkAnswers(t *testing.T) {
	a := &answers{platform: "onprem", postgresPort: "5432", identityMode: "oidc", oidcIssuer: "https://sso.corp.example", adminGroup: "platform-admins",
		scm: scmGitHubEnterprise, githubBaseURL: "https://github.corp.example", scmCIDRs: "10.1.0.0/16", scmCAFile: "scm.pem", privateCIDRs: "10.2.0.0/16", privateCAFile: "corp.pem"}

	values := a.values()

	egress, _ := valuesAt(values, "advanced.networkPolicy.allowedEgressCIDRs")
	require.Equal(t, []string{"10.1.0.0/16", "10.2.0.0/16"}, egress)
	sandbox, _ := valuesAt(values, "advanced.jobs.sandboxAllowedEgressCIDRs")
	require.Equal(t, []string{"10.1.0.0/16"}, sandbox, "a sandbox must not reach the identity provider")
	trust, _ := valuesAt(values, "advanced.trust.caConfigMap")
	require.Equal(t, "ghes-ca", trust)
	require.Equal(t, []secretSpec{{name: "ghes-ca", configMap: true, keys: []secretItem{
		{key: "ca.crt", file: true, path: "scm.pem"}, {key: "private-ca.crt", file: true, path: "corp.pem"}}}}, a.caSecrets())
	role, _ := valuesAt(values, "identity.roleMapping")
	require.Equal(t, []any{map[string]any{"group": "platform-admins", "role": "admin"}}, role)

	a.scm, a.githubBaseURL, a.scmCAFile, a.scmCIDRs = scmGitHub, githubCom, "", ""
	require.Equal(t, []secretSpec{{name: "private-ca", configMap: true, keys: []secretItem{{key: "ca.crt", file: true, path: "corp.pem"}}}}, a.caSecrets())
}

func TestOwnRegistryHoldsTheThirdPartyImages(t *testing.T) {
	a := &answers{platform: "onprem", postgresPort: "5432", imageRegistry: "registry.corp.example/", imagePullSecret: "corp-registry"}

	images, _ := valuesAt(a.values(), "advanced.images")

	require.Equal(t, map[string]any{
		"registry": "registry.corp.example", "mirror": "registry.corp.example/nullify/third-party", "pullSecrets": []any{map[string]any{"name": "corp-registry"}},
	}, images)

	decoded, err := decodeValues(a.values())
	require.NoError(t, err)
	require.Equal(t, "corp-registry", decoded.Advanced.Images.PullSecrets[0].Name)
}

// TestSetupStateInstallAgain checks that setup repeats the steps of a
// release that uninstall removed, except the Secrets that the operator gave.
func TestSetupStateInstallAgain(t *testing.T) {
	state := setupState{Complete: true, Answers: map[string]string{"host": "nullify.example.com"}, Steps: map[string]string{}}
	for _, step := range setupSteps {
		state.Steps[step] = stepDone
	}

	state.installAgain()

	require.Equal(t, map[string]string{setupStepSecrets: stepDone}, state.Steps)
	require.False(t, state.Complete)
	require.Equal(t, "nullify.example.com", state.Answers["host"])
}

func TestRepositoriesTextFollowsTheChart(t *testing.T) {
	values := &chartValues{}
	require.Contains(t, repositoriesText(values), "before anybody signs in")

	values.Advanced.Identity.Session.UncheckedTTL = "1h"

	require.Contains(t, repositoriesText(values), "before an administrator submits the onboarding")
}

func TestAdminSubjectAnswersTheAdministratorQuestions(t *testing.T) {
	values := map[string]any{"admin": map[string]any{"subject": "00000000-0000-0000-0000-000000000001"}}

	for _, flag := range []string{"admin-group", "admin-email"} {
		answered := slices.ContainsFunc(valuesAnswers, func(answer valuesAnswer) bool {
			_, found := answer.read(values)
			return answer.flag == flag && found
		})
		require.True(t, answered, flag)
	}
}
