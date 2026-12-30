package operator

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCheckRegistrySkipsYourChart(t *testing.T) {
	for _, version := range []string{"", "1.0.0"} {
		c := &setupCheck{s: &settings{chart: "nullify-1.0.0.tgz"}, values: &chartValues{chartVersion: version}, lic: &installLicenseFile{}}
		r := &report{table: true}
		c.checkRegistry(context.Background(), r)
		if len(r.results) != 1 || r.results[0].status != statusSkip || r.failed != 0 {
			t.Fatalf("chart version %q: results %+v, want one SKIP row", version, r.results)
		}
	}
}

func TestCheckRegistryChecksTheSignedChart(t *testing.T) {
	f := newReleaseFixture(t)
	values := &chartValues{chartVersion: "1.0.0"}
	values.Advanced.Images.Registry, values.Advanced.Images.PullCredentials.Enabled = f.registry+"/nullify", true
	c := &setupCheck{s: &settings{opts: f.options()}, values: values, lic: &installLicenseFile{}}
	r := &report{table: true}

	c.checkRegistry(context.Background(), r)

	require.Len(t, r.results, 1)
	require.Equal(t, statusFail, r.results[0].status)
	require.Contains(t, r.results[0].detail, "read release.json")
}

func TestCheckInstallIdentity(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	keyPEM, err := encodePrivateKeyPEM(private)
	require.NoError(t, err)
	public := encodePublicKey(private.Public().(ed25519.PublicKey))
	secret := func(installID string) string {
		return fmt.Sprintf(`{"type":"Opaque","data":{"install-id":%q,%q:%q}}`,
			base64.StdEncoding.EncodeToString([]byte(installID)), usageSigningKeyName, base64.StdEncoding.EncodeToString(keyPEM))
	}
	const get = "kubectl --context prod --namespace nullify get secret nullify-generated --ignore-not-found -o json"
	for _, tt := range []struct {
		name   string
		claims LicenseClaims
		out    string
		status string
		detail string
	}{
		{name: "a download licence", claims: LicenseClaims{ID: "lic-1"}, status: statusFail, detail: "lic-1 is a download licence"},
		{name: "no install keys yet", claims: LicenseClaims{InstallID: "install-a"}, status: statusFail, detail: "has no install id yet"},
		{name: "another install", claims: LicenseClaims{InstallID: "install-a"}, out: secret("install-b"), status: statusFail, detail: "this cluster is install install-b"},
		{name: "another install key", claims: LicenseClaims{InstallID: "install-a", InstallPublicKey: "b3RoZXI="}, out: secret("install-a"), status: statusFail, detail: "names install key b3RoZXI="},
		{name: "this install", claims: LicenseClaims{InstallID: "install-a", InstallPublicKey: public}, out: secret("install-a"), status: statusPass},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: get, out: tt.out}})
			k := &kube{context: "prod", namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
			c := &setupCheck{k: k, values: &chartValues{}, lic: &installLicenseFile{parsedLicense: parsedLicense{claims: tt.claims}}}
			r := &report{table: true}
			c.checkInstallIdentity(t.Context(), r)
			require.Len(t, r.results, 1)
			require.Equal(t, tt.status, r.results[0].status)
			require.Contains(t, r.results[0].detail, tt.detail)
			if tt.status == statusFail {
				require.Contains(t, r.results[0].fix, "license request --kube-context prod")
			}
		})
	}
}

func TestSetupChecksOfExternalDependenciesFromValuesFiles(t *testing.T) {
	values := &chartValues{}
	values.PostgreSQL.Mode, values.ObjectStore.Mode = "external", "external"
	c := &setupCheck{values: values}
	r := &report{table: true}

	c.checkPostgres(t.Context(), r)
	c.checkObjectStore(t.Context(), r)

	require.Len(t, r.results, 2)
	for _, result := range r.results {
		require.Equal(t, statusNotChecked, result.status)
		require.Equal(t, notTestedFromValues, result.detail)
	}
}

type unresolvedNames struct {
	NetworkProber
	lookups []string
}

func (n *unresolvedNames) LookupHost(_ context.Context, host string) ([]string, error) {
	n.lookups = append(n.lookups, host)
	return nil, errors.New("no such host")
}

func TestCheckNamesResolvesEachHostOnce(t *testing.T) {
	values := &chartValues{Domain: "acme.example"}
	values.facts.PublicURL = map[string]string{"ui": "https://acme.example", "api": "https://acme.example/api", "dex": "https://dex.acme.example"}
	names := &unresolvedNames{}
	c := &setupCheck{values: values, net: names}
	r := &report{table: true}

	c.checkNames(t.Context(), r)

	require.ElementsMatch(t, []string{"acme.example", "dex.acme.example"}, names.lookups)
	require.Len(t, r.results, 2)
}

func TestCheckSourceControlTrustsTheCAFile(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(server.Close)
	writeCA := func(cert *x509.Certificate) string {
		path := filepath.Join(t.TempDir(), "ca.pem")
		require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0o600))
		return path
	}

	for _, tt := range []struct {
		name   string
		caFile string
		status string
	}{
		{name: "the CA of the server", caFile: writeCA(server.Certificate()), status: statusPass},
		{name: "another CA", caFile: writeCA(selfSignedCertificate(t)), status: statusFail},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := &answers{scm: scmGitHubEnterprise, githubBaseURL: server.URL, scmCAFile: tt.caFile}
			c := &setupCheck{a: a, net: netProber{}}
			r := &report{table: true}

			c.checkSourceControl(t.Context(), r)

			require.Len(t, r.results, 1)
			require.Equal(t, tt.status, r.results[0].status, r.results[0].detail)
			if tt.status == statusFail {
				require.Contains(t, r.results[0].fix, "--scm-ca-file")
			}
		})
	}
}

func selfSignedCertificate(t *testing.T) *x509.Certificate {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "other CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, private.Public(), private)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

func TestAddNameWarningsShowsTheNamesThatDoNotResolveAfterTheInstall(t *testing.T) {
	fakeTools(t, nil)
	values := &chartValues{Domain: "acme.example"}
	values.facts.PublicURL = map[string]string{"ui": "https://acme.example", "dex": "https://dex.acme.example"}
	c := &setupCheck{values: values, net: &unresolvedNames{}, installed: true, k: &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}}
	r := &report{table: true}

	addNameWarnings(t.Context(), c, r)

	require.Len(t, r.results, 2)
	for _, result := range r.results {
		require.Equal(t, statusWarn, result.status)
		require.Contains(t, result.fix, "points at the address of the ingress load balancer")
	}
	require.NoError(t, r.result())
}

func TestCheckIngressController(t *testing.T) {
	for _, tt := range []struct {
		name, out, status string
		code              int
	}{
		{name: "running controller", out: "pod/controller-1\n", status: statusPass},
		{name: "no Pods", status: statusFail},
		{name: "no permission", out: "forbidden", code: 1, status: statusWarn},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: "kubectl *get pods --namespace ingress-nginx *", out: tt.out, exit: tt.code}})
			c := &setupCheck{k: &kube{context: "c", namespace: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}, a: &answers{ingressPeerNamespace: "ingress-nginx"}}
			r := &report{table: true}

			c.checkIngressController(t.Context(), r)

			require.Len(t, r.results, 1)
			require.Equal(t, tt.status, r.results[0].status)
			if tt.status != statusPass {
				require.Contains(t, r.results[0].fix, "--ingress-peer-namespace")
			}
		})
	}
}

func TestSavedAnswersLeaveOutTheValuesFiles(t *testing.T) {
	a := &answers{platform: "gke", domain: "acme.example"}
	a.prefillFromValues(map[string]any{"objectStore": map[string]any{"mode": "external", "external": map[string]any{"provider": "gcs"}}})
	var state setupState

	state.saveAnswers(a)

	require.Equal(t, "acme.example", state.Answers["domain"])
	require.NotContains(t, state.Answers, "object-store-provider", "a changed file must win in the next run")
}

func TestNotReached(t *testing.T) {
	require.True(t, notReached(&net.OpError{Op: "dial", Err: errors.New("i/o timeout")}))
	require.True(t, notReached(fmt.Errorf("get: %w", &net.DNSError{Err: "no such host"})))
	require.False(t, notReached(errors.New("the server does not accept TLS")), "a server that answers wrongly is a mistake")
	require.False(t, notReached(nil))
}

func TestCheckImageSignatures(t *testing.T) {
	kyverno := response{match: "kubectl *get crd clusterpolicies.kyverno.io *", out: "customresourcedefinition.apiextensions.k8s.io/clusterpolicies.kyverno.io"}
	for _, tt := range []struct {
		name, mode string
		responses  []response
		status     string
		text       string
	}{
		{name: "on", mode: "kyverno", responses: []response{kyverno}, status: statusPass, text: "admits only signed"},
		{name: "kyverno missing CRD", mode: "kyverno", responses: []response{{match: "kubectl *"}}, status: statusFail, text: "clusterpolicies.kyverno.io not found"},
		{name: "kyverno no running pods", mode: "kyverno", responses: []response{kyverno, {match: "kubectl *get pods *", out: `{"items":[]}`}}, status: statusFail, text: "no running Kyverno admission controller Pod"},
		{name: "unknown mode", mode: "bogus", status: statusFail, text: "is not recognized"},
		{name: "Kyverno", mode: "off", responses: []response{kyverno}, status: statusWarn, text: "verifySignatures.mode: kyverno"},
		{name: "policy-controller", responses: []response{{match: "kubectl *clusterpolicies.kyverno.io *"}, {match: "kubectl *clusterimagepolicies.policy.sigstore.dev *", out: "found"}},
			status: statusWarn, text: "verifySignatures.mode: policyController"},
		{name: "neither", responses: []response{{match: "kubectl *"}}, status: statusSkip, text: "does not check the signatures"},
		{name: "no access", responses: []response{{match: "kubectl *", exit: 1}}, status: statusWarn, text: "cannot say"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, tt.responses)
			values := &chartValues{}
			values.Advanced.Images.VerifySignatures.Mode = tt.mode
			r := &report{table: true}

			(&setupCheck{values: values, k: &kube{namespace: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}}).checkImageSignatures(t.Context(), r)

			require.Len(t, r.results, 1)
			require.Equal(t, tt.status, r.results[0].status)
			require.Contains(t, r.results[0].detail+r.results[0].fix, tt.text)
		})
	}
}

func TestCheckSignatureNamespaces(t *testing.T) {
	labelled := `{"metadata":{"labels":{"policy.sigstore.dev/include":"true"}}}`
	unlabelled := `{"metadata":{"labels":{"kubernetes.io/metadata.name":"x"}}}`
	for _, tt := range []struct {
		name       string
		createJobs *bool
		recipe     string
		fresh      bool
		responses  []response
		status     string
		text       string
	}{
		{name: "every namespace labelled", createJobs: new(false), recipe: "kata", responses: []response{{match: "kubectl *get namespace *", out: labelled}},
			status: statusPass, text: "nullify, nullify-jobs, nullify-recipe-sandbox"},
		{name: "release namespace without the label",
			responses: []response{{match: "kubectl *get namespace nullify *", out: unlabelled}},
			status:    statusFail, text: "kubectl --context prod label namespace nullify policy.sigstore.dev/include=true"},
		{name: "own Job namespace without the label", createJobs: new(false), responses: []response{{match: "kubectl *get namespace nullify *", out: labelled}, {match: "kubectl *get namespace nullify-jobs *", out: unlabelled}},
			status: statusFail, text: "label namespace nullify-jobs policy.sigstore.dev/include=true"},
		{name: "own Job namespace missing", createJobs: new(false), responses: []response{{match: "kubectl *get namespace nullify *", out: labelled}},
			status: statusFail, text: "create namespace nullify-jobs"},
		{name: "Job namespace that the chart makes", responses: []response{{match: "kubectl *get namespace nullify *", out: labelled}},
			status: statusPass, text: "nullify-jobs (the chart labels it)"},
		{name: "no access", responses: []response{{match: "kubectl *get namespace *", exit: 1}}, status: statusWarn, text: "could not read namespace nullify"},
		{name: "release namespace that the install makes", fresh: true, responses: []response{{match: "kubectl *get namespace nullify-jobs *", out: labelled}},
			status: statusPass, text: "nullify (the install labels it)"},
		{name: "release namespace of the operator before the install", fresh: true, responses: []response{{match: "kubectl *get namespace nullify *", out: unlabelled}},
			status: statusPass, text: "nullify (the install labels it)"},
		{name: "release namespace that leaves out the check", fresh: true, responses: []response{{match: "kubectl *get namespace nullify *", out: `{"metadata":{"labels":{"policy.sigstore.dev/include":"false"}}}`}},
			status: statusFail, text: "policy.sigstore.dev/include=true --overwrite"},
		{name: "chart-owned namespace explicitly opted out", responses: []response{
			{match: "kubectl *get namespace nullify *", out: labelled},
			{match: "kubectl *get namespace nullify-jobs *", out: `{"metadata":{"labels":{"app.kubernetes.io/instance":"nullify","policy.sigstore.dev/include":"false"}}}`},
		}, status: statusFail, text: "policy.sigstore.dev/include=false"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			policyCRD := response{match: "kubectl *get crd clusterimagepolicies.policy.sigstore.dev *", out: "customresourcedefinition.apiextensions.k8s.io/clusterimagepolicies.policy.sigstore.dev"}
			fakeTools(t, append([]response{policyCRD}, tt.responses...))
			values := &chartValues{}
			values.Advanced.Images.VerifySignatures.Mode = "policyController"
			values.Advanced.Jobs.CreateNamespace = tt.createJobs
			values.Advanced.Sandbox.Recipe.RuntimeClassName = tt.recipe
			r := &report{table: true}

			(&setupCheck{values: values, installed: !tt.fresh, k: &kube{context: "prod", namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}}).checkImageSignatures(t.Context(), r)

			require.Len(t, r.results, 1)
			require.Equal(t, tt.status, r.results[0].status)
			require.Contains(t, r.results[0].detail+r.results[0].fix, tt.text)
		})
	}
}

func TestLabelReleaseNamespace(t *testing.T) {
	const get = "kubectl --context prod --namespace nullify get namespace nullify -o json"
	for _, tt := range []struct {
		name       string
		mode       string
		namespace  string
		wantErr    error
		wantCalls  []string
		wantStderr string
	}{
		{name: "a namespace without the label", mode: "policyController", namespace: `{"metadata":{"labels":{}}}`,
			wantCalls:  []string{get, "kubectl --context prod label namespace nullify policy.sigstore.dev/include=true"},
			wantStderr: "nullify selfhosted: labelled namespace nullify with policy.sigstore.dev/include=true, so that Sigstore policy-controller checks the images of its Pods\n"},
		{name: "a namespace with the label", mode: "policyController", namespace: `{"metadata":{"labels":{"policy.sigstore.dev/include":"true"}}}`,
			wantCalls: []string{get}},
		{name: "a namespace that leaves out the check", mode: "policyController", namespace: `{"metadata":{"labels":{"policy.sigstore.dev/include":"false"}}}`,
			wantErr: ErrInvalidOption, wantCalls: []string{get}},
		{name: "kyverno", mode: "kyverno"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, []response{{match: "kubectl*get namespace nullify*", out: tt.namespace}})
			values := &chartValues{}
			values.Advanced.Images.VerifySignatures.Mode = tt.mode
			k := testKube()

			err := labelReleaseNamespace(t.Context(), k, values)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantCalls, loggedCalls(t, calls))
			require.Equal(t, tt.wantStderr, k.stderr.(*bytes.Buffer).String())
		})
	}
}

type namedAddresses struct {
	NetworkProber
	addresses map[string][]string
}

func (n namedAddresses) LookupHost(_ context.Context, host string) ([]string, error) {
	if addresses := n.addresses[host]; len(addresses) > 0 {
		return addresses, nil
	}
	return nil, errors.New("no such host")
}

func TestCheckNamesComparesTheNameWithTheLoadBalancer(t *testing.T) {
	const balancer = "internal-nullify.elb.example"
	for _, tt := range []struct {
		name       string
		status     string
		resolved   map[string][]string
		wantStatus string
		wantDetail string
	}{
		{name: "an address of the load balancer", status: `{"hostname":"` + balancer + `"}`,
			resolved: map[string][]string{"acme.example": {"10.0.0.9"}, balancer: {"10.0.0.8", "10.0.0.9"}}, wantStatus: statusPass, wantDetail: "10.0.0.9"},
		{name: "another address", status: `{"hostname":"` + balancer + `"}`,
			resolved: map[string][]string{"acme.example": {"10.0.0.7"}, balancer: {"10.0.0.8"}}, wantStatus: statusWarn,
			wantDetail: "acme.example resolves to 10.0.0.7, but the load balancer of this install is " + balancer},
		{name: "another address than the IP", status: `{"ip":"10.0.0.8"}`,
			resolved: map[string][]string{"acme.example": {"10.0.0.7"}}, wantStatus: statusWarn, wantDetail: "is 10.0.0.8"},
		{name: "a load balancer that does not resolve here", status: `{"hostname":"` + balancer + `"}`,
			resolved: map[string][]string{"acme.example": {"10.0.0.7"}}, wantStatus: statusPass, wantDetail: "10.0.0.7"},
		{name: "no load balancer yet", resolved: map[string][]string{"acme.example": {"10.0.0.7"}}, wantStatus: statusPass, wantDetail: "10.0.0.7"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: "kubectl*get ingress*", out: `{"items":[{"spec":{"rules":[{"host":"acme.example"}]},"status":{"loadBalancer":{"ingress":[` + tt.status + `]}}}]}`}})
			values := &chartValues{Domain: "acme.example"}
			values.facts.PublicURL = map[string]string{"ui": "https://acme.example"}
			r := &report{table: true}

			(&setupCheck{k: testKube(), values: values, net: namedAddresses{addresses: tt.resolved}, installed: true}).checkNames(t.Context(), r)

			require.Len(t, r.results, 1)
			require.Equal(t, tt.wantStatus, r.results[0].status)
			require.Contains(t, r.results[0].detail, tt.wantDetail)
		})
	}
}
