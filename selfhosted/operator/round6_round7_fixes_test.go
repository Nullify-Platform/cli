package operator

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestSelfhostedCAAndRegistryTrust(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})

	t.Run("aiKeyClient trusts both caBundle and .pem keys in caConfigMap and preserves DefaultTransport RootCAs", func(t *testing.T) {
		values := &chartValues{}
		values.Advanced.Trust.CABundle = string(caPEM)
		client := aiKeyClient(t.Context(), testKube(), values)
		resp, err := client.Get(server.URL)
		require.NoError(t, err)
		_ = resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)

		cmJSON := mustJSON(t, map[string]any{"data": map[string]string{"corp.pem": string(caPEM)}})
		fakeTools(t, []response{{match: "kubectl*get configmap corp-ca*", out: string(cmJSON)}})
		values2 := &chartValues{}
		values2.Advanced.Trust.CAConfigMap = "corp-ca"
		client2 := aiKeyClient(t.Context(), testKube(), values2)
		resp2, err := client2.Get(server.URL)
		require.NoError(t, err)
		_ = resp2.Body.Close()
		require.Equal(t, http.StatusOK, resp2.StatusCode)
	})

	t.Run("vendorClientFor loads both caBundle and caConfigMap .pem keys", func(t *testing.T) {
		cmJSON := mustJSON(t, map[string]any{"data": map[string]string{"corp.pem": string(caPEM)}})
		fakeTools(t, []response{{match: "kubectl*get configmap corp-ca*", out: string(cmJSON)}})
		values := &chartValues{}
		values.Advanced.Trust.CAConfigMap = "corp-ca"
		client := (Options{}).vendorClientFor(t.Context(), testKube(), values)
		resp, err := client.Get(server.URL)
		require.NoError(t, err)
		_ = resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
	})

	t.Run("setupCheck privateClient keeps caBundle even when caConfigMap is set", func(t *testing.T) {
		values := &chartValues{}
		values.Advanced.Trust.CABundle = string(caPEM)
		values.Advanced.Trust.CAConfigMap = "corp-ca"
		c := &setupCheck{a: &answers{}, values: values}
		client, err := c.privateClient()
		require.NoError(t, err)
		resp, err := client.Get(server.URL)
		require.NoError(t, err)
		_ = resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
	})

	t.Run("checkServedCertificates trusts advanced.trust.caBundle", func(t *testing.T) {
		values := &chartValues{}
		values.Domain = "127.0.0.1"
		values.Advanced.Trust.CABundle = string(caPEM)
		r := &report{table: true}
		cert := server.Certificate()
		var address string
		checkServedCertificates(t.Context(), servedChain{chain: []*x509.Certificate{cert}, address: &address}, values, cert.NotBefore.Add(time.Minute), r)
		require.Len(t, r.results, 1)
		require.Equal(t, statusPass, r.results[0].status, r.results[0].detail)
	})
}

func TestOutputShorthandAndRootBridge(t *testing.T) {
	require.True(t, jsonRequested([]string{"nullify", "selfhosted", "version", "-o", "json"}))
	require.True(t, jsonRequested([]string{"nullify", "selfhosted", "version", "-o=json"}))
	require.True(t, jsonRequested([]string{"nullify", "selfhosted", "version", "-ojson"}))
	require.False(t, jsonRequested([]string{"nullify", "selfhosted", "version", "-o", "text"}))

	t.Run("-o json shorthand works directly on selfhosted", func(t *testing.T) {
		testHome(t)
		fakeTools(t, []response{{match: "kubectl * get configmap nullify-operator -o json", out: `{"data":{"facts.json":"{\"version\":\"1.2.0\",\"factsSchema\":3}"}}`}})

		out, _, err := runSelfhosted(t, Options{}, "version", "--kube-context", "c", "-o", "json")
		require.NoError(t, err)
		env := decodeEnvelope(t, out)
		require.True(t, env.OK)
	})

	t.Run("RootFlags and PrepareHost bridge top-level flags", func(t *testing.T) {
		testHome(t)
		fakeTools(t, []response{{match: "kubectl * get configmap nullify-operator -o json", out: `{"data":{"facts.json":"{\"version\":\"1.2.0\",\"factsSchema\":3}"}}`}})
		var preparedHost string
		opts := Options{
			RootFlags: func() (string, string) {
				return "https://nullify.example.com/api", "json"
			},
			PrepareHost: func(_ context.Context, host string) error {
				preparedHost = host
				return nil
			},
		}
		out, _, err := runSelfhosted(t, opts, "version", "--kube-context", "c")
		require.NoError(t, err)
		env := decodeEnvelope(t, out)
		require.True(t, env.OK)
		require.Equal(t, "https://nullify.example.com/api", preparedHost)
	})
}

func TestHeadlessConfirmationBeforeMutations(t *testing.T) {
	pipe, keepOpen, err := os.Pipe()
	require.NoError(t, err)
	t.Cleanup(func() { _ = keepOpen.Close(); _ = pipe.Close() })

	t.Run("configRun.hold refuses non-TTY without --yes before acquiring lease", func(t *testing.T) {
		calls := fakeTools(t, nil)
		cmd := &cobra.Command{Use: "set"}
		cmd.SetIn(pipe)
		r := &configRun{
			s:            &settings{},
			cmd:          cmd,
			k:            testKube(),
			valuesChange: true,
		}
		err := r.hold(t.Context())
		require.ErrorIs(t, err, ErrNotConfirmed)
		require.ErrorContains(t, err, "without a terminal, pass --yes with --apply; nothing changed")
		require.Empty(t, loggedCalls(t, calls))
	})

	t.Run("upgrade confirmation writes prompt to stderr not stdout", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		k := testKube()
		k.stdout, k.stderr = &stdout, &stderr
		err := confirmActions(t.Context(), k, strings.NewReader("1.2.0\n"), "1.2.0", "", false, []RequiredAction{{Version: "1.2.0", Action: "check"}})
		require.NoError(t, err)
		require.Empty(t, stdout.String())
		require.Contains(t, stderr.String(), "Type the target release (1.2.0) to continue:")
	})
}

func TestAirgappedAndOperationalFixes(t *testing.T) {
	t.Run("releaseIsAirgapped and InstallProfile respect advanced.airGapped", func(t *testing.T) {
		fakeTools(t, []response{{match: "helm*get values*", out: `{"advanced":{"airGapped":true},"billing":{"mode":"local"}}`}})
		airgapped, err := releaseIsAirgapped(t.Context(), testKube())
		require.NoError(t, err)
		require.True(t, airgapped)

		v := &chartValues{}
		v.Advanced.AirGapped = true
		v.facts.BillingMode = "local"
		require.True(t, v.InstallProfile().IsAirgapped())
	})

	t.Run("releaseSQL emits nullify_release schema and backfill_sets table", func(t *testing.T) {
		values := plannedDatabase("password")
		stmts := strings.Join(releaseSQL(values, []string{"nullify", "vuln_database"}, "postgres"), "\n")
		require.Contains(t, stmts, "CREATE SCHEMA IF NOT EXISTS nullify_release;")
		require.Contains(t, stmts, "CREATE TABLE IF NOT EXISTS nullify_release.backfill_sets (key text PRIMARY KEY, completed_at timestamptz NOT NULL DEFAULT now());")
		require.Contains(t, stmts, `GRANT USAGE ON SCHEMA nullify_release TO "nullify_app", "nullify_readonly";`)
		require.Contains(t, stmts, `GRANT SELECT ON nullify_release.backfill_sets TO "nullify_app", "nullify_readonly";`)
		require.Contains(t, stmts, `ALTER DEFAULT PRIVILEGES IN SCHEMA nullify_release GRANT SELECT ON TABLES TO "nullify_app", "nullify_readonly";`)
	})

	t.Run("checkWebSocket fails on 200 and 302 responses", func(t *testing.T) {
		for _, code := range []int{http.StatusOK, http.StatusFound, http.StatusMovedPermanently} {
			k := testKube()
			k.opts.Network = addressNetwork{status: code}
			r := &report{table: true}
			checkWebSocket(t.Context(), k, &chartValues{facts: chartFacts{PublicURL: map[string]string{"ui": "https://nullify.example.com"}}}, r)
			require.Len(t, r.results, 1)
			require.Equal(t, statusFail, r.results[0].status, "status %d should fail", code)
		}
	})

	t.Run("Google signInRequest translates offline_access to access_type=offline and prompt=consent", func(t *testing.T) {
		var gotQuery string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotQuery = r.URL.RawQuery
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(srv.Close)

		values := &chartValues{}
		values.Identity.IssuerURL = "https://accounts.google.com"
		values.Identity.ClientID = "google-client"
		values.Identity.Scopes = []string{"openid", "email", "profile", "offline_access"}
		c := &setupCheck{values: values}
		res := c.signInRequest(t.Context(), srv.Client(), oidcDocument{AuthorizationEndpoint: srv.URL + "/o/oauth2/v2/auth"}, "https://nullify.example.com/api/auth/oidc/callback")
		require.Equal(t, statusPass, res.status)
		require.Contains(t, gotQuery, "access_type=offline")
		require.Contains(t, gotQuery, "prompt=consent")
		require.NotContains(t, gotQuery, "offline_access")
	})

	t.Run("runWebhookRoute disables providerRanges for non-SCM integrations", func(t *testing.T) {
		cmd := &cobra.Command{}
		var stderr bytes.Buffer
		cmd.SetErr(&stderr)
		values := &chartValues{}
		e := integrationEnv{
			values:   values,
			computed: map[string]any{"exposure": map[string]any{"webhooks": map[string]any{"providerRanges": true}}},
			webhook:  "https://hooks.example.com",
		}
		spec := integrationSpecs[slices.IndexFunc(integrationSpecs, func(s integrationSpec) bool { return s.name == "slack" })]
		route, err := runWebhookRoute(cmd, &integrationRun{}, nil, &e, []*integrationItem{{spec: spec}})
		require.NoError(t, err)
		require.Equal(t, false, route["exposure.webhooks.providerRanges"])
		require.Contains(t, stderr.String(), "exposure.webhooks.providerRanges")
	})

	t.Run("gitlabPlan falls back to advanced.tenants[*].gitlab.groupName", func(t *testing.T) {
		e := integrationEnv{
			api: "https://nullify.example.com/api",
			computed: map[string]any{
				"advanced": map[string]any{
					"tenants": []any{
						map[string]any{"gitlab": map[string]any{"groupName": "acme-group"}},
					},
				},
			},
		}
		plan, err := gitlabPlan(e, &integrationOptions{})
		require.NoError(t, err)
		require.Contains(t, plan.open, "/groups/acme-group/-/settings/applications")
	})

	t.Run("doctor_source skips caConfigMap warning when caBundle is set", func(t *testing.T) {
		values := &chartValues{}
		values.Advanced.Trust.CABundle = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
		r := &report{table: true}
		checkSourceEndpoint(t.Context(), values, scmEndpoint{option: "github", baseURL: "https://10.0.0.5"}, r)
		for _, res := range r.results {
			require.NotEqual(t, "advanced.trust.caConfigMap", res.check)
		}
	})

	t.Run("valuesinit recognizes nginx-internal, requires image-registry in airgapped, and trims webhook CIDRs", func(t *testing.T) {
		require.True(t, slices.Contains(knownIngressClasses, "nginx-internal"))

		a := profileAnswers["airgapped"]
		a.imageRegistry = ""
		err := a.collect(nil)
		require.ErrorIs(t, err, ErrInvalidOption)
		require.ErrorContains(t, err, "--image-registry")

		a2 := profileAnswers["minimal"]
		a2.webhookHost = "hooks.nullify.acme.example"
		a2.webhookAllowFrom = " 10.0.1.0/24 , 10.0.2.0/24 "
		exp := a2.exposureValues()
		webhooks := exp["webhooks"].(map[string]any)
		peers := webhooks["allowFrom"].([]any)
		require.Equal(t, "10.0.1.0/24", peers[0].(map[string]any)["ipBlock"].(map[string]any)["cidr"])
		require.Equal(t, "10.0.2.0/24", peers[1].(map[string]any)["ipBlock"].(map[string]any)["cidr"])
	})
}

func TestSupportBundleDiagnoseAndDRFixes(t *testing.T) {
	t.Run("supportBundle excludes sandbox guest pod logs by default and includes new YAML dumps", func(t *testing.T) {
		podsJSON := `{"items":[` +
			`{"metadata":{"name":"nullify-api-1","labels":{"app.kubernetes.io/component":"api"}},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}]}},` +
			`{"metadata":{"name":"sandbox-guest-1","labels":{"nullify.io/job-class":"sast-sandbox"}},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}]}}` +
			`]}`
		fakeTools(t, []response{
			{match: "kubectl*get pods*--output=json*", out: podsJSON},
			{match: "kubectl*logs nullify-api-1*", out: "api log ok\n"},
			{match: "kubectl*logs sandbox-guest-1*", out: "secret customer source\n"},
			{match: "kubectl*get ingress*", out: "apiVersion: networking.k8s.io/v1\nkind: IngressList\nitems: []\n"},
			{match: "kubectl*get poddisruptionbudget*", out: "apiVersion: policy/v1\nkind: PodDisruptionBudgetList\nitems: []\n"},
			{match: "kubectl*get serviceaccount*", out: "apiVersion: v1\nkind: ServiceAccountList\nitems: []\n"},
			{match: "kubectl*get validatingadmissionpolicy *", out: "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicyList\nitems: []\n"},
			{match: "kubectl*get configmap nullify-llm*", out: "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: nullify-llm\n"},
			{match: "kubectl*get configmap nullify-operator*", out: "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: nullify-operator\n"},
			{match: "kubectl*get configmap nullify-pkgfirewall-config*", out: "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: nullify-pkgfirewall-config\n"},
			{match: "kubectl*get objectstores.barmancloud.cnpg.io*", out: "apiVersion: barmancloud.cnpg.io/v1\nkind: ObjectStoreList\nitems: []\n"},
			{match: "kubectl*"},
			{match: "helm*get values*", out: `{}`},
			{match: "helm*"},
		})

		readEntries := func(path string) map[string]string {
			f, err := os.Open(path)
			require.NoError(t, err)
			defer func() { _ = f.Close() }()
			gz, err := gzip.NewReader(f)
			require.NoError(t, err)
			defer func() { _ = gz.Close() }()
			tr := tar.NewReader(gz)
			entries := map[string]string{}
			for {
				hdr, err := tr.Next()
				if err == io.EOF {
					break
				}
				require.NoError(t, err)
				raw, err := io.ReadAll(tr)
				require.NoError(t, err)
				entries[hdr.Name] = string(raw)
			}
			return entries
		}

		outDefault := filepath.Join(t.TempDir(), "default.tgz")
		require.NoError(t, supportBundleWithOptions(t.Context(), testKube(), outDefault, "1h", false, false))
		entries := readEntries(outDefault)
		require.Contains(t, entries, "nullify-support/namespaces/nullify/logs/nullify-api-1.log")
		require.NotContains(t, entries, "nullify-support/namespaces/nullify/logs/sandbox-guest-1.log")
		require.Contains(t, entries, "nullify-support/namespaces/nullify/ingresses.yaml")
		require.Contains(t, entries, "nullify-support/namespaces/nullify/poddisruptionbudgets.yaml")
		require.Contains(t, entries, "nullify-support/namespaces/nullify/serviceaccounts.yaml")
		require.Contains(t, entries, "nullify-support/namespaces/nullify/llm-config.yaml")
		require.Contains(t, entries, "nullify-support/namespaces/nullify/operator-config.yaml")
		require.Contains(t, entries, "nullify-support/namespaces/nullify/pkgfirewall-config.yaml")
		require.Contains(t, entries, "nullify-support/namespaces/nullify/cnpg-objectstores.yaml")
		require.Contains(t, entries, "nullify-support/cluster/validatingadmissionpolicies.yaml")

		outWithSandbox := filepath.Join(t.TempDir(), "with-sandbox.tgz")
		require.NoError(t, supportBundleWithOptions(t.Context(), testKube(), outWithSandbox, "1h", false, true))
		entriesWithSandbox := readEntries(outWithSandbox)
		require.Contains(t, entriesWithSandbox, "nullify-support/namespaces/nullify/logs/sandbox-guest-1.log")
	})

	t.Run("containerLog redacts SQL and env passwords via redactBundleOutput", func(t *testing.T) {
		fakeTools(t, []response{{
			match: "kubectl*logs*",
			out:   "PGPASSWORD=supersecret\nALTER ROLE app WITH PASSWORD 'sqlsecret';\n",
		}})
		var p pod
		p.Metadata.Name = "nullify-api-1"
		p.Metadata.Namespace = "nullify"
		lines, err := containerLog(t.Context(), testKube(), p, "api", 20, false)
		require.NoError(t, err)
		joined := strings.Join(lines, "\n")
		require.NotContains(t, joined, "supersecret")
		require.NotContains(t, joined, "sqlsecret")
	})

	t.Run("writePrivate tightens permissions on existing files to 0600", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "secret.json")
		require.NoError(t, os.WriteFile(path, []byte("old"), 0o644))
		require.NoError(t, writePrivate(path, []byte("new")))
		info, err := os.Stat(path)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	})

	t.Run("checkRehearsal catches globally unique S3 and GCS buckets across endpoints", func(t *testing.T) {
		target := &chartValues{}
		target.ObjectStore.Mode = "external"
		target.ObjectStore.External.Provider = "s3"
		target.facts.Blob.Endpoint = "https://s3.us-east-1.amazonaws.com"
		target.facts.Blob.Buckets = map[string]string{"app": "acme-prod-bucket"}

		backup := &chartValues{}
		backup.ObjectStore.Mode = "external"
		backup.ObjectStore.External.Provider = "s3"
		backup.facts.Blob.Endpoint = "https://s3.eu-west-1.amazonaws.com"
		backup.facts.Blob.Buckets = map[string]string{"app": "acme-prod-bucket"}

		err := checkRehearsal(target, backup)
		require.ErrorIs(t, err, ErrOtherInstallation)
		require.ErrorContains(t, err, "acme-prod-bucket")

		targetGCS := &chartValues{}
		targetGCS.ObjectStore.Mode = "external"
		targetGCS.ObjectStore.External.Provider = "gcs"
		targetGCS.facts.Blob.Endpoint = ""
		targetGCS.facts.Blob.Buckets = map[string]string{"app": "acme-gcs-bucket"}

		backupGCS := &chartValues{}
		backupGCS.ObjectStore.Mode = "external"
		backupGCS.ObjectStore.External.Provider = "gcs"
		backupGCS.facts.Blob.Endpoint = "https://storage.googleapis.com"
		backupGCS.facts.Blob.Buckets = map[string]string{"app": "acme-gcs-bucket"}

		err = checkRehearsal(targetGCS, backupGCS)
		require.ErrorIs(t, err, ErrOtherInstallation)
		require.ErrorContains(t, err, "acme-gcs-bucket")
	})

	t.Run("diagnose queries job-owner pods in jobsNamespace", func(t *testing.T) {
		k := testKube()
		k.jobsNamespace = "nullify-jobs"
		fakeTools(t, []response{
			{match: "kubectl*get pods*--selector app.kubernetes.io/instance=nullify*", out: `{"items":[]}`},
			{match: "kubectl*get namespace nullify-recipe-sandbox*", exit: 1, stderr: "not found"},
			{match: "kubectl*--namespace nullify-jobs get pods --selector nullify.io/job-owner=nullify*", out: `{"items":[{"metadata":{"name":"scan-job-1","namespace":"nullify-jobs"},"status":{"phase":"Failed","containerStatuses":[{"name":"scanner","ready":false,"state":{"terminated":{"exitCode":1,"reason":"Error"}}}]}}]}`},
			{match: "kubectl*logs scan-job-1*", out: "scanner failed\n"},
			{match: "kubectl*get events*", out: `{"items":[]}`},
			{match: "helm*get values*", out: `{}`},
		})
		d := diagnose(t.Context(), k, time.Now().Add(-time.Hour), 10)
		require.Len(t, d.Pods, 1)
		require.Equal(t, "nullify-jobs", d.Pods[0].Namespace)
		require.Equal(t, "scan-job-1", d.Pods[0].Pod)
	})

	t.Run("doctorFixes uses pullSecretNamespaces including recipe-sandbox and extraPullSecrets", func(t *testing.T) {
		values := &chartValues{}
		values.Advanced.Images.PullCredentials.Enabled = true
		values.Advanced.Sandbox.Recipe.RuntimeClassName = "gvisor"
		namespaces := pullSecretNamespaces("nullify", "nullify-jobs", values)
		require.Equal(t, []string{"nullify", "nullify-jobs", "nullify-recipe-sandbox"}, namespaces)
	})
}
