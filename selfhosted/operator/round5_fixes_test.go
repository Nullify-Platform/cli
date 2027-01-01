package operator

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/profile"
)

type unreachableNetwork struct{ NetworkProber }

func (unreachableNetwork) Get(context.Context, string) (int, error) {
	return 0, &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}
}

func (unreachableNetwork) TLS(context.Context, string, *tls.Config) error {
	return &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}
}

func (unreachableNetwork) LookupHost(context.Context, string) ([]string, error) {
	return nil, &net.DNSError{Name: "private.internal", Err: "no such host", IsNotFound: true}
}

func TestRound5ManagedPullWithChart(t *testing.T) {
	const tokenService = "https://distribution.example.com"
	wantEnabled := map[string]any{"advanced": map[string]any{"images": map[string]any{"pullCredentials": map[string]any{
		"enabled": true, "tokenServiceURL": tokenService,
	}}}}

	for _, tt := range []struct {
		name            string
		registry        string
		releaseRegistry string
		files           map[string]any
		connectivity    string
		want            map[string]any
	}{
		{
			name:     "uncached --chart with Nullify distribution ECR host",
			registry: "111122223333.dkr.ecr.ap-southeast-2.amazonaws.com",
			want:     wantEnabled,
		},
		{
			name:            "uncached --chart with matching ECR account in another Nullify region",
			registry:        "111122223333.dkr.ecr.eu-central-1.amazonaws.com",
			releaseRegistry: "111122223333.dkr.ecr.ap-southeast-2.amazonaws.com",
			want:            wantEnabled,
		},
		{
			name:            "uncached --chart with customer ECR account mirror",
			registry:        "999988887777.dkr.ecr.us-east-1.amazonaws.com",
			releaseRegistry: "111122223333.dkr.ecr.ap-southeast-2.amazonaws.com",
		},
		{
			name:     "uncached --chart with non-ECR customer mirror",
			registry: "mirror.corp.example/nullify",
		},
		{
			name:     "uncached --chart with explicit pullCredentials.enabled false",
			registry: "111122223333.dkr.ecr.us-east-1.amazonaws.com",
			files:    map[string]any{"advanced": map[string]any{"images": map[string]any{"pullCredentials": map[string]any{"enabled": false}}}},
		},
		{
			name:         "uncached --chart with air-gapped licence",
			registry:     "111122223333.dkr.ecr.us-east-1.amazonaws.com",
			connectivity: profile.Airgapped,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newReleaseFixture(t)
			s := &settings{opts: f.options(), chart: "./nullify-9.9.9.tgz"}
			s.g.distURL = tokenService
			values := &chartValues{chartVersion: "9.9.9", releaseRegistry: tt.releaseRegistry}
			values.Advanced.Images.Registry = tt.registry

			got, err := s.managedPullValues(LicenseClaims{Connectivity: tt.connectivity}, values, tt.files)

			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestRound5DoctorGKEIngressOpenShiftCNISandboxAdvice(t *testing.T) {
	t.Run("GKE ingress classes skip kubectl get ingressclass", func(t *testing.T) {
		for _, class := range []string{"gce", "gce-internal"} {
			calls := fakeTools(t, nil)
			var values chartValues
			values.Ingress.Mode = "ingress"
			values.Ingress.ClassName = class
			values.facts.PublicURL = map[string]string{"ui": "https://nullify.example.com"}
			r := &report{table: true}

			checkIngress(t.Context(), testKube(), &values, r)

			require.Zero(t, r.failed)
			require.Empty(t, loggedCalls(t, calls))
			require.Len(t, r.results, 1)
			require.Equal(t, statusSkip, r.results[0].status)
		}
	})

	t.Run("ovnkube is recognized as an enforcing CNI", func(t *testing.T) {
		require.True(t, slices.Contains(enforcingCNIs, "ovnkube"))
	})

	t.Run("sandbox-free install advice includes features.agents", func(t *testing.T) {
		fakeTools(t, []response{{match: "kubectl*get runtimeclass*", out: ""}})
		var values chartValues
		values.Platform = "onprem"
		values.AI.Enabled = true
		r := &report{table: true}

		checkRuntimeClasses(t.Context(), testKube(), &values, r)

		require.Greater(t, r.failed, 0)
		require.Contains(t, r.results[0].fix, "features.agents")
	})
}

func TestRound5PostgresMasterPasswordGate(t *testing.T) {
	values := &chartValues{}
	values.PostgreSQL.Mode = "external"
	values.PostgreSQL.External.Auth = "password"
	values.PostgreSQL.External.Provision = false

	r := &report{table: true}
	(&setupCheck{values: values}).checkPostgresDatabases(r)

	require.Len(t, r.results, 1)
	require.Equal(t, statusFail, r.results[0].status)
	require.NotContains(t, r.results[0].fix, "--postgres-master-password")
	require.Contains(t, r.results[0].fix, "postgresql.external.provision: true")
	require.Contains(t, r.results[0].fix, "--postgres-databases-exist")
}

func TestRound5ValuesInitAndAIProviders(t *testing.T) {
	t.Run("backup is not auto-enabled when createBuckets is false", func(t *testing.T) {
		a := profileAnswers["production"]
		a.storeMode = "external"
		f := false
		a.storeCreateBuckets = &f
		vals := a.values()

		_, hasBackup := valuesAt(vals, "advanced.backup")
		require.False(t, hasBackup)

		tr := true
		a.storeCreateBuckets = &tr
		vals = a.values()
		enabled, _ := valuesAt(vals, "advanced.backup.enabled")
		require.Equal(t, true, enabled)
	})

	t.Run("prefillFromValues reads objectStore.external.createBuckets", func(t *testing.T) {
		a := profileAnswers["production"]
		a.prefillFromValues(map[string]any{
			"objectStore": map[string]any{
				"mode": "external",
				"external": map[string]any{
					"provider":      "s3Compatible",
					"auth":          "accessKey",
					"createBuckets": false,
				},
			},
		})
		require.NotNil(t, a.storeCreateBuckets)
		require.False(t, *a.storeCreateBuckets)
		require.False(t, a.chartBackup())
	})

	t.Run("customerGateway mode emitted for compatible gateways", func(t *testing.T) {
		a := profileAnswers["airgapped"]
		a.aiProviders = "openai-compatible"
		vals := a.aiValues()
		require.Equal(t, string(AIModeCustomerGateway), vals["mode"])

		a2 := profileAnswers["minimal"]
		a2.aiProviders = "anthropic-compatible"
		a2.ai[aiAnthropicCompatible] = aiAnswer{url: "https://gw.example.com", signIn: signInHeaders, headers: "X-Auth=env:GW_TOKEN"}
		vals2 := a2.aiValues()
		require.Equal(t, string(AIModeCustomerGateway), vals2["mode"])
	})

	t.Run("autofix auto-disabled for non-gateway AI providers unless explicitly forced", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			providers   string
			edit        func(*answers)
			wantDisable bool
		}{
			{
				name:      "single bedrock",
				providers: "bedrock",
				edit: func(a *answers) {
					a.ai[aiBedrock] = aiAnswer{region: "us-east-1", signIn: signInAPIKey, modelSpec: "sonnet-5.5=us.anthropic.claude-sonnet:3:15"}
				},
				wantDisable: true,
			},
			{
				name:      "single vertex",
				providers: "vertex",
				edit: func(a *answers) {
					a.ai[aiVertex] = aiAnswer{region: "us-east5", project: "p", signIn: signInCredentials}
				},
				wantDisable: true,
			},
			{
				name:      "single azure-foundry",
				providers: "azure-foundry",
				edit: func(a *answers) {
					a.ai[aiAzureFoundry] = aiAnswer{url: "https://foundry.example.com", signIn: signInAPIKey}
				},
				wantDisable: true,
			},
			{
				name:      "single azure-openai",
				providers: "azure-openai",
				edit: func(a *answers) {
					a.ai[aiAzureOpenAI] = aiAnswer{url: "https://aoai.example.com", signIn: signInAPIKey, modelSpec: "sonnet-5.5:3:15"}
				},
				wantDisable: true,
			},
			{
				name:      "anthropic federation",
				providers: "anthropic",
				edit: func(a *answers) {
					a.ai[aiAnthropic] = aiAnswer{signIn: signInFederation, federation: "ruleId=r,organizationId=o,serviceAccountId=s,audience=a"}
				},
				wantDisable: true,
			},
			{
				name:      "bedrock with explicit autofix=true",
				providers: "bedrock",
				edit: func(a *answers) {
					a.ai[aiBedrock] = aiAnswer{region: "us-east-1", signIn: signInAPIKey, modelSpec: "sonnet-5.5=us.anthropic.claude-sonnet:3:15"}
					a.features = "autofix=true"
				},
				wantDisable: false,
			},
			{
				name:      "bedrock plus fireworks",
				providers: "bedrock,fireworks",
				edit: func(a *answers) {
					a.ai[aiBedrock] = aiAnswer{region: "us-east-1", signIn: signInAPIKey, modelSpec: "sonnet-5.5=us.anthropic.claude-sonnet:3:15"}
				},
				wantDisable: false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				a := profileAnswers["minimal"]
				a.aiProviders = tc.providers
				tc.edit(&a)
				vals := a.values()
				got, set := valuesAt(vals, "features.autofix")
				if tc.wantDisable {
					require.True(t, set)
					require.Equal(t, false, got)
					require.Contains(t, a.nextSteps(testKube()), "features.autofix: false")
				} else {
					require.NotEqual(t, false, got)
				}
			})
		}
	})

	t.Run("Google OIDC requires google-domain and writes identity.requiredClaims.hd", func(t *testing.T) {
		a := profileAnswers["production"]
		a.oidcIssuer = "https://accounts.google.com"
		a.googleDomain = ""

		err := a.collect(nil)
		require.ErrorIs(t, err, ErrInvalidOption)
		require.ErrorContains(t, err, "--google-domain")

		a.googleDomain = "acme.example"
		require.NoError(t, a.collect(nil))
		hd, ok := valuesAt(a.values(), "identity.requiredClaims.hd")
		require.True(t, ok)
		require.Equal(t, "acme.example", hd)
	})

	t.Run("bitbucket-app-key, azure-tenant-id, and github-installation-id are required", func(t *testing.T) {
		bb := profileAnswers["bitbucket-datacenter"]
		bb.scm, bb.scmHosts, bb.scmCIDRs, bb.scmCAFile = scmBitbucketCloud, "", "", ""
		bb.webhookClass, bb.webhookAllowFrom = "nginx-public", "10.0.128.0/23"
		require.ErrorContains(t, bb.collect(nil), "--bitbucket-app-key")

		az := profileAnswers["bitbucket-datacenter"]
		az.scm, az.scmHosts, az.bitbucketWorkspaceID, az.bitbucketWorkspaceName = scmAzureDevOpsServer, "", "", ""
		az.azureCollectionURL, az.azureOrganizationID = "https://tfs.example.com/Default", "org-1"
		require.ErrorContains(t, az.collect(nil), "--azure-tenant-id")

		gh := profileAnswers["minimal"]
		gh.githubInstallationID = ""
		require.ErrorContains(t, gh.collect(nil), "--github-installation-id")

		gh.githubAppID = ""
		gh.githubCreate = true
		require.NoError(t, gh.collect(nil))
	})

	t.Run("airgapped appends objectStoreCIDRs to allowedEgressCIDRs", func(t *testing.T) {
		a := profileAnswers["airgapped"]
		a.objectStoreCIDRs = []string{"10.20.0.0/24", "10.30.0.0/24"}
		vals := a.values()
		egress, ok := valuesAt(vals, "advanced.networkPolicy.allowedEgressCIDRs")
		require.True(t, ok)
		cidrs, _ := egress.([]string)
		require.Contains(t, cidrs, "10.20.0.0/24")
		require.Contains(t, cidrs, "10.30.0.0/24")
	})
}

func TestRound5PrivateCAAndUnreachableProbes(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	t.Cleanup(server.Close)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	caFile := filepath.Join(t.TempDir(), "private-ca.pem")
	require.NoError(t, os.WriteFile(caFile, caPEM, 0o600))

	t.Run("checkObjectStore and checkSourceControl trust privateCAFile", func(t *testing.T) {
		a := &answers{
			storeMode:     "external",
			storeProvider: "s3Compatible",
			storeEndpoint: server.URL,
			scm:           scmGitHubEnterprise,
			githubBaseURL: server.URL,
			privateCAFile: caFile,
		}
		c := &setupCheck{a: a, net: netProber{}}
		r := &report{table: true}

		c.checkObjectStore(t.Context(), r)
		c.checkSourceControl(t.Context(), r)

		require.Len(t, r.results, 2)
		require.Equal(t, statusPass, r.results[0].status, r.results[0].detail)
		require.Equal(t, statusPass, r.results[1].status, r.results[1].detail)
	})

	t.Run("checkAIKeyInputs trusts privateCAFile", func(t *testing.T) {
		provider := aiProvider{Type: "anthropic", BaseURL: server.URL}
		provider.Auth.APIKeySecret = secretRef{Name: aiSecret, Key: "anthropic-api-key"}
		values := &chartValues{}
		values.AI.Enabled, values.AI.Providers = true, []aiProvider{provider}
		key := "sk-test"
		a := &answers{privateCAFile: caFile, secretInputs: map[string]*string{"anthropic-api-key": &key}}
		c := &setupCheck{k: testKube(), a: a, values: values}
		r := &report{table: true}

		c.checkAIKeyInputs(t.Context(), r)

		require.Len(t, r.results, 1)
		require.NotEqual(t, statusFail, r.results[0].status, r.results[0].detail)
	})

	t.Run("unreachable workstation probes downgrade to WARN", func(t *testing.T) {
		a := &answers{scm: scmGitHubEnterprise, githubBaseURL: "https://ghes.internal.example"}
		c := &setupCheck{a: a, net: unreachableNetwork{}}
		r := &report{table: true}
		c.checkSourceControl(t.Context(), r)
		require.Len(t, r.results, 1)
		require.Equal(t, statusWarn, r.results[0].status)

		aTLS := &answers{scm: scmGitHubEnterprise, githubBaseURL: "https://ghes.internal.example", scmCAFile: caFile}
		cTLS := &setupCheck{a: aTLS, net: unreachableNetwork{}}
		rTLS := &report{table: true}
		cTLS.checkSourceControl(t.Context(), rTLS)
		require.Len(t, rTLS.results, 1)
		require.Equal(t, statusWarn, rTLS.results[0].status)

		res := (&setupCheck{a: &answers{}, net: unreachableNetwork{}}).aiGatewayResult(t.Context(), "https://127.0.0.1:1/v1", "openai-compatible-url")
		require.Equal(t, statusWarn, res.status)
	})

	t.Run("aiKeyClient reads all .crt keys from advanced.trust.caConfigMap", func(t *testing.T) {
		cmJSON := mustJSON(t, map[string]any{"data": map[string]string{"private-ca.crt": string(caPEM)}})
		fakeTools(t, []response{{match: "kubectl*get configmap corp-ca*", out: string(cmJSON)}})
		values := &chartValues{}
		values.Advanced.Trust.CAConfigMap = "corp-ca"

		client := aiKeyClient(t.Context(), testKube(), values)
		resp, err := client.Get(server.URL)
		require.NoError(t, err)
		_ = resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
	})
}

func TestRound5SetupDownloadLicenseEarlyRefusalAndBitbucketPath(t *testing.T) {
	testHome(t)
	calls := fakeTools(t, nil)
	license := writeLicenseFile(t, LicenseClaims{ID: "lic-dl-early", Customer: "acme"})

	_, _, err := runSelfhosted(t, Options{}, "setup", "--license", license)

	require.ErrorIs(t, err, ErrLicenseWrongInstall)
	require.ErrorContains(t, err, "lic-dl-early is a download licence")
	require.Empty(t, loggedCalls(t, calls), "must refuse download licence before touching cluster or kubeconfig")

	cmd := New(Options{})
	cmd.SetContext(t.Context())
	run := &setupRun{
		s:      &settings{},
		k:      testKube(),
		a:      &answers{scm: scmBitbucketDataCenter, adminEmail: "admin@acme.example"},
		values: &chartValues{},
		state:  &setupState{},
		cmd:    cmd,
	}
	steps := strings.Join(run.nextSteps(), "\n")
	require.Contains(t, steps, "Settings, Source control, Source control connections")
}

func TestRound5Day2Fixes(t *testing.T) {
	t.Run("cronJobProblemsFor ignores suspended CronJobs during upgrading and respects resumed-at", func(t *testing.T) {
		now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
		suspended := decodeJSON[cronJobList](t, `{"items":[{"metadata":{"name":"nullify-retention","annotations":{"`+suspendAnnotation+`":"false"}},"spec":{"suspend":true}}]}`)
		require.Empty(t, cronJobProblemsFor(suspended, now, true))
		require.NotEmpty(t, cronJobProblemsFor(suspended, now, false))

		resumed := decodeJSON[cronJobList](t, `{"items":[{"metadata":{"name":"nullify-hourly","annotations":{"`+resumedAtAnnotation+`":"2026-12-25T11:55:00Z"}},"spec":{"schedule":"0 * * * *","timeZone":"Etc/UTC"},"status":{"lastScheduleTime":"2026-12-25T09:00:00Z","lastSuccessfulTime":"2026-12-25T09:01:00Z"}}]}`)
		require.Empty(t, cronJobProblems(resumed, now))
	})

	t.Run("releaseNotice.resultFor tailors online vs bundle mode", func(t *testing.T) {
		now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
		online := releaseNotice{Signature: "missing"}.resultFor(now, false)
		require.NotContains(t, online.fix, "vulndata import")
		require.Contains(t, online.fix, "vulndb-release-index")

		bundle := releaseNotice{Signature: "missing"}.resultFor(now, true)
		require.Contains(t, bundle.fix, "vulndata import")
		require.Contains(t, bundle.fix, "vulndb-bundle")
	})

	t.Run("hasStoppedStatefulSets detects stopped gitmirror-shard", func(t *testing.T) {
		fakeTools(t, []response{{
			match: "kubectl*get statefulset*",
			out:   `{"items":[{"metadata":{"name":"nullify-gitmirror-shard","annotations":{"` + replicasAnnotation + `":"2"}},"spec":{"replicas":0,"template":{"metadata":{"labels":{"app.kubernetes.io/component":"gitmirror-shard"}}}}}]}`,
		}})
		stopped, err := hasStoppedStatefulSets(t.Context(), testKube())
		require.NoError(t, err)
		require.True(t, stopped)
	})

	t.Run("keys rotate checks rings, restarts relays and gitmirror-shard, and re-checks runningWork before retire", func(t *testing.T) {
		r := keyRotation{purpose: "PACKAGE_REGISTRY_ENCRYPTION", from: 1}
		require.NoError(t, r.plan())
		err := r.checkRings(map[string]any{"advanced": map[string]any{"keys": map[string]any{}}})
		require.ErrorIs(t, err, ErrInvalidOption)
		require.ErrorContains(t, err, "advanced.keys.rings=[PACKAGE_REGISTRY_ENCRYPTION]")

		require.NoError(t, r.checkRings(map[string]any{"advanced": map[string]any{"keys": map[string]any{"rings": []any{"PACKAGE_REGISTRY_ENCRYPTION"}}}}))
		require.NoError(t, r.checkRings(map[string]any{"advanced": map[string]any{"keys": map[string]any{"rings": []string{"PACKAGE_REGISTRY_ENCRYPTION"}}}}))
		require.NoError(t, r.checkRings(map[string]any{"advanced": map[string]any{"keys": map[string]any{"rings": map[string]any{"PACKAGE_REGISTRY_ENCRYPTION": "ring-1"}}}}))

		workloads := `{"items":[` +
			`{"kind":"Deployment","metadata":{"name":"nullify-api"},"spec":{"template":{"metadata":{"labels":{"nullify.io/workload":"true"}}}}},` +
			`{"kind":"Deployment","metadata":{"name":"nullify-scm-relay"},"spec":{"template":{"metadata":{"labels":{"app.kubernetes.io/component":"scm-relay"}}}}},` +
			`{"kind":"Deployment","metadata":{"name":"nullify-github-delivery-poller"},"spec":{"template":{"metadata":{"labels":{"app.kubernetes.io/component":"github-delivery-poller"}}}}},` +
			`{"kind":"StatefulSet","metadata":{"name":"nullify-gitmirror-shard"},"spec":{"template":{"metadata":{"labels":{"app.kubernetes.io/component":"gitmirror-shard"}}}}}]}`
		calls := fakeTools(t, []response{
			{match: "kubectl*get deployments,statefulsets*", out: workloads},
			{match: "kubectl*rollout restart*"},
			{match: "kubectl*rollout status*"},
		})
		require.NoError(t, r.run(t.Context(), testKube(), chartSource{}, &chartValues{}, keyStep{command: keyRestart}))
		logged := strings.Join(loggedCalls(t, calls), "\n")
		require.Contains(t, logged, "deployment/nullify-scm-relay")
		require.Contains(t, logged, "deployment/nullify-github-delivery-poller")
		require.Contains(t, logged, "statefulset/nullify-gitmirror-shard")

		fakeTools(t, []response{
			{match: "kubectl*get job*", out: `{"items":[{"metadata":{"name":"scan-1","labels":{"` + jobOwnerLabel + `":"nullify"},"annotations":{"nullify.io/runs":"sast"}},"status":{"active":1}}]}`},
		})
		retireErr := r.run(t.Context(), testKube(), chartSource{}, &chartValues{}, keyStep{command: keyRetire, purpose: "PACKAGE_REGISTRY_ENCRYPTION"})
		require.ErrorIs(t, retireErr, ErrWorkRuns)
	})

	t.Run("update notes prints cached releases and warns for uncached intermediate releases", func(t *testing.T) {
		testHome(t)
		f := newReleaseFixture(t)
		f.cacheIndex(t)
		f.cacheRelease(t, "1.2.0")

		stdout, stderr, err := runSelfhosted(t, f.options(), "update", "notes", "--offline", "--from", "1.0.0", "--to", "1.2.0")

		require.NoError(t, err)
		require.Contains(t, stdout, "## 1.2.0")
		require.Contains(t, stderr, "1.1.0")
		require.Contains(t, stderr, "warning:")
	})

	t.Run("rollback requires confirmation before freeStaleRevision", func(t *testing.T) {
		calls := fakeTools(t, []response{
			{match: "helm*list*", out: `[{"name":"nullify","status":"pending-upgrade"}]`},
			{match: "helm*status*", out: `{"version":4,"info":{"status":"pending-upgrade","last_deployed":"2026-01-01T00:00:00Z"}}`},
			{match: "kubectl*get configmap nullify-maintenance*", out: ""},
			{match: "helm*history*", out: `[{"revision":3,"status":"deployed","chart":"nullify-1.2.0"},{"revision":4,"status":"pending-upgrade","chart":"nullify-1.3.0","updated":"2026-01-01T00:00:00Z"}]`},
			{match: "kubectl*get jobs*", out: `{"items":[]}`},
			{match: "kubectl*get lease*", out: ""},
			{match: "kubectl*get namespace kube-system*", out: "cluster-uid"},
		})
		err := rollback(t.Context(), testKube(), strings.NewReader("wrong\n"), rollbackOptions{stamp: "20261201T000000Z", apply: true, yes: true})
		require.ErrorIs(t, err, ErrNotConfirmable)
		for _, call := range loggedCalls(t, calls) {
			require.NotContains(t, call, "patch secret sh.helm.release")
		}
	})

	t.Run("writePullSecrets ensures namespace before writing secret", func(t *testing.T) {
		testHome(t)
		f := newReleaseFixture(t)
		f.loginRegistry = "registry.example.com"
		license, _ := licenseBundleFile(t, LicenseClaims{ID: "lic-1", InstallID: "install-a", Customer: "acme", Region: "eu", Connectivity: "connected", BillingModes: []string{"remote"}}, testCredential)
		calls := fakeToolsWithInput(t, []response{
			{match: "kubectl*apply -f -*"},
			{match: "kubectl*create -f -*"},
		})
		s := &settings{opts: f.options()}
		s.g.license = license
		s.g.distURL = f.server.URL

		_, err := s.writePullSecrets(t.Context(), testKube(), &chartValues{}, "nullify-registry", []string{"nullify"})

		require.NoError(t, err)
		logged := loggedCalls(t, calls)
		var sawNamespace, sawSecret int
		for i, call := range logged {
			if strings.Contains(call, "apply -f -") && strings.Contains(string(callInput(t, calls, i+1)), `"kind":"Namespace"`) {
				sawNamespace = i + 1
			}
			if strings.Contains(call, "create -f -") && strings.Contains(string(callInput(t, calls, i+1)), `"name":"nullify-registry"`) {
				sawSecret = i + 1
			}
		}
		require.Greater(t, sawNamespace, 0)
		require.Greater(t, sawSecret, sawNamespace)
	})

	t.Run("supportBundle collects maintenance and CRD resources best-effort", func(t *testing.T) {
		fakeTools(t, []response{
			{match: "kubectl*get configmap nullify-maintenance*", out: "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: nullify-maintenance\n"},
			{match: "kubectl*get lease nullify-maintenance*", out: "apiVersion: coordination.k8s.io/v1\nkind: Lease\nmetadata:\n  name: nullify-maintenance\n"},
			{match: "kubectl*get clusters.postgresql.cnpg.io*", exit: 1, stderr: `error: the server doesn't have a resource type "clusters"`},
			{match: "kubectl*get backups.postgresql.cnpg.io*", exit: 1, stderr: `error: the server doesn't have a resource type "backups"`},
			{match: "kubectl*get scheduledbackups.postgresql.cnpg.io*", exit: 1, stderr: `error: the server doesn't have a resource type "scheduledbackups"`},
			{match: "kubectl*get certificates.cert-manager.io*", out: "apiVersion: cert-manager.io/v1\nkind: CertificateList\nitems: []\n"},
			{match: "kubectl*get certificaterequests.cert-manager.io*", exit: 1, stderr: "not found"},
			{match: "kubectl*get clusterissuers.cert-manager.io*", exit: 1, stderr: `no matches for kind "ClusterIssuer"`},
			{match: "kubectl*get pods*", out: `{"items":[]}`},
			{match: "kubectl*"},
			{match: "helm*get values*", out: `{}`},
			{match: "helm*"},
		})
		output := filepath.Join(t.TempDir(), "bundle.tgz")
		require.NoError(t, supportBundle(t.Context(), testKube(), output, "1h", false))

		file, err := os.Open(output)
		require.NoError(t, err)
		defer func() { _ = file.Close() }()
		gz, err := gzip.NewReader(file)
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
			data, err := io.ReadAll(tr)
			require.NoError(t, err)
			entries[hdr.Name] = string(data)
		}
		require.Contains(t, entries, "nullify-support/namespaces/nullify/maintenance-configmap.yaml")
		require.Contains(t, entries, "nullify-support/namespaces/nullify/maintenance-lease.yaml")
		require.Contains(t, entries, "nullify-support/namespaces/nullify/certificates.yaml")
		require.NotContains(t, entries["nullify-support/errors.txt"], "cnpg")
		require.NotContains(t, entries["nullify-support/errors.txt"], "cert-manager")
	})

	t.Run("clusterBackup warns instead of failing when backup omits key Secrets", func(t *testing.T) {
		var stderr bytes.Buffer
		k := testKube()
		k.stderr = &stderr
		manifest, err := json.Marshal(backupManifest{Release: "nullify", Databases: []string{"nullify"}, KeySecrets: false})
		require.NoError(t, err)
		fakeTools(t, []response{
			{match: "helm*--dry-run=client*", out: restoreJobPlan(t, "restore-20261223t023000z-check")},
			{match: "kubectl*get job *", out: `{"status":{"conditions":[{"type":"Complete","status":"True"}]}}`},
			{match: "kubectl*logs job/*", out: "[pod/x/restore] NULLIFY-BACKUP " + string(manifest) + "\n"},
			{match: "kubectl*delete*"},
		})
		u := &upgradeRun{
			k:            k,
			o:            upgradeOptions{release: releaseOptions{chart: chartSource{ref: "/chart"}, timeout: "5m"}},
			servedBefore: true,
			journal:      &journal{BackupStamp: "20261223T023000Z"},
		}

		require.NoError(t, u.clusterBackup(t.Context()))
		require.Contains(t, stderr.String(), "warning:")
		require.Contains(t, stderr.String(), "backup --skip-databases --apply")
	})
}
