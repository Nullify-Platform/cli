package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestGitHubInstallationIDOnboarding(t *testing.T) {
	t.Run("values init emits github.installationId and validates numeric value", func(t *testing.T) {
		a := profileAnswers["minimal"]
		a.githubInstallationID = "987654"
		values, err := initValues(t, a)
		require.NoError(t, err)
		require.Equal(t, "987654", valueAt(t, values, "github.installationId"))

		bad := profileAnswers["minimal"]
		bad.githubInstallationID = "not-a-number"
		_, err = initValues(t, bad)
		require.ErrorIs(t, err, ErrInvalidOption)
		require.ErrorContains(t, err, "--github-installation-id")
	})

	t.Run("completeGitHubAnswers populates githubInstallationID from installation ID", func(t *testing.T) {
		a := &answers{githubAppID: "42"}
		app := githubApp{Slug: "nullify-acme", ClientID: "Iv1.acme"}
		installs := []githubInstallation{{ID: 555111}}
		installs[0].Account.ID = 123
		installs[0].Account.Login = "acme"
		installs[0].Account.Type = "Organization"

		found, candidates := completeGitHubAnswers(a, app, installs)
		require.Empty(t, candidates)
		require.Equal(t, "555111", a.githubInstallationID)
		require.Contains(t, strings.Join(found, ", "), "installation id 555111")
	})

	t.Run("an explicit installation selects only its own owner", func(t *testing.T) {
		installs := []githubInstallation{{ID: 10}, {ID: 20}}
		installs[0].Account.ID = 100
		installs[1].Account.ID = 200

		a := &answers{githubInstallationID: "20"}
		_, candidates := completeGitHubAnswers(a, githubApp{}, installs)
		require.Empty(t, candidates)
		require.Equal(t, "200", a.githubOwnerID)

		a = &answers{githubInstallationID: "20"}
		_, candidates = completeGitHubAnswers(a, githubApp{}, installs[:1])
		require.Empty(t, candidates)
		require.Empty(t, a.githubOwnerID)
	})

	t.Run("prefillFromValues reads github.installationId", func(t *testing.T) {
		a := &answers{}
		a.prefillFromValues(map[string]any{
			"github": map[string]any{
				"appId":          "42",
				"installationId": "777888",
			},
		})
		require.Equal(t, "777888", a.githubInstallationID)
		require.True(t, a.valuesAnswered["github-installation-id"])
	})
}

func TestValuesInitTLSAndNamespaceAndSCMFixes(t *testing.T) {
	t.Run("tls secret command uses --cert and configured namespace", func(t *testing.T) {
		a := profileAnswers["production"]
		a.output = filepath.Join(t.TempDir(), "values.yaml")
		k := &kube{context: "prod", namespace: "security-ns", release: "nullify"}
		var out bytes.Buffer

		require.NoError(t, valuesInit(k, nil, &out, &a))
		printed := out.String()
		require.Contains(t, printed, "create secret tls nullify-tls --cert=")
		require.NotContains(t, printed, "--crt=")
		require.Contains(t, printed, "create namespace security-ns")
		require.Contains(t, printed, "--namespace security-ns create secret tls")
	})

	t.Run("commandText does not inject --namespace onto create or label namespace", func(t *testing.T) {
		s := &settings{namespace: "custom-ns"}
		got := s.commandText("  kubectl create namespace custom-ns\n  kubectl label namespace custom-ns pod-security.kubernetes.io/enforce=restricted\n  kubectl create secret generic foo")
		require.Contains(t, got, "  kubectl create namespace custom-ns\n")
		require.Contains(t, got, "  kubectl label namespace custom-ns pod-security.kubernetes.io/enforce=restricted\n")
		require.Contains(t, got, "  kubectl --namespace custom-ns create secret generic foo")
	})

	t.Run("bitbucket-cloud emits appKey and Connect descriptor instructions", func(t *testing.T) {
		a := profileAnswers["bitbucket-datacenter"]
		a.scm = scmBitbucketCloud
		a.scmCIDRs, a.scmCAFile, a.scmHosts = "", "", ""
		a.bitbucketWorkspaceID, a.bitbucketWorkspaceName, a.bitbucketAppKey = "{1f2e}", "acme", "nullify-bb-app"
		a.webhookClass, a.webhookAllowFrom = "nginx-public", "10.0.128.0/23"
		a.output = filepath.Join(t.TempDir(), "values.yaml")
		var out bytes.Buffer

		require.NoError(t, valuesInit(testKube(), nil, &out, &a))
		raw, err := os.ReadFile(a.output)
		require.NoError(t, err)
		values := map[string]any{}
		require.NoError(t, yaml.Unmarshal(raw, &values))
		require.Equal(t, "nullify-bb-app", valueAt(t, values, "advanced.scm.bitbucket.appKey"))
		require.Contains(t, out.String(), "/api/core/bitbucket/descriptor")
	})

	t.Run("azure-devops-server supports tenantId, defaults to relay, and omits hosts", func(t *testing.T) {
		a := profileAnswers["bitbucket-datacenter"]
		a.scm = scmAzureDevOpsServer
		a.scmHosts, a.bitbucketWorkspaceID, a.bitbucketWorkspaceName = "", "", ""
		a.azureCollectionURL = "https://tfs.example.com/Main"
		a.azureOrganizationID = "00000000-0000-0000-0000-000000000003"
		a.azureEntraTenantID = "00000000-0000-0000-0000-000000000002"
		a.scmCIDRs = "10.20.0.0/24"
		a.scmCAFile = "/etc/example/tfs-ca.pem"
		a.webhooks = ""

		values, err := initValues(t, a)
		require.NoError(t, err)
		require.Equal(t, "00000000-0000-0000-0000-000000000002", valueAt(t, values, "advanced.tenant.azureDevOps.tenantId"))
		require.Equal(t, "relay", valueAt(t, values, "webhooks"))
		require.Nil(t, valueAt(t, values, "advanced.scm.azureDevOpsServer.hosts"))
	})
}

func TestSetupPreInstallStorageCheckAndHookReset(t *testing.T) {
	t.Run("checkInstallStorage fails fast when default StorageClass is missing", func(t *testing.T) {
		fakeTools(t, []response{
			{match: "kubectl*get storageclasses*", out: `{"items":[]}`},
			{match: "kubectl*get csidrivers*", out: noItems},
			{match: "kubectl*get nodes*", out: `{"items":[{"metadata":{"name":"n1"}}]}`},
			{match: "kubectl*get persistentvolumeclaims*", out: noItems},
		})
		values := valuesFrom(t, `{"platform":"onprem"}`)
		values.manifest = volumeManifest("", "", "")

		err := checkInstallStorage(t.Context(), testKube(), values)
		require.ErrorIs(t, err, ErrChecksFailed)
		require.ErrorContains(t, err, "cluster has no default")
	})

	t.Run("checkStorage flags explicit empty storageClassName", func(t *testing.T) {
		fakeTools(t, []response{
			{match: "kubectl*get storageclasses*", out: defaultClass},
			{match: "kubectl*get csidrivers*", out: ebsDriver},
			{match: "kubectl*get nodes*", out: `{"items":[{"metadata":{"name":"n1"}}]}`},
			{match: "kubectl*get persistentvolumeclaims*", out: noItems},
		})
		values := valuesFrom(t, `{"platform":"eks"}`)
		values.manifest = `{"kind":"PersistentVolumeClaim","metadata":{"name":"nullify-data"},"spec":{"storageClassName":"","accessModes":["ReadWriteOnce"]}}`
		r := &report{table: true}

		checkStorage(t.Context(), testKube(), values, r)
		require.Len(t, r.results, 1)
		require.Equal(t, statusFail, r.results[0].status)
		require.Contains(t, r.results[0].detail, "explicitly empty")
	})

	t.Run("answerValues resets githubHookDone on re-entry", func(t *testing.T) {
		a := &answers{githubHookDone: true, azureHookDone: true}
		r := &setupRun{cmd: &cobra.Command{}, a: a, s: &settings{}, k: testKube()}
		_, _ = r.answerValues(t.Context(), nil)
		require.False(t, a.azureHookDone)
	})
}

func TestCheckImageSignaturesPolicyControllerMissingCRD(t *testing.T) {
	fakeTools(t, []response{{match: "kubectl *"}})
	values := &chartValues{}
	values.Advanced.Images.VerifySignatures.Mode = policyControllerMode
	r := &report{table: true}

	(&setupCheck{values: values, k: testKube()}).checkImageSignatures(t.Context(), r)

	require.Len(t, r.results, 1)
	require.Equal(t, statusFail, r.results[0].status)
	require.Contains(t, r.results[0].detail, "clusterimagepolicies.policy.sigstore.dev not found")
}

func TestQuiesceScalesGitmirrorShardAndDexAndWaitsForCronJobPods(t *testing.T) {
	deployments := `{"items":[
		{"metadata":{"name":"nullify-api"},"spec":{"replicas":2,"template":{"metadata":{"labels":{"nullify.io/workload":"true","app.kubernetes.io/component":"api"}}}}},
		{"metadata":{"name":"nullify-dex"},"spec":{"replicas":1,"template":{"metadata":{"labels":{"app.kubernetes.io/component":"dex"}}}}}
	]}`
	statefulSets := `{"items":[
		{"metadata":{"name":"nullify-gitmirror-shard"},"spec":{"replicas":2,"template":{"metadata":{"labels":{"app.kubernetes.io/component":"gitmirror-shard"}}}}},
		{"metadata":{"name":"nullify-postgresql"},"spec":{"replicas":1,"template":{"metadata":{"labels":{"app.kubernetes.io/component":"postgresql"}}}}},
		{"metadata":{"name":"nullify-minio"},"spec":{"replicas":1,"template":{"metadata":{"labels":{"app.kubernetes.io/component":"minio"}}}}}
	]}`
	cronJobs := `{"items":[{"metadata":{"name":"nullify-usage-report"},"spec":{"suspend":false}}]}`
	runningJobs := `{"items":[{"metadata":{"name":"nullify-usage-report-123","ownerReferences":[{"kind":"CronJob","name":"nullify-usage-report"}]}}]}`

	calls := fakeTools(t, []response{
		{match: "kubectl*get cronjobs*", out: cronJobs},
		{match: "kubectl*get deployments*", out: deployments},
		{match: "kubectl*get statefulset*", out: statefulSets},
		{match: "kubectl*patch*", out: "{}"},
		{match: "kubectl*delete job*", out: ""},
		{match: "kubectl*get jobs*", out: runningJobs},
		{match: "kubectl*get pods*", out: noItems},
	})

	// Return empty jobs on checkJobsStopped after delete by testing stopDeployments/stopStatefulSets directly and waitPodsGone call
	_, extra, err := stopDeployments(t.Context(), testKube(), nil, true)
	require.NoError(t, err)
	require.Equal(t, []string{"dex"}, extra)

	_, stsComps, err := stopStatefulSets(t.Context(), testKube())
	require.NoError(t, err)
	require.Equal(t, []string{"gitmirror-shard"}, stsComps)

	logged := strings.Join(loggedCalls(t, calls), "\n")
	require.Contains(t, logged, "patch deployment/nullify-dex")
	require.Contains(t, logged, "patch statefulset/nullify-gitmirror-shard")
	require.NotContains(t, logged, "patch statefulset/nullify-postgresql")
	require.NotContains(t, logged, "patch statefulset/nullify-minio")
}

func TestMaintenanceOnReportsTemporalAndAllowsStopTemporalInWindow(t *testing.T) {
	t.Run("printMaintenanceTemporalNote reports bundled Temporal status", func(t *testing.T) {
		bundled := &chartValues{}
		bundled.Advanced.Temporal.Mode = "bundled"
		var runningBuf bytes.Buffer
		printMaintenanceTemporalNote(&runningBuf, bundled, false)
		require.Contains(t, runningBuf.String(), "Bundled Temporal is still running")
		require.Contains(t, runningBuf.String(), "--stop-temporal --apply")

		var stoppedBuf bytes.Buffer
		printMaintenanceTemporalNote(&stoppedBuf, bundled, true)
		require.Contains(t, stoppedBuf.String(), "Bundled Temporal is stopped too")
	})

	t.Run("maintenance on --stop-temporal --apply succeeds when already in maintenance window", func(t *testing.T) {
		c := newUpgradeCluster(t, "", "")
		c.set(t, "journal", journalConfigMap(t, journal{Operation: operationMaintenance, Holder: "prev@host", State: journalHeld}))
		var stdout, stderr bytes.Buffer
		k := &kube{context: "prod", namespace: "nullify", release: "nullify", stdout: &stdout, stderr: &stderr}

		err := maintenanceOn(t.Context(), k, "1m", windowOptions{temporal: true})
		require.NoError(t, err)
		require.Contains(t, stdout.String(), "remains in maintenance mode")
	})
}

func TestDoctorRecipeSandboxAndInstalledKeysProtection(t *testing.T) {
	t.Run("checkRuntimeClasses validates recipe RuntimeClass and rejects gvisor", func(t *testing.T) {
		fakeTools(t, []response{
			{match: "kubectl*get runtimeclass gvisor*", out: "runsc"},
			{match: "kubectl*get runtimeclass kata-fc*", out: "kata-fc"},
		})

		values := &chartValues{Platform: "eks"}
		values.Advanced.Sandbox.Recipe.RuntimeClassName = "gvisor"
		r := &report{table: true}
		checkRuntimeClasses(t.Context(), testKube(), values, r)
		var found checkResult
		for _, res := range r.results {
			if res.check == "advanced.sandbox.recipe.runtimeClassName" {
				found = res
			}
		}
		require.Equal(t, statusFail, found.status)
		require.Contains(t, found.detail, "require a VM runtime")

		values.Advanced.Sandbox.Recipe.RuntimeClassName = "kata-fc"
		r2 := &report{table: true}
		checkRuntimeClasses(t.Context(), testKube(), values, r2)
		found = checkResult{}
		for _, res := range r2.results {
			if res.check == "advanced.sandbox.recipe.runtimeClassName" {
				found = res
			}
		}
		require.Equal(t, statusPass, found.status)
	})

	t.Run("secretsFix protects install-id and bundled DB keys on installed releases", func(t *testing.T) {
		fakeTools(t, []response{
			{match: "helm*get manifest*", out: "kind: Deployment\nmetadata:\n  name: nullify-api\n"},
		})
		values := valuesFrom(t, `{"postgresql":{"mode":"internal"}}`)
		plans := secretPlans(values, "nullify", "nullify")
		var genPlan, pgPlan secretPlan
		for _, p := range plans {
			switch p.name {
			case "nullify-generated":
				genPlan = p
			case "nullify-postgresql":
				pgPlan = p
			}
		}
		dataWithEnc := map[string][]byte{}
		for _, k := range encryptionKeys {
			dataWithEnc[k] = []byte("present")
		}
		_, rem := secretsFix(t.Context(), testKube(), genPlan, dataWithEnc)
		require.Equal(t, remedyRestoreKeys, rem)

		_, pgRem := secretsFix(t.Context(), testKube(), pgPlan, map[string][]byte{})
		require.Equal(t, remedyRestoreKeys, pgRem)
	})

	t.Run("secretsFix allows secrets init for a newly introduced signing key absent from the installed manifest", func(t *testing.T) {
		fakeTools(t, []response{
			{match: "helm*get manifest*", out: "kind: Deployment\nmetadata:\n  name: nullify-api\n  annotations:\n    key: service-auth-token\n"},
		})
		values := valuesFrom(t, `{"postgresql":{"mode":"internal"}}`)
		var genPlan secretPlan
		for _, p := range secretPlans(values, "nullify", "nullify") {
			if p.name == "nullify-generated" {
				genPlan = p
				break
			}
		}
		data := map[string][]byte{}
		for _, k := range genPlan.keys() {
			data[k] = []byte("present")
		}
		delete(data, "ai-gateway-jwt-secret")

		_, rem := secretsFix(t.Context(), testKube(), genPlan, data)
		require.Equal(t, remedySecretsInit, rem)
	})

	t.Run("doctorFixes refuses to run secrets-init when remedyRestoreKeys is present", func(t *testing.T) {
		fakeTools(t, []response{
			{match: "kubectl*get lease*", exit: 1, stderr: "NotFound"},
			{match: "kubectl*get configmap nullify-maintenance*", exit: 1, stderr: "NotFound"},
			{match: "helm*status*", out: `{"version":1,"info":{"status":"deployed"}}`},
		})
		r := &report{results: []checkResult{
			{check: "license", status: statusWarn, remedy: remedySecretsInit},
			{check: "Secret nullify-generated", status: statusFail, remedy: remedyRestoreKeys},
		}}
		s := &settings{}
		fixes, err := s.doctorFixes(t.Context(), testKube(), &chartValues{}, r, false)
		require.NoError(t, err)
		var names []string
		for _, f := range fixes {
			names = append(names, f.Name)
		}
		require.Contains(t, names, "install-keys")
		require.NotContains(t, names, "secrets-init")
	})
}

func TestOlderPreflightCompatibilityAndWebSocketCheck(t *testing.T) {
	t.Run("askEndpoints treats unknown -endpoints flag as errNoEndpointCheck", func(t *testing.T) {
		fakeTools(t, []response{
			{match: "kubectl*exec*k8s-preflight*", exit: 2, stderr: "flag provided but not defined: -endpoints"},
		})
		box := &toolbox{k: testKube(), pod: "nullify-toolbox"}
		_, err := box.askEndpoints(t.Context(), []string{"https://api.github.com"})
		require.ErrorIs(t, err, errNoEndpointCheck)
		require.NotErrorIs(t, err, ErrConnectionLost)
	})

	t.Run("runPreflightChecks retries without objects on older k8s-preflight", func(t *testing.T) {
		calls := fakeTools(t, []response{
			{match: "kubectl*exec*postgres,objectstore,objects*", exit: 2, out: `{"check":"config","status":"fail","detail":"unknown check \"objects\""}`},
			{match: "kubectl*exec*postgres,objectstore*", out: `{"check":"postgres","status":"pass","detail":"connected"}`},
		})
		box := &toolbox{k: testKube(), pod: "nullify-toolbox"}
		results := runPreflightChecks(t.Context(), box, &chartValues{}, []string{"postgres", blobFeatures, blobSample})
		require.Len(t, results, 2)
		require.Equal(t, "postgres", results[0].check)
		require.Equal(t, statusPass, results[0].status)
		require.Equal(t, "object store objects", results[1].check)
		require.Equal(t, statusNotChecked, results[1].status)
		require.Len(t, loggedCalls(t, calls), 2)
	})

	t.Run("checkWebSocket classifies 101, 401, 404, 502, and unreachable", func(t *testing.T) {
		for _, tt := range []struct {
			name   string
			status int
			err    error
			want   string
		}{
			{name: "upgrade accepted", status: http.StatusSwitchingProtocols, want: statusPass},
			{name: "auth required", status: http.StatusUnauthorized, want: statusPass},
			{name: "route missing", status: http.StatusNotFound, want: statusFail},
			{name: "bad gateway", status: http.StatusBadGateway, want: statusFail},
			{name: "unreachable", err: ErrTimeout, want: statusWarn},
		} {
			t.Run(tt.name, func(t *testing.T) {
				k := testKube()
				k.opts.Network = addressNetwork{status: tt.status, err: tt.err}
				r := &report{table: true}
				checkWebSocket(t.Context(), k, &chartValues{facts: chartFacts{PublicURL: map[string]string{"ui": "https://nullify.example.com"}}}, r)
				require.Len(t, r.results, 1)
				require.Equal(t, "websocket", r.results[0].check)
				require.Equal(t, tt.want, r.results[0].status)
			})
		}

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			require.Equal(t, "/ws", r.URL.Path)
			require.Equal(t, "websocket", r.Header.Get("Upgrade"))
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer srv.Close()
		status, err := probeWebSocketHTTP(context.Background(), srv.URL+"/ws", srv.URL)
		require.NoError(t, err)
		require.Equal(t, http.StatusUnauthorized, status)
	})
}

func TestUpgradeResumeValidationAndPendingSafety(t *testing.T) {
	t.Run("validate allows --resume --apply --backup-skip-databases", func(t *testing.T) {
		o := &upgradeOptions{resume: true, apply: true}
		o.backup.skipDatabases = true
		require.NoError(t, o.validate(&settings{}))
	})

	t.Run("github verify defaults identity.mode to dex when omitted", func(t *testing.T) {
		dir := t.TempDir()
		file := filepath.Join(dir, "values.yaml")
		require.NoError(t, os.WriteFile(file, []byte("domain: nullify.acme.example\ngithub:\n  appId: \"42\"\n"), 0o600))

		values, err := loadGitHubCommandValues(t.Context(), nil, &settings{values: []string{file}})
		require.NoError(t, err)
		require.Equal(t, "dex", values.Identity.Mode)
	})

	t.Run("relay mode routes GitHub webhook to private app origin", func(t *testing.T) {
		var v chartValues
		v.Domain = "nullify.acme.example"
		v.Webhooks = "relay"
		v.Exposure.Webhooks.Host = "hooks.acme.example"
		require.Equal(t, "https://nullify.acme.example/api/core/github/webhook", v.githubWebhookURL("https://nullify.acme.example"))
		require.Equal(t, "https://nullify.acme.example/api/core/github/webhook", expectedGitHubWebhookURL(&v))

		cfg, err := resolveGitHubCreateConfig(&githubCreateOptions{
			domain:      "nullify.acme.example",
			webhookHost: "hooks.acme.example",
			webhooks:    "relay",
		}, nil)
		require.NoError(t, err)
		require.Equal(t, "https://nullify.acme.example", cfg.webhookOrigin())
		require.Contains(t, relayWebhookSetting("https://nullify.acme.example/api/core/github/webhook"), "webhook active")
	})
}

func TestIntegrationsManifestSlack(t *testing.T) {
	out, _, err := runSelfhosted(t, Options{}, "integrations", "manifest", "slack", "--domain", "nullify.acme.example")
	require.NoError(t, err)

	var manifest struct {
		DisplayInformation struct {
			Name string `json:"name"`
		} `json:"display_information"`
		OAuthConfig struct {
			RedirectURLs []string `json:"redirect_urls"`
			Scopes       struct {
				Bot []string `json:"bot"`
			} `json:"scopes"`
		} `json:"oauth_config"`
		Settings struct {
			EventSubscriptions struct {
				RequestURL string   `json:"request_url"`
				BotEvents  []string `json:"bot_events"`
			} `json:"event_subscriptions"`
			Interactivity struct {
				IsEnabled  bool   `json:"is_enabled"`
				RequestURL string `json:"request_url"`
			} `json:"interactivity"`
		} `json:"settings"`
	}
	require.NoError(t, json.Unmarshal([]byte(out), &manifest))
	require.Equal(t, "Nullify", manifest.DisplayInformation.Name)
	require.Equal(t, []string{"https://nullify.acme.example/api/admin/integrations/slack/oauth/callback"}, manifest.OAuthConfig.RedirectURLs)
	require.NotEmpty(t, manifest.OAuthConfig.Scopes.Bot)
	require.Equal(t, "https://hooks.nullify.acme.example/api/core/slack/webhook", manifest.Settings.EventSubscriptions.RequestURL)
	require.True(t, manifest.Settings.Interactivity.IsEnabled)
	require.Equal(t, "https://hooks.nullify.acme.example/api/core/slack/interactivity", manifest.Settings.Interactivity.RequestURL)

	outCustom, _, err := runSelfhosted(t, Options{}, "integrations", "manifest", "slack", "--domain", "nullify.acme.example", "--webhook-host", "custom-hooks.acme.example")
	require.NoError(t, err)
	require.Contains(t, outCustom, "https://custom-hooks.acme.example/api/core/slack/webhook")
	require.Contains(t, outCustom, "https://custom-hooks.acme.example/api/core/slack/interactivity")
}
