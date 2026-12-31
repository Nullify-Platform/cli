package operator

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/release"
)

func TestLostKeysIgnoresOptionalSecretRefsAndNonSecretText(t *testing.T) {
	const manifest = `---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: nullify-api
  annotations:
    note: ai-gateway-jwt-secret wrapping-key-k1 recipes-registry-private.pem
spec:
  template:
    spec:
      containers:
        - name: api
          env:
            - name: AI_GATEWAY_JWT_SECRET
              valueFrom:
                secretKeyRef:
                  name: nullify-generated
                  key: ai-gateway-jwt-secret
                  optional: true
            - name: SERVICE_AUTH_TOKEN
              valueFrom:
                secretKeyRef:
                  name: nullify-generated
                  key: service-auth-token
          envFrom:
            - secretRef:
                name: nullify-generated
                optional: true
      volumes:
        - name: recipes
          secret:
            secretName: nullify-generated
            optional: true
            items:
              - key: recipes-registry-private.pem
                path: private.pem
        - name: wrapping
          projected:
            sources:
              - secret:
                  name: nullify-generated
                  optional: true
                  items:
                    - key: wrapping-key-k1
                      path: k1
        - name: internal-tls
          secret:
            secretName: nullify-internal-tls
`
	fakeTools(t, []response{{match: "helm*get manifest*", out: manifest}})
	values := valuesFrom(t, `{"postgresql":{"mode":"external"},"objectStore":{"mode":"external"},"observability":{"mode":"otlp"}}`)
	var genPlan secretPlan
	for _, p := range secretPlans(values, "nullify", "nullify") {
		if p.name == "nullify-generated" {
			genPlan = p
			break
		}
	}

	baseData := map[string][]byte{}
	for _, key := range genPlan.keys() {
		baseData[key] = []byte("present")
	}

	t.Run("optional secretKeyRef, volume secret, and projected secret do not trigger remedyRestoreKeys", func(t *testing.T) {
		data := map[string][]byte{}
		for k, v := range baseData {
			data[k] = v
		}
		delete(data, "ai-gateway-jwt-secret")
		delete(data, "recipes-registry-private.pem")
		delete(data, "wrapping-key-k1")

		_, rem := secretsFix(t.Context(), testKube(), genPlan, data)
		require.Equal(t, remedySecretsInit, rem)

		installed, lost, err := lostKeys(t.Context(), testKube(), genPlan.name, []string{"ai-gateway-jwt-secret", "recipes-registry-private.pem", "wrapping-key-k1"})
		require.NoError(t, err)
		require.True(t, installed)
		require.Empty(t, lost)
	})

	t.Run("required secretKeyRef still triggers remedyRestoreKeys", func(t *testing.T) {
		data := map[string][]byte{}
		for k, v := range baseData {
			data[k] = v
		}
		delete(data, "service-auth-token")

		_, rem := secretsFix(t.Context(), testKube(), genPlan, data)
		require.Equal(t, remedyRestoreKeys, rem)
	})
}

func TestInitSecretsRespectsExternalWriters(t *testing.T) {
	values := valuesFrom(t, `{"postgresql":{"mode":"external"},"objectStore":{"mode":"external"},"observability":{"mode":"otlp"}}`)
	var genPlan secretPlan
	for _, p := range secretPlans(values, "nullify", "nullify") {
		if p.name == "nullify-generated" {
			genPlan = p
			break
		}
	}
	fullData := map[string]string{}
	for _, k := range genPlan.keys() {
		fullData[k] = base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	}
	partialData := map[string]string{}
	for k, v := range fullData {
		partialData[k] = v
	}
	delete(partialData, "service-auth-token")

	marshalSecret := func(meta map[string]any, data map[string]string) string {
		raw, err := json.Marshal(map[string]any{"metadata": meta, "data": data})
		require.NoError(t, err)
		return string(raw)
	}

	writers := []struct {
		name       string
		meta       map[string]any
		wantWriter string
	}{
		{
			name:       "ExternalSecret ownerReference",
			meta:       map[string]any{"name": "nullify-generated", "ownerReferences": []any{map[string]any{"kind": "ExternalSecret", "name": "nullify-generated"}}},
			wantWriter: "ExternalSecret nullify-generated",
		},
		{
			name:       "External Secrets Operator annotation",
			meta:       map[string]any{"name": "nullify-generated", "annotations": map[string]any{"reconcile.external-secrets.io/data-hash": "abc"}},
			wantWriter: "External Secrets Operator",
		},
		{
			name:       "Secrets Store CSI driver label",
			meta:       map[string]any{"name": "nullify-generated", "labels": map[string]any{"secrets-store.csi.k8s.io/managed": "true"}},
			wantWriter: "the Secrets Store CSI driver",
		},
	}

	for _, w := range writers {
		t.Run(w.name+" complete secret is never patched", func(t *testing.T) {
			calls := fakeTools(t, []response{
				{match: "kubectl*get secret nullify-generated*", out: marshalSecret(w.meta, fullData)},
				{match: "kubectl*"},
			})
			k := testKube()

			err := initSecretsChecked(t.Context(), k, values, keyGuard{})
			require.NoError(t, err)
			for _, call := range loggedCalls(t, calls) {
				require.NotContains(t, call, "patch secret nullify-generated")
			}
		})

		t.Run(w.name+" missing key refuses mutation and reports external writer", func(t *testing.T) {
			calls := fakeTools(t, []response{
				{match: "kubectl*get secret nullify-generated*", out: marshalSecret(w.meta, partialData)},
				{match: "kubectl*"},
			})
			k := testKube()

			err := initSecretsChecked(t.Context(), k, values, keyGuard{})
			require.ErrorIs(t, err, ErrSecretIncomplete)
			require.ErrorContains(t, err, w.wantWriter)
			for _, call := range loggedCalls(t, calls) {
				require.NotContains(t, call, "patch secret nullify-generated")
			}

			r := &report{table: true}
			checkSecretPlans(t.Context(), k, values, r)
			require.Len(t, r.results, 1)
			require.Equal(t, statusFail, r.results[0].status)
			require.Equal(t, remedyNone, r.results[0].remedy)
			require.Contains(t, r.results[0].fix, w.wantWriter)
		})
	}
}

func TestInitSecretsCheckedProtectsInstalledIdentityAndDatastoreSecrets(t *testing.T) {
	values := valuesFrom(t, `{"postgresql":{"mode":"internal"},"objectStore":{"mode":"external"},"observability":{"mode":"otlp"}}`)
	var genPlan secretPlan
	for _, p := range secretPlans(values, "nullify", "nullify") {
		if p.name == "nullify-generated" {
			genPlan = p
			break
		}
	}
	fullGen := map[string]string{}
	for _, k := range genPlan.keys() {
		fullGen[k] = base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	}
	marshalData := func(name string, data map[string]string) string {
		raw, err := json.Marshal(map[string]any{"metadata": map[string]any{"name": name}, "data": data})
		require.NoError(t, err)
		return string(raw)
	}
	const installedManifest = `kind: Deployment
metadata:
  name: nullify-api
spec:
  template:
    spec:
      containers:
      - name: api
        env:
        - name: NULLIFY_INSTALL_ID
          valueFrom:
            secretKeyRef:
              name: nullify-generated
              key: install-id
      volumes:
      - name: usage-key
        secret:
          secretName: nullify-generated
          items:
          - key: usage-signing-key.pem
            path: usage.pem
`

	t.Run("missing install-id on installed release returns ErrKeysLost", func(t *testing.T) {
		noID := map[string]string{}
		for k, v := range fullGen {
			noID[k] = v
		}
		delete(noID, "install-id")
		fakeTools(t, []response{
			{match: "helm*get manifest*", out: installedManifest},
			{match: "kubectl*get secret nullify-generated*", out: marshalData("nullify-generated", noID)},
			{match: "kubectl*get secret nullify-postgresql*", out: marshalData("nullify-postgresql", map[string]string{"owner-password": "YQ=="})},
		})
		err := initSecretsChecked(t.Context(), testKube(), values, keyGuard{})
		require.ErrorIs(t, err, ErrKeysLost)
		require.ErrorContains(t, err, "install-id")
	})

	t.Run("missing usage-signing-key.pem on installed release returns ErrKeysLost", func(t *testing.T) {
		noUsage := map[string]string{}
		for k, v := range fullGen {
			noUsage[k] = v
		}
		delete(noUsage, usageSigningKeyName)
		fakeTools(t, []response{
			{match: "helm*get manifest*", out: installedManifest},
			{match: "kubectl*get secret nullify-generated*", out: marshalData("nullify-generated", noUsage)},
			{match: "kubectl*get secret nullify-postgresql*", out: marshalData("nullify-postgresql", map[string]string{"owner-password": "YQ=="})},
		})
		err := initSecretsChecked(t.Context(), testKube(), values, keyGuard{})
		require.ErrorIs(t, err, ErrKeysLost)
		require.ErrorContains(t, err, usageSigningKeyName)
	})

	t.Run("empty bundled postgresql Secret on installed release returns ErrKeysLost", func(t *testing.T) {
		fakeTools(t, []response{
			{match: "helm*get manifest*", out: installedManifest},
			{match: "kubectl*get secret nullify-generated*", out: marshalData("nullify-generated", fullGen)},
			{match: "kubectl*get secret nullify-postgresql*", out: marshalData("nullify-postgresql", map[string]string{})},
		})
		err := initSecretsChecked(t.Context(), testKube(), values, keyGuard{})
		require.ErrorIs(t, err, ErrKeysLost)
		require.ErrorContains(t, err, "nullify-postgresql")
	})

	t.Run("missing install-id on GitOps factsSchema 3 release without install-id in requiredSecretKeys returns ErrKeysLost", func(t *testing.T) {
		noID := map[string]string{}
		for k, v := range fullGen {
			noID[k] = v
		}
		delete(noID, "install-id")
		fakeTools(t, append(renderedRelease(t, map[string]any{"domain": "a.example"}),
			response{match: "kubectl*get secret nullify-generated*", out: marshalData("nullify-generated", noID)},
			response{match: "kubectl*get secret nullify-postgresql*", out: marshalData("nullify-postgresql", map[string]string{"owner-password": "YQ=="})},
		))
		err := initSecretsChecked(t.Context(), testKube(), values, keyGuard{})
		require.ErrorIs(t, err, ErrKeysLost)
		require.ErrorContains(t, err, "install-id")
	})

	t.Run("replacesDataKey detects wrapping-key-k1 and gitmirror-signing-scope-key", func(t *testing.T) {
		require.True(t, replacesDataKey(map[string]string{"wrapping-key-k1": "a"}, map[string]string{"wrapping-key-k1": "b"}))
		require.True(t, replacesDataKey(map[string]string{"gitmirror-signing-scope-key": "a"}, map[string]string{"gitmirror-signing-scope-key": "b"}))
		require.False(t, replacesDataKey(map[string]string{"wrapping-key-k1": "a"}, map[string]string{"wrapping-key-k1": "a"}))
	})
}

func TestBundleRolloutAndWaitRecognizeVulndbBundleJobs(t *testing.T) {
	const longRelease = "my-very-long-production-release-name"
	require.True(t, isBundleImportJob(longRelease+"-vulndb-bundle-29956100", longRelease))
	require.True(t, isBundleImportJob("my-very-long-production-vulndb-bundle-0123abcd-29956100", longRelease))
	require.False(t, isBundleImportJob(longRelease+"-vulndb-bundle-notanumber", longRelease))

	const bundleValues = `{"advanced":{"vulnDatabase":{"toolData":{"source":"bundle","bundleBucket":"vulndata","bundlePrefix":"vulndb/current"}}}}`
	bundlePod := `{"metadata":{"name":"` + longRelease + `-vulndb-bundle-29956100-abc","labels":{"app.kubernetes.io/component":"vulndb-refresh","batch.kubernetes.io/job-name":"` + longRelease + `-vulndb-bundle-29956100"}},"status":{"phase":"Running","containerStatuses":[{"name":"osv","state":{"running":{"startedAt":"2026-12-16T10:00:00Z"}}}]}}`
	waitingDB := `{"metadata":{"name":"` + longRelease + `-vuln-database-x","labels":{"app.kubernetes.io/component":"vuln-database"}},"status":{"phase":"Running","containerStatuses":[{"name":"vuln-database","ready":false,"state":{"running":{"startedAt":"2026-12-16T10:00:00Z"}}}]}}`
	notReadyDeploy := `{"items":[{"kind":"Deployment","metadata":{"name":"` + longRelease + `-vuln-database","generation":1},"spec":{"replicas":1},"status":{"observedGeneration":1,"replicas":1,"updatedReplicas":1}}]}`

	t.Run("checkRollout warns instead of failing during vulndb-bundle import", func(t *testing.T) {
		fakeTools(t, []response{
			{match: "helm*get values*", out: bundleValues},
			{match: "kubectl*get deployment,statefulset,daemonset*", out: notReadyDeploy},
			{match: "kubectl*get pods*", out: podsJSON(bundlePod, waitingDB)},
			{match: "kubectl*get jobs*", out: `{"items":[]}`},
		})
		k := &kube{namespace: "nullify", release: longRelease}
		r := &report{table: true}

		checkRollout(t.Context(), k, r)

		require.Len(t, r.results, 1)
		require.Equal(t, statusWarn, r.results[0].status)
		require.Contains(t, r.results[0].detail, "importing osv")
	})

	t.Run("waitVulnDatabase succeeds when vulndb-bundle import holds vuln-database", func(t *testing.T) {
		fakeTools(t, []response{
			{match: "helm*get values*", out: bundleValues},
			{match: "kubectl*get deployment*", out: notReadyDeploy},
			{match: "kubectl*get pods*", out: podsJSON(bundlePod, waitingDB)},
			{match: "kubectl*get jobs*", out: `{"items":[]}`},
		})
		var stderr bytes.Buffer
		k := &kube{namespace: "nullify", release: longRelease, stdout: &bytes.Buffer{}, stderr: &stderr}

		err := waitVulnDatabase(t.Context(), k, longRelease+"-vuln-database", time.Now().Add(5*time.Second))
		require.NoError(t, err)
		require.Contains(t, stderr.String(), "ready when the first vulnerability data import ends (importing osv")
	})
}

func TestLogsCronJobTargetsAndHealthHints(t *testing.T) {
	t.Run("checkTemporal advises temporal-frontend", func(t *testing.T) {
		fakeTools(t, []response{{match: "kubectl*exec*", exit: 1, stderr: "command terminated with exit code 1"}})
		box := &toolbox{k: testKube(), pod: "nullify-toolbox"}
		r := &report{table: true}

		checkTemporal(t.Context(), box, "temporal:7233", r)

		require.Len(t, r.results, 1)
		require.Equal(t, statusFail, r.results[0].status)
		require.Contains(t, r.results[0].fix, "nullify selfhosted logs temporal-frontend")
		require.NotContains(t, r.results[0].fix, "logs temporal;")
	})

	t.Run("firstImport hints advise vulndb-first-import and vulndb-bundle instead of vulndb-refresh", func(t *testing.T) {
		now := time.Date(2026, 12, 16, 10, 25, 0, 0, time.UTC)
		running := firstImport{sources: []string{"osv"}, started: now.Add(-10 * time.Minute)}
		require.Contains(t, running.resultForMode(now, false, false).fix, "logs vulndb-first-import")
		require.Contains(t, running.resultForMode(now, false, true).fix, "logs vulndb-bundle")
		require.NotContains(t, running.resultForMode(now, false, false).fix, "vulndb-refresh")
		require.NotContains(t, running.resultForMode(now, false, true).fix, "vulndb-refresh")

		failed := firstImport{failures: 1, cause: "osv failed"}
		require.Contains(t, failed.resultForMode(now, false, false).fix, "logs vulndb-first-import")
		require.Contains(t, failed.resultForMode(now, false, true).fix, "logs vulndb-bundle")
	})

	t.Run("logs resolves unprefixed vulndb CronJob targets to their newest Job", func(t *testing.T) {
		for _, tt := range []struct {
			target  string
			jobsOut string
			wantJob string
		}{
			{
				target:  "vulndb-first-import",
				jobsOut: "nullify-vulndb-osv-100\nnullify-vulndb-first-import-0a1b2c3d-100\nnullify-vulndb-first-import-0a1b2c3d-200\n",
				wantJob: "nullify-vulndb-first-import-0a1b2c3d-200",
			},
			{
				target:  "vulndb-bundle",
				jobsOut: "nullify-vulndb-bundle-100\nnullify-vulndb-bundle-200\n",
				wantJob: "nullify-vulndb-bundle-200",
			},
			{
				target:  "vulndb-release-index",
				jobsOut: "nullify-vulndb-release-index-100\nnullify-vulndb-release-index-300\n",
				wantJob: "nullify-vulndb-release-index-300",
			},
		} {
			t.Run(tt.target, func(t *testing.T) {
				calls := fakeTools(t, []response{
					{match: "kubectl get pods *--output=name", out: ""},
					{match: "kubectl*get pods *job-name *--sort-by*", out: tt.jobsOut},
					{match: "kubectl*logs *"},
				})
				k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
				require.NoError(t, logs(t.Context(), k, tt.target, nil))
				require.Contains(t, strings.Join(loggedCalls(t, calls), "\n"), "logs --selector batch.kubernetes.io/job-name="+tt.wantJob)
			})
		}
	})
}

func TestSupportBundlePIIRedactionDedupAndInterleavedLogCap(t *testing.T) {
	t.Run("redactBundleValues and redactSupportBundleOutput scrub emails, subjects, usernames, and nlc1 tokens", func(t *testing.T) {
		rawValues := []byte(`{
			"admin":{"email":"alice@acme.example","subject":"oidc-sub-12345"},
			"identity":{"dex":{"staticPasswords":[{"email":"bob@acme.example","username":"bob-admin","userID":"uid-99","hash":"$2a$10$hash"}]}},
			"advanced":{"email":{"smtp":{"from":"noreply@acme.example","username":"smtp-user-1"}}}
		}`)
		redactedVals := string(redactBundleValues(rawValues))
		for _, leaked := range []string{"alice@acme.example", "oidc-sub-12345", "bob@acme.example", "bob-admin", "uid-99", "noreply@acme.example", "smtp-user-1"} {
			require.NotContains(t, redactedVals, leaked)
		}

		configYAML := "data:\n  NULLIFY_OIDC_BOOTSTRAP_ADMINS: alice@acme.example,oidc-sub-999\n  SMTP_FROM: alerts@acme.example\n  SMTP_USERNAME: mailer-svc\n  NULLIFY_BLOB_GCS_SIGNER_EMAIL: gcs@proj.iam.gserviceaccount.com\n"
		redactedCfg := string(redactSupportBundleOutput([]byte(configYAML)))
		for _, leaked := range []string{"alice@acme.example", "oidc-sub-999", "alerts@acme.example", "mailer-svc", "gcs@proj.iam.gserviceaccount.com"} {
			require.NotContains(t, redactedCfg, leaked)
		}

		logLine := "[pod/nullify-api/api] {\"msg\":\"login\",\"email\":\"carol@acme.example\",\"subject\":\"sub-777\",\"username\":\"carol\",\"note\":\"token nlc1_secretInstallToken_99 failed\"}\n"
		redactedLog := string(redactSupportBundleOutput([]byte(logLine)))
		for _, leaked := range []string{"carol@acme.example", "sub-777", "carol", "nlc1_secretInstallToken_99"} {
			require.NotContains(t, redactedLog, leaked)
		}
	})

	t.Run("interleaved container logs enforce per-container byte cap", func(t *testing.T) {
		tail := &logTail{limit: 30}
		input := strings.Join([]string{
			"[pod/a/c1] one",
			"[pod/a/c2] one",
			"[pod/a/c1] two",
			"[pod/a/c2] two",
			"[pod/a/c1] three",
			"[pod/a/c2] three",
		}, "\n") + "\n"
		_, err := tail.Write([]byte(input))
		require.NoError(t, err)
		got := string(tail.bytes())
		require.NotContains(t, got, "[pod/a/c1] one")
		require.NotContains(t, got, "[pod/a/c2] one")
		require.Contains(t, got, "[pod/a/c1] three")
		require.Contains(t, got, "[pod/a/c2] three")
		require.Equal(t, 2, strings.Count(got, "... lines left out"))
	})

	t.Run("single-namespace install deduplicates tar entries and skips disabled recipe-sandbox", func(t *testing.T) {
		calls := fakeTools(t, []response{
			{match: "helm*get values*", out: `{"advanced":{"jobs":{"namespace":"nullify"}}}`},
			{match: "kubectl*get pods*", out: `{"items":[]}`},
			{match: "kubectl*"},
			{match: "helm*"},
		})
		output := filepath.Join(t.TempDir(), "bundle.tar.gz")
		k := &kube{namespace: "nullify", release: "nullify", stdout: io.Discard, stderr: io.Discard}
		require.NoError(t, supportBundle(t.Context(), k, output, "1h", false))

		f, err := os.Open(output)
		require.NoError(t, err)
		defer f.Close()
		gz, err := gzip.NewReader(f)
		require.NoError(t, err)
		defer gz.Close()
		tr := tar.NewReader(gz)
		seen := map[string]int{}
		for h, err := tr.Next(); err != io.EOF; h, err = tr.Next() {
			require.NoError(t, err)
			seen[h.Name]++
			require.Equal(t, 1, seen[h.Name], "duplicate tar entry %s", h.Name)
			require.NotContains(t, h.Name, "nullify-recipe-sandbox")
		}
		require.NotContains(t, strings.Join(loggedCalls(t, calls), "\n"), "nullify-recipe-sandbox")
	})

	t.Run("cancelled context removes partial archive and returns error", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		output := filepath.Join(t.TempDir(), "cancelled.tar.gz")
		k := &kube{namespace: "nullify", release: "nullify", stdout: io.Discard, stderr: io.Discard}
		err := supportBundle(ctx, k, output, "1h", false)
		require.ErrorIs(t, err, context.Canceled)
		require.NoFileExists(t, output)
	})
}

func TestCheckWebhookRouteRefuses403AndSlackRequiresHTTPSHost(t *testing.T) {
	statusClient := func(code int) *http.Client {
		return &http.Client{Transport: roundTrip(func(*http.Request) *http.Response {
			rec := httptest.NewRecorder()
			rec.WriteHeader(code)
			return rec.Result()
		})}
	}

	for _, tt := range []struct {
		name       string
		vendor     string
		status     int
		wantStatus string
		wantDetail string
	}{
		{name: "linear 400 passes", vendor: "linear", status: http.StatusBadRequest, wantStatus: statusPass},
		{name: "linear 403 fails", vendor: "linear", status: http.StatusForbidden, wantStatus: statusFail, wantDetail: "HTTP 403 Forbidden"},
		{name: "jira 401 passes", vendor: "jira", status: http.StatusUnauthorized, wantStatus: statusPass},
		{name: "jira 403 fails", vendor: "jira", status: http.StatusForbidden, wantStatus: statusFail, wantDetail: "HTTP 403 Forbidden"},
		{name: "teams 401 passes", vendor: "teams", status: http.StatusUnauthorized, wantStatus: statusPass},
		{name: "teams 503 fails", vendor: "teams", status: http.StatusServiceUnavailable, wantStatus: statusFail, wantDetail: "HTTP 503"},
		{name: "teams 403 fails", vendor: "teams", status: http.StatusForbidden, wantStatus: statusFail, wantDetail: "HTTP 403 Forbidden"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := &report{out: io.Discard}
			checkWebhookRoute(t.Context(), statusClient(tt.status), tt.vendor, "https://hooks.example.com/api/core/"+tt.vendor+"/webhook", r)
			require.Len(t, r.results, 1)
			require.Equal(t, tt.wantStatus, r.results[0].status)
			if tt.wantDetail != "" {
				require.Contains(t, r.results[0].detail, tt.wantDetail)
			}
		})
	}

	t.Run("checkSlackEvents fails clearly when webhook host is missing", func(t *testing.T) {
		r := &report{out: io.Discard}
		checkSlackEvents(t.Context(), statusClient(http.StatusOK), "/api/core/slack/webhook", "signing", r)
		require.Len(t, r.results, 1)
		require.Equal(t, statusFail, r.results[0].status)
		require.Contains(t, r.results[0].detail, "exposure.webhooks.host")
		require.Contains(t, r.results[0].fix, "integrations setup slack --webhook-host")
	})
}

func TestInstallStatusPreservesExpiringTokensAndServerHealthFields(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	payload := `{
		"release":{"version":"1.4.0"},
		"license":{"state":"active","id":"lic-1","customer":"Acme","plan":"enterprise"},
		"limits":[{"name":"scansPerPeriod","limit":100,"used":25,"period":"month"}],
		"modes":{"billing":"connected","ai":"byok"},
		"usageReport":{"pendingDays":0},
		"update":{
			"latestVersion":"1.4.0",
			"notice":{"state":"current","withdrawn":"critical bug","securityFix":true,"securityFixVersion":"1.4.1"}
		},
		"vulnData":{"status":"ok","sources":[]},
		"migrations":{"key":"m1","applied":true},
		"maintenance":{"held":false},
		"licenseSync":{"enabled":true,"result":"current","credentialEndsAt":"2026-12-28T00:00:00Z"},
		"expiringTokens":{"tokens":[{"serviceAccountName":"ci-bot","expiresAt":"2026-12-23T00:00:00Z"}]},
		"checkedAt":"2026-12-20T11:59:00Z",
		"healthChecklist":[
			{"id":"db-migrations","category":"database","title":"Migrations","status":"pass","summary":"up to date","checkedAt":"2026-12-20T11:59:00Z"},
			{"id":"messaging-queues","category":"queues","title":"Messaging queues","status":"warn","summary":"backlog growing","detail":"250 visible","remediationCommand":"nullify selfhosted health","checkedAt":"2026-12-20T11:59:00Z"}
		]
	}`

	var state InstallState
	require.NoError(t, json.Unmarshal([]byte(payload), &state))
	require.NotNil(t, state.ExpiringTokens)
	require.Len(t, state.ExpiringTokens.Tokens, 1)
	require.Equal(t, "ci-bot", state.ExpiringTokens.Tokens[0].ServiceAccountName)
	require.NotNil(t, state.Update.Notice)
	require.Equal(t, "critical bug", state.Update.Notice.Withdrawn)
	require.True(t, state.Update.Notice.SecurityFix)
	require.Equal(t, "1.4.1", state.Update.Notice.SecurityFixVersion)
	require.NotNil(t, state.LicenseSync.CredentialEndsAt)
	require.Equal(t, "month", state.Limits[0].Period)
	require.NotNil(t, state.CheckedAt)
	require.Len(t, state.HealthChecklist, 2)

	reencoded, err := json.Marshal(&state)
	require.NoError(t, err)
	require.Contains(t, string(reencoded), `"expiringTokens"`)
	require.Contains(t, string(reencoded), `"healthChecklist"`)
	require.Contains(t, string(reencoded), `"credentialEndsAt"`)

	var out bytes.Buffer
	require.NoError(t, printInstallStateAt(&out, &state, now))
	text := out.String()
	require.Contains(t, text, "scansPerPeriod 25 of 100 per month")
	require.Contains(t, text, "install credential ends 2026-12-28T00:00:00Z")
	require.Contains(t, text, "WARNING: this release is withdrawn: critical bug")
	require.Contains(t, text, "WARNING: security fix available in 1.4.1")
	require.Contains(t, text, "API tokens:   1 expiring soon:")
	require.Contains(t, text, "ci-bot expires 2026-12-23")
	require.Contains(t, text, "[WARN] Messaging queues: backlog growing: 250 visible")
	require.NotContains(t, text, "[PASS] Migrations")
}

func TestTerraformModuleHintsHaveNoStaleManifestOrInfraGvisorAndPodIdentityFallback(t *testing.T) {
	for _, p := range platformSetups {
		require.NotContains(t, p.sandboxSetup, "cluster_manifest")
		require.NotContains(t, p.storageSetup, "cluster_manifest")
		require.NotContains(t, p.sandboxSetup, "infra/gvisor")
	}

	for _, mod := range []string{"eks", "aks", "oke", "iks"} {
		values := &chartValues{Platform: mod}
		values.facts.TerraformModules = map[string]string{mod: mod + "-abc123456789"}
		values.facts.TerraformModuleNeeded.Module = mod
		values.facts.TerraformModuleNeeded.Reason = "missing rules"
		r := &report{table: true}

		checkTerraformModule(t.Context(), testKube(), values, r)
		require.Len(t, r.results, 1)
		require.NotContains(t, r.results[0].fix, "cluster_manifest")
	}

	t.Run("cloudModule falls back to Platform for EKS Pod Identity", func(t *testing.T) {
		values := &chartValues{Platform: "eks"}
		values.facts.TerraformModules = map[string]string{"eks": "eks-abc123456789"}
		r := &report{table: true}

		checkTerraformModule(t.Context(), testKube(), values, r)
		require.Len(t, r.results, 1)
		require.Equal(t, statusWarn, r.results[0].status)
		require.Contains(t, r.results[0].detail, "eks module")
	})

	t.Run("setupRun.bundlePlatform skips platform.yaml when chart schema omits advanced.images.platform", func(t *testing.T) {
		fakeTools(t, []response{{match: "kubectl*get nodes*", out: `{"items":[` + arm64Node + `]}`}})
		cacheDir := t.TempDir()
		relDir := filepath.Join(cacheDir, "1.3.0")
		require.NoError(t, os.MkdirAll(relDir, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(relDir, "bundle.json"), []byte(`{"format":"nullify-offline-bundle/v2","architecture":"arm64"}`), 0o600))
		chartDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(chartDir, "values.schema.json"), []byte(`{"properties":{"advanced":{"properties":{"images":{"additionalProperties":false,"properties":{"registry":{"type":"string"}}}}}}}`), 0o600))

		m := &release.Manifest{Version: "1.3.0", Registries: release.Registries{Distribution: "registry.example.com"}}
		planned := &chartValues{}
		planned.Advanced.Images.Registry = "mirror.example/nullify"
		o := releaseOptions{chart: chartSource{ref: chartDir}}

		changed, err := selectBundlePlatform(t.Context(), testKube(), m, relDir, &o, planned)
		require.NoError(t, err)
		require.False(t, changed)
		require.Empty(t, o.set)
	})
}
