package operator

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const plannedAPI = `apiVersion: v1
kind: ConfigMap
metadata:
  name: nullify-operator
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: nullify-config
data:
  HTTPS_PROXY: http://proxy.corp.example:3128
  NO_PROXY: .svc,.corp.example
  SSL_CERT_DIR: /etc/ssl/certs:/etc/nullify/ca
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: nullify-api
spec:
  template:
    metadata:
      labels:
        app.kubernetes.io/name: nullify
        app.kubernetes.io/instance: nullify
        app.kubernetes.io/component: api
        nullify.io/workload: "true"
    spec:
      imagePullSecrets:
        - name: nullify-registry
      nodeSelector:
        pool: nullify
      priorityClassName: nullify-platform
      initContainers:
        - name: wait-for-schema
          image: registry.example.test/nullify/schema-runner@sha256:1
          imagePullPolicy: IfNotPresent
      containers:
        - name: api
          image: registry.example.test/nullify/api@sha256:2
          envFrom:
            - configMapRef: {name: nullify-config}
          volumeMounts:
            - {name: trust, mountPath: /etc/nullify/ca, readOnly: true}
      volumes:
        - name: trust
          projected:
            sources:
              - configMap: {name: nullify-trust}
`

func TestEgressProbeManifestTakesTheLabelsAndPullSecretsOfTheAPIPods(t *testing.T) {
	values := &chartValues{manifest: plannedAPI}

	template, err := plannedPodTemplate(values, "nullify-api")
	require.NoError(t, err)
	manifest, err := egressProbeManifest("nullify", template, values)
	require.NoError(t, err)

	labels := manifest["metadata"].(map[string]any)["labels"].(map[string]string)
	require.Equal(t, "true", labels["nullify.io/workload"], "the workload-egress NetworkPolicy selects the Pod")
	require.Equal(t, "nullify", labels["app.kubernetes.io/instance"])
	require.Equal(t, "toolbox", labels["app.kubernetes.io/component"], "the kube-api NetworkPolicy selects the Pod as it selects the api Pods")
	spec := manifest["spec"].(map[string]any)
	require.Equal(t, []any{map[string]any{"name": "nullify-registry"}}, spec["imagePullSecrets"])
	require.Equal(t, map[string]any{"pool": "nullify"}, spec["nodeSelector"])
	require.Equal(t, false, spec["automountServiceAccountToken"])
	require.NotContains(t, spec, "priorityClassName", "the chart makes the class, and the probe runs before the first install")
	container := spec["containers"].([]any)[0].(map[string]any)
	require.Equal(t, "registry.example.test/nullify/schema-runner@sha256:1", container["image"])
}

func TestEgressProbeManifestHasTheProxyAndTheCAsOfTheAPI(t *testing.T) {
	reference := func(key string) any {
		return map[string]any{"name": key, "valueFrom": map[string]any{"configMapKeyRef": map[string]any{"name": "nullify-config", "key": key, "optional": true}}}
	}
	template, err := plannedPodTemplate(&chartValues{manifest: plannedAPI}, "nullify-api")
	require.NoError(t, err)
	for _, tt := range []struct {
		name     string
		manifest string
		want     []any
	}{
		{name: "the planned values before the install", manifest: plannedAPI, want: []any{
			map[string]any{"name": "HTTPS_PROXY", "value": "http://proxy.corp.example:3128"},
			map[string]any{"name": "NO_PROXY", "value": ".svc,.corp.example"},
			map[string]any{"name": "SSL_CERT_DIR", "value": "/etc/ssl/certs:/etc/nullify/ca"},
		}},
		{name: "the ConfigMap of the installed release", want: []any{reference("HTTPS_PROXY"), reference("NO_PROXY"), reference("SSL_CERT_DIR"), reference("HTTP_PROXY")}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			values := &chartValues{manifest: tt.manifest}
			values.Advanced.Trust.CABundle = "corp CA"

			manifest, err := egressProbeManifest("nullify", template, values)

			require.NoError(t, err)
			spec := manifest["spec"].(map[string]any)
			container := spec["containers"].([]any)[0].(map[string]any)
			require.Equal(t, tt.want, container["env"])
			require.Equal(t, []any{map[string]any{"name": "trust", "mountPath": "/etc/nullify/ca", "readOnly": true}}, container["volumeMounts"])
			require.Equal(t, map[string]string{plannedCAAnnotation: "corp CA"}, manifest["metadata"].(map[string]any)["annotations"])
			require.Equal(t, []any{map[string]any{"name": "trust", "projected": map[string]any{"sources": []any{
				map[string]any{"configMap": map[string]any{"name": "nullify-trust", "optional": true}},
				map[string]any{"downwardAPI": map[string]any{"items": []any{map[string]any{"path": "planned-ca-bundle.pem",
					"fieldRef": map[string]any{"fieldPath": "metadata.annotations['nullify.io/planned-ca-bundle']"}}}}},
			}}}}, spec["volumes"])
		})
	}
}

func TestPlannedPodTemplateNeedsARenderedChart(t *testing.T) {
	_, err := plannedPodTemplate(&chartValues{}, "nullify-api")

	require.ErrorIs(t, err, ErrReleaseMissing)
}

func TestProbeTargets(t *testing.T) {
	setProbeWaits(t, 0)
	billing := egressTarget{url: "https://billing.example.test/v1", source: "the licence region"}
	downloads := egressTarget{url: "https://billing.example.test", source: "the vulnerability data", optional: true}
	database := egressTarget{url: "db.example.test:5432", source: "postgresql.external.host", direct: true, tcp: true}
	telemetry := egressTarget{url: "http://otel.example.test:4317", source: "observability.otlp.endpoint", tcp: true}
	const clock = `{"check":"clock.skew","status":"pass"}`
	refused := response{exit: 1, stderr: remoteExit + " 1", out: `{"check":"endpoint.billing.example.test:443","status":"fail","detail":"the outbound proxy refuses it","fix":"allow this host"}` + "\n" + clock}
	closed := `{"advanced":{"networkPolicy":{"enabled":true,"allowExternalEgress":false}}}`
	tests := []struct {
		name       string
		target     egressTarget
		values     string
		installed  bool
		answer     response
		status     string
		wantDetail string
		wantFix    string
	}{
		{name: "the server answers", target: billing, answer: response{out: `{"check":"endpoint.billing.example.test:443","status":"pass"}` + "\n" + clock}, status: statusPass, wantDetail: "a Pod of the release reaches billing.example.test:443"},
		{name: "the proxy refuses the host", target: billing, answer: refused, status: statusFail, wantDetail: "which the licence region names: the outbound proxy refuses it", wantFix: "allow this host"},
		{name: "an optional address", target: downloads, answer: refused, status: statusWarn, wantDetail: "the outbound proxy refuses it", wantFix: "allow this host"},
		{name: "the policies of the release", target: billing, values: closed, installed: true, answer: refused, status: statusFail, wantDetail: "refuses it", wantFix: "advanced.networkPolicy.allowedEgressCIDRs"},
		{name: "an image without the check", target: billing, answer: response{exit: 1, stderr: remoteExit + " 1", out: `{"check":"config","status":"fail","detail":"-checks \"endpoints\" is not one of postgres"}`},
			status: statusNotChecked, wantDetail: "is not tested", wantFix: upgradeForFacts},
		{name: "exec does not work", target: billing, answer: response{exit: 1, stderr: "forbidden"}, status: statusWarn, wantDetail: "billing.example.test:443 is not tested", wantFix: "pods/exec"},
		{name: "the database answers", target: database, status: statusPass, wantDetail: "reaches db.example.test:5432"},
		{name: "a firewall before the database", target: database, answer: response{exit: 1, stderr: remoteExit + " 1"}, status: statusFail, wantDetail: "which postgresql.external.host names", wantFix: "allow port 5432"},
		{name: "a database that does not resolve", target: database, answer: response{exit: 1, stderr: "nc: bad address 'db.example.test'\n" + remoteExit + " 1"}, status: statusFail,
			wantDetail: "the cluster DNS does not resolve db.example.test", wantFix: "make the DNS of the cluster resolve it"},
		{name: "a database behind the policies", target: database, values: closed, installed: true, answer: response{exit: 1, stderr: remoteExit + " 1"}, status: statusFail,
			wantDetail: "cannot reach db.example.test:5432", wantFix: "advanced.networkPolicy.allowedEgressCIDRs"},
		{name: "a connection that the proxy can make", target: telemetry, values: `{"advanced":{"proxy":{"httpsProxy":"http://proxy:3128"}}}`, answer: response{exit: 1, stderr: remoteExit + " 1"}, status: statusWarn,
			wantDetail: "only through the proxy", wantFix: "otel.example.test:4317"},
		{name: "an address that is not a URL", target: egressTarget{url: "://", source: "ai.providers[0].baseURL"}, status: statusFail, wantDetail: "ai.providers[0].baseURL", wantFix: "correct ai.providers[0].baseURL"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.answer.match = "kubectl *exec *"
			fakeTools(t, []response{tt.answer})
			values, err := decodeValues(mustMap(t, cmp.Or(tt.values, "{}")))
			require.NoError(t, err)
			box := &toolbox{k: &kube{release: "nullify", namespace: "nullify"}, pod: "probe"}

			rows, _ := box.probeTargets(t.Context(), []egressTarget{tt.target, tt.target}, values, tt.installed)

			require.NotEmpty(t, rows)
			require.Equal(t, tt.status, rows[0].status)
			require.Contains(t, rows[0].detail, tt.wantDetail)
			require.Contains(t, rows[0].fix, tt.wantFix)
		})
	}
}

func TestEgressTargets(t *testing.T) {
	const nullify = outboundDownloadHost + " https://billing.eu.nullify.ai https://distribution.eu.nullify.ai"
	const pulls = `"advanced":{"images":{"pullCredentials":{"enabled":true}}`
	connected := LicenseClaims{Region: "eu", Connectivity: "connected"}
	tests := []struct {
		name   string
		claims LicenseClaims
		values string
		want   string
	}{
		{name: "a connected install", claims: connected, values: `{` + pulls + `}}`, want: nullify},
		{name: "the AI gateway of the licence", claims: LicenseClaims{Region: "eu", Connectivity: "connected", AISource: string(AISourceNullifyGateway)}, values: `{` + pulls + `}}`,
			want: outboundDownloadHost + " https://billing.eu.nullify.ai https://billing.eu.nullify.ai https://distribution.eu.nullify.ai"},
		{name: "an air-gapped licence", claims: LicenseClaims{Region: "eu", Connectivity: "airgapped"}, values: `{` + pulls + `}}`},
		{name: "an air-gapped release", claims: connected, values: `{"advanced":{"airGapped":true}}`},
		{name: "the default addresses of the providers", claims: LicenseClaims{Connectivity: "airgapped"}, values: `{"ai":{"enabled":true,"providers":[{"type":"anthropic"},{"type":"fireworks"},{"type":"anthropic"}]}}`,
			want: "https://api.anthropic.com https://api.fireworks.ai/inference"},
		{name: "providers with an address or a region", claims: LicenseClaims{Connectivity: "airgapped"},
			values: `{"ai":{"enabled":true,"providers":[{"type":"fireworks","baseURL":"https://models.example/v1"},{"type":"bedrock","region":"us-east-1"},{"type":"vertex","region":"europe-west4"},{"type":"vertex","region":"eu"},{"type":"vertex-gemini","region":"global"}]}}`,
			want:   "https://models.example/v1 https://bedrock-runtime.us-east-1.amazonaws.com https://europe-west4-aiplatform.googleapis.com https://aiplatform.eu.rep.googleapis.com https://aiplatform.googleapis.com"},
		{name: "no known address", claims: LicenseClaims{Connectivity: "airgapped"}, values: `{"ai":{"enabled":true,"providers":[{"type":"azure-openai"}]}}`},
		{name: "AI is off", claims: LicenseClaims{Connectivity: "airgapped"}, values: `{"ai":{"enabled":false,"providers":[{"type":"anthropic"}]}}`},
		{name: "source control", claims: LicenseClaims{Connectivity: "airgapped"},
			values: `{"github":{"enabled":true,"baseURL":"https://github.com"},"advanced":{"scm":{"gitlab":{"enabled":true,"baseURL":"https://gitlab.example.com"},"bitbucket":{"enabled":true},"bitbucketDataCenter":{"hosts":["bitbucket.corp.example"]},"azureDevOpsServer":{"hosts":["tfs.corp.example"]}}}}`,
			want:   "https://gitlab.example.com https://api.github.com https://bitbucket.corp.example https://tfs.corp.example https://api.bitbucket.org"},
		{name: "the servers of the customer", claims: LicenseClaims{Connectivity: "airgapped"},
			values: `{"postgresql":{"mode":"external","external":{"host":"db.corp.example"}},"observability":{"mode":"otlp","otlp":{"endpoint":"https://otel.corp.example:4318"}},"advanced":{"temporal":{"mode":"external","external":{"address":"temporal.corp.example:7233"}},"email":{"mode":"smtp","smtp":{"host":"smtp.corp.example","port":587}}}}`,
			want:   "db.corp.example:5432 temporal.corp.example:7233 smtp.corp.example:587 https://otel.corp.example:4318"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			values, err := decodeValues(mustMap(t, tt.values))
			require.NoError(t, err)

			targets := egressTargets(values, tt.claims, (&settings{}).installProfileFor(tt.claims), DefaultCatalog())

			urls := make([]string, len(targets))
			for i, target := range targets {
				urls[i] = target.url
			}
			require.Equal(t, strings.Fields(tt.want), urls)
		})
	}
}

func TestProbePodStateFailsOnAnImagePull(t *testing.T) {
	const pod = `{"spec":{"containers":[{"image":"registry.example.test/nullify/schema-runner@sha256:1"}]},` +
		`"status":{"containerStatuses":[{"state":{"waiting":{"reason":"ImagePullBackOff"}}}]}}`
	for _, tt := range []struct {
		name            string
		managedRegistry string
		want            string
	}{
		{name: "an own registry", want: "images mirror"},
		{name: "a managed login of another registry", managedRegistry: "other.example.test", want: "images mirror"},
		{name: "the registry of the managed login", managedRegistry: "registry.example.test", want: "nullify selfhosted registry pull-secret refresh"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var status egressProbePod
			require.NoError(t, json.Unmarshal([]byte(pod), &status))

			result, done := probePodState(status, tt.managedRegistry)

			require.True(t, done)
			require.Equal(t, statusFail, result.status)
			require.Contains(t, result.fix, tt.want)
			require.Contains(t, result.fix, "registry.example.test")
		})
	}
}

func TestEgressProbeWaitsForAPullThatRecovers(t *testing.T) {
	const pod = `{"status":{"containerStatuses":[{"ready":%t,"state":{"waiting":{"reason":%q}}}]}}`
	fakeTools(t, []response{{match: "kubectl * get pod probe *", out: fmt.Sprintf(pod, false, "ErrImagePull"), next: fmt.Sprintf(pod, true, "")}})
	k := &kube{context: "c", namespace: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}

	box, result := startEgressProbe(t.Context(), k, "", map[string]any{"metadata": map[string]any{"name": "probe"}})

	require.NotNil(t, box, "%+v", result)
}

func TestEgressProbeReportsAPullThatKeepsFailing(t *testing.T) {
	grace := egressProbePullGrace
	egressProbePullGrace = 0
	t.Cleanup(func() { egressProbePullGrace = grace })
	fakeTools(t, []response{{match: "kubectl * get pod probe *", out: `{"status":{"containerStatuses":[{"state":{"waiting":{"reason":"ImagePullBackOff"}}}]}}`}})
	k := &kube{context: "c", namespace: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}

	box, result := startEgressProbe(t.Context(), k, "", map[string]any{"metadata": map[string]any{"name": "probe"}})

	require.Nil(t, box)
	require.Equal(t, statusFail, result.status)
}
