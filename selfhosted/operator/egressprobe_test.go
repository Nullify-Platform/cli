package operator

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

const plannedAPI = `apiVersion: v1
kind: ConfigMap
metadata:
  name: nullify-operator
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
	require.Equal(t, "egress-probe", labels["app.kubernetes.io/component"])
	spec := manifest["spec"].(map[string]any)
	require.Equal(t, []any{map[string]any{"name": "nullify-registry"}}, spec["imagePullSecrets"])
	require.Equal(t, map[string]any{"pool": "nullify"}, spec["nodeSelector"])
	require.Equal(t, false, spec["automountServiceAccountToken"])
	require.NotContains(t, spec, "priorityClassName", "the chart makes the class, and the probe runs before the first install")
	container := spec["containers"].([]any)[0].(map[string]any)
	require.Equal(t, "registry.example.test/nullify/schema-runner@sha256:1", container["image"])
	require.NotContains(t, container, "volumeMounts")
}

func TestPlannedPodTemplateNeedsARenderedChart(t *testing.T) {
	_, err := plannedPodTemplate(&chartValues{}, "nullify-api")

	require.ErrorIs(t, err, ErrReleaseMissing)
}

func TestProbeDestination(t *testing.T) {
	values := &chartValues{}
	values.Advanced.Proxy.HTTPSProxy = "http://proxy.corp.example:3128"
	values.Advanced.Proxy.NoProxy = ".corp.example,ghes.internal"

	dest, proxy, err := probeDestination("https://billing.example.test", values)
	require.NoError(t, err)
	require.Equal(t, "proxy.corp.example:3128", dest)
	require.Equal(t, "http://proxy.corp.example:3128", proxy)

	dest, proxy, err = probeDestination("https://git.corp.example", values)
	require.NoError(t, err)
	require.Equal(t, "git.corp.example:443", dest)
	require.Empty(t, proxy)

	dest, _, err = probeDestination("https://ghes.internal:8443", values)
	require.NoError(t, err)
	require.Equal(t, "ghes.internal:8443", dest)

	values.Advanced.Proxy.HTTPSProxy = "proxy:3128"
	_, _, err = probeDestination("https://billing.example.test", values)
	require.ErrorIs(t, err, ErrInvalidOption)
	require.ErrorContains(t, err, "advanced.proxy.httpsProxy")
}

func TestEgressProbeResultNamesTheValueToFix(t *testing.T) {
	billing := clusterEgressTarget{name: "billing", url: "https://billing.example.test", source: "the licence region"}
	refused := errors.New("command terminated with exit code 1")
	unresolved := errors.New("command terminated with exit code 1: nc: bad address 'billing.example.test'")
	no := false
	closed := &chartValues{}
	closed.Advanced.NetworkPolicy.Enabled, closed.Advanced.NetworkPolicy.AllowExternalEgress = true, &no

	tests := []struct {
		name      string
		proxy     string
		err       error
		values    *chartValues
		installed bool
		status    string
		fix       string
	}{
		{name: "reached", status: statusPass},
		{name: "a firewall before the install", err: refused, status: statusFail, fix: "allow HTTPS (443) from the cluster nodes to billing.example.test"},
		{name: "not resolved", err: unresolved, status: statusFail, fix: "make the DNS of the cluster resolve billing.example.test"},
		{name: "the proxy is not reached", proxy: "http://proxy:3128", err: refused, status: statusFail, fix: "add it to advanced.proxy.noProxy"},
		{name: "the proxy does not resolve", proxy: "http://proxy:3128", err: unresolved, status: statusFail, fix: "correct advanced.proxy.httpsProxy"},
		{name: "closed policies after the install", err: refused, values: closed, installed: true, status: statusFail, fix: "advanced.networkPolicy.allowedEgressCIDRs"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			values := tt.values
			if values == nil {
				values = &chartValues{}
			}

			result := egressProbeResult(billing, "billing.example.test:443", tt.proxy, nil, tt.err, values, tt.installed)

			require.Equal(t, tt.status, result.status)
			require.Equal(t, "cluster egress billing.example.test", result.check)
			require.Contains(t, result.fix, tt.fix)
		})
	}
}

func TestProbePodStateFailsOnAnImagePull(t *testing.T) {
	var pod egressProbePod
	pod.Spec.Containers = append(pod.Spec.Containers, struct {
		Image string `json:"image"`
	}{Image: "registry.example.test/nullify/schema-runner@sha256:1"})
	pod.Status.ContainerStatuses = make([]struct {
		Ready bool `json:"ready"`
		State struct {
			Waiting struct {
				Reason  string `json:"reason"`
				Message string `json:"message"`
			} `json:"waiting"`
		} `json:"state"`
	}, 1)
	pod.Status.ContainerStatuses[0].State.Waiting.Reason = "ImagePullBackOff"

	result, done := probePodState(pod)

	require.True(t, done)
	require.Equal(t, statusFail, result.status)
	require.Contains(t, result.fix, "registry.example.test")
}

func TestSourceControlTargetsUseTheGitHubAPIHost(t *testing.T) {
	values := &chartValues{}
	values.GitHub.Enabled, values.GitHub.BaseURL = true, githubCom

	targets := sourceControlTargets(values)

	require.Equal(t, []clusterEgressTarget{{name: "source control", url: "https://api.github.com", source: "github.baseURL"}}, targets)
}

func TestEgressProbeWaitsForAPullThatRecovers(t *testing.T) {
	const pod = `{"status":{"containerStatuses":[{"ready":%t,"state":{"waiting":{"reason":%q}}}]}}`
	fakeTools(t, []response{{match: "kubectl * get pod probe *", out: fmt.Sprintf(pod, false, "ErrImagePull"), next: fmt.Sprintf(pod, true, "")}})
	k := &kube{context: "c", namespace: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}

	box, result := startEgressProbe(t.Context(), k, map[string]any{"metadata": map[string]any{"name": "probe"}})

	require.NotNil(t, box, "%+v", result)
}

func TestEgressProbeReportsAPullThatKeepsFailing(t *testing.T) {
	grace := egressProbePullGrace
	egressProbePullGrace = 0
	t.Cleanup(func() { egressProbePullGrace = grace })
	fakeTools(t, []response{{match: "kubectl * get pod probe *", out: `{"status":{"containerStatuses":[{"state":{"waiting":{"reason":"ImagePullBackOff"}}}]}}`}})
	k := &kube{context: "c", namespace: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}

	box, result := startEgressProbe(t.Context(), k, map[string]any{"metadata": map[string]any{"name": "probe"}})

	require.Nil(t, box)
	require.Equal(t, statusFail, result.status)
}

func TestClusterEgressTargetsHoldTheIssuerAndTheDatabase(t *testing.T) {
	values := &chartValues{}
	values.Identity.Mode, values.Identity.IssuerURL = "oidc", "https://sso.corp.example/realms/acme"
	values.PostgreSQL.Mode, values.PostgreSQL.External.Host = "external", "db.corp.example"
	c := &setupCheck{s: &settings{}, values: values, lic: &installLicenseFile{claims: LicenseClaims{Connectivity: "airgapped"}}}

	targets := c.clusterEgressTargets()

	require.Contains(t, targets, clusterEgressTarget{name: "oidc issuer", url: "https://sso.corp.example/realms/acme", source: "identity.issuerURL"})
	require.Contains(t, targets, clusterEgressTarget{name: "postgresql", url: "postgresql://db.corp.example:5432", source: "postgresql.external.host", direct: true})
}
