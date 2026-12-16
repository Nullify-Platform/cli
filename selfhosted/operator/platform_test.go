package operator

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPlatformPresetsResolveLikeTheChart(t *testing.T) {
	tests := []struct {
		platform, ingress, storage, sandbox string
	}{
		{platform: "eks", ingress: "alb", storage: "gp3", sandbox: "gvisor"},
		{platform: "gke", ingress: "gce-internal", storage: "standard-rwo", sandbox: "gvisor"},
		{platform: "aks", ingress: "nginx-internal", storage: "managed-csi", sandbox: "kata-vm-isolation"},
		{platform: "oke", ingress: "native-ic-ingress-class", storage: "oci-bv", sandbox: "gvisor"},
		{platform: "iks", ingress: "private-iks-k8s-nginx", storage: "ibmc-vpc-block-10iops-tier", sandbox: "gvisor"},
		{platform: "ack", ingress: "nginx", storage: "alicloud-disk-topology-alltype", sandbox: "runv"},
		{platform: "openshift", ingress: "openshift-default", sandbox: "kata"},
		{platform: "onprem", ingress: "nginx", sandbox: "gvisor"},
	}
	for _, tt := range tests {
		t.Run(tt.platform, func(t *testing.T) {
			values := &chartValues{Platform: tt.platform}
			sandbox, option := values.sandboxRuntimeClass()

			require.Equal(t, tt.ingress, values.ingressClass())
			require.Equal(t, tt.storage, values.storageClass())
			require.Equal(t, tt.sandbox, sandbox)
			require.Equal(t, "advanced.jobs.sandbox.runtimeClassName (platform preset)", option)
		})
	}
}

func TestExplicitValuesReplaceThePreset(t *testing.T) {
	values := &chartValues{Platform: "oke"}
	values.Ingress.ClassName = "nginx"
	values.Advanced.StorageClassName = "oci-bv-encrypted"
	values.Advanced.Jobs.Sandbox.RuntimeClassName = "kata"
	sandbox, option := values.sandboxRuntimeClass()

	require.Equal(t, "nginx", values.ingressClass())
	require.Equal(t, "oci-bv-encrypted", values.storageClass())
	require.Equal(t, "kata", sandbox)
	require.Equal(t, "advanced.jobs.sandbox.runtimeClassName", option)

	values.Advanced.Jobs.Sandbox.RuntimeClassName = ""
	values.Advanced.Jobs.Sandbox.RuntimeClassKind = "none"
	sandbox, _ = values.sandboxRuntimeClass()
	require.Empty(t, sandbox)
}

func TestRuntimeClassHandlerResult(t *testing.T) {
	tests := []struct {
		name, class, kind, handler, want string
	}{
		{name: "gvisor on runsc", class: "gvisor", handler: "runsc", want: statusPass},
		{name: "gvisor on gke sandbox", class: "gvisor", handler: "gvisor", want: statusPass},
		{name: "gvisor on runc", class: "gvisor", handler: "runc", want: statusFail},
		{name: "kata on openshift", class: "kata", handler: "kata", want: statusPass},
		{name: "runv on ack", class: "runv", handler: "runv", want: statusPass},
		{name: "custom class of kind gvisor on runc", class: "sandboxed", kind: "gvisor", handler: "runc", want: statusFail},
		{name: "custom class of kind gvisor on runsc", class: "sandboxed", kind: "gvisor", handler: "runsc", want: statusPass},
		{name: "kata class on runc", class: "kata-qemu", handler: "runc", want: statusFail},
		{name: "custom class of kind kata on crun", class: "vm", kind: "kata", handler: "crun", want: statusFail},
		{name: "custom class of kind kata on kata", class: "vm", kind: "kata", handler: "kata-qemu", want: statusPass},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, runtimeClassHandlerResult("advanced.jobs.sandbox.runtimeClassName", tt.class, tt.kind, tt.handler).status)
		})
	}
}

func TestRecipeRuntimeResultNamesThePlatform(t *testing.T) {
	tests := []struct {
		platform, want string
	}{
		{platform: "gke", want: "empty: recipe sandboxes are not available on gke, which offers no VM runtime class"},
		{platform: "oke", want: "empty: recipe sandboxes are not available on oke, which offers no VM runtime class"},
		{platform: "iks", want: "empty: recipe sandboxes are not available on iks, which offers no VM runtime class"},
		{platform: "openshift", want: "empty: recipe sandboxes are off; on openshift use kata (OpenShift sandboxed containers)"},
		{platform: "ack", want: "empty: recipe sandboxes are off; on ack use runv (the Sandboxed-Container node pool)"},
	}
	for _, tt := range tests {
		t.Run(tt.platform, func(t *testing.T) {
			got := recipeRuntimeResult(tt.platform)
			require.Equal(t, statusWarn, got.status)
			require.Equal(t, tt.want, got.detail)
		})
	}
}

func TestIdentityResultsOnPlatformsWithoutWorkloadIdentity(t *testing.T) {
	values := &chartValues{Platform: "iks"}
	values.Advanced.WorkloadIdentity.AWS.RoleArn = "arn:aws:iam::123456789012:role/nullify"
	values.ObjectStore.Mode = "external"
	values.ObjectStore.External.Auth = "workloadIdentity"

	got := identityResults(values)
	require.Len(t, got, 2)
	require.Equal(t, "advanced.workloadIdentity.aws.roleArn", got[0].check)
	require.Equal(t, statusWarn, got[0].status)
	require.Equal(t, "objectStore.external.auth", got[1].check)
	require.Equal(t, statusFail, got[1].status)

	values.Platform = "openshift"
	got = identityResults(values)
	require.Len(t, got, 1)
	require.Equal(t, statusWarn, got[0].status)

	values.Platform = "eks"
	require.Empty(t, identityResults(values))
}

func TestLoadBalancerResults(t *testing.T) {
	services := []releaseLoadBalancer{
		{name: "acme-api", annotations: map[string]string{"service.beta.kubernetes.io/alibaba-cloud-loadbalancer-address-type": "intranet"}},
		{name: "acme-webhooks", annotations: map[string]string{"service.beta.kubernetes.io/alibaba-cloud-loadbalancer-address-type": "internet"}},
	}
	got := loadBalancerResults("ack", services)
	require.Equal(t, []checkResult{
		{check: "load balancer acme-api", status: statusPass, detail: "internal"},
		{check: "load balancer acme-webhooks", status: statusWarn,
			detail: "public: it does not have service.beta.kubernetes.io/alibaba-cloud-loadbalancer-address-type=intranet",
			fix:    "make it internal with the annotations of the platform, unless it serves only the source-control webhooks"},
	}, got)

	got = loadBalancerResults("openshift", services[:1])
	require.Equal(t, statusSkip, got[0].status)
}
