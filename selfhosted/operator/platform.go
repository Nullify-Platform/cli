package operator

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// platformPreset is what the chart takes for a platform when a value is
// empty (nullify.platformPresets in the chart helpers): the ingress class,
// the storage class, the sandbox RuntimeClass and the annotations of an
// internal and a public Service of type LoadBalancer. identity is true when
// the chart renders the workload identity of the platform. vmRuntime is true
// when the platform offers a VM RuntimeClass for recipe sandboxes. setup
// tells the operator how to make the sandbox RuntimeClass.
type platformPreset struct {
	name           string
	ingressClass   string
	storageClass   string
	sandboxClass   string
	internalLB     map[string]string
	publicLB       map[string]string
	identity       bool
	vmRuntime      bool
	sandboxSetup   string
	storageSetup   string
	recipeRuntimes string
}

// platformPresets are the presets of each value of platform, in the order
// that values init offers them.
var platformPresets = []platformPreset{
	{
		name: "eks", ingressClass: "alb", storageClass: "gp3", sandboxClass: "gvisor", identity: true, vmRuntime: true,
		internalLB:   awsLoadBalancer("internal"),
		publicLB:     awsLoadBalancer("internet-facing"),
		sandboxSetup: "add the gVisor node group and runtimeclass-gvisor.yaml of the Terraform module infra/eks, which nullify selfhosted release download unpacks",
		storageSetup: "EKS makes no gp3 class: apply the one of the Terraform module infra/eks, which nullify selfhosted release download unpacks (terraform output -raw storage_class_manifest | kubectl apply -f -), " +
			"or set advanced.storageClassName to a class of your cluster",
		recipeRuntimes: "Kata Containers on a metal node group (enable_kata_metal of the Terraform module infra/eks)",
	},
	{
		name: "gke", ingressClass: "gce-internal", storageClass: "standard-rwo", sandboxClass: "gvisor", identity: true,
		internalLB:   map[string]string{"networking.gke.io/load-balancer-type": "Internal"},
		publicLB:     map[string]string{},
		sandboxSetup: "add a GKE Sandbox node pool (--sandbox type=gvisor)",
	},
	{
		name: "aks", ingressClass: "nginx-internal", storageClass: "managed-csi", sandboxClass: "kata-vm-isolation",
		identity: true, vmRuntime: true,
		internalLB:     map[string]string{"service.beta.kubernetes.io/azure-load-balancer-internal": "true"},
		publicLB:       map[string]string{},
		sandboxSetup:   "add a node pool with --workload-runtime KataVmIsolation (Pod Sandboxing)",
		recipeRuntimes: "kata-vm-isolation (Pod Sandboxing)",
	},
	{
		name: "oke", ingressClass: "native-ic-ingress-class", storageClass: "oci-bv", sandboxClass: "gvisor",
		internalLB: map[string]string{
			"oci.oraclecloud.com/load-balancer-type":             "nlb",
			"oci-network-load-balancer.oraclecloud.com/internal": "true",
		},
		publicLB:     map[string]string{"oci.oraclecloud.com/load-balancer-type": "nlb"},
		sandboxSetup: "add the gVisor node pool and runtimeclass-gvisor.yaml of the Terraform module infra/oke, which nullify selfhosted release download unpacks",
	},
	{
		name: "iks", ingressClass: "private-iks-k8s-nginx", storageClass: "ibmc-vpc-block-10iops-tier", sandboxClass: "gvisor",
		internalLB:   map[string]string{"service.kubernetes.io/ibm-load-balancer-cloud-provider-ip-type": "private"},
		publicLB:     map[string]string{"service.kubernetes.io/ibm-load-balancer-cloud-provider-ip-type": "public"},
		sandboxSetup: "apply gvisor-installer.yaml and runtimeclass-gvisor.yaml to the sandbox worker pool: they are in the Terraform module infra/iks, which nullify selfhosted release download unpacks",
	},
	{
		name: "ack", ingressClass: "nginx", storageClass: "alicloud-disk-topology-alltype", sandboxClass: "runv", vmRuntime: true,
		internalLB:     map[string]string{"service.beta.kubernetes.io/alibaba-cloud-loadbalancer-address-type": "intranet"},
		publicLB:       map[string]string{"service.beta.kubernetes.io/alibaba-cloud-loadbalancer-address-type": "internet"},
		sandboxSetup:   "add a node pool with the Sandboxed-Container runtime: the Terraform module infra/ack, which nullify selfhosted release download unpacks, makes it",
		recipeRuntimes: "runv (the Sandboxed-Container node pool)",
	},
	{
		name: "openshift", ingressClass: "openshift-default", sandboxClass: "kata", vmRuntime: true,
		internalLB:     map[string]string{},
		publicLB:       map[string]string{},
		sandboxSetup:   "install the OpenShift sandboxed containers operator and create a KataConfig: the Terraform module infra/openshift, which nullify selfhosted release download unpacks, does both",
		recipeRuntimes: "kata (OpenShift sandboxed containers)",
	},
	{
		name: "onprem", ingressClass: "nginx", sandboxClass: "gvisor", vmRuntime: true,
		internalLB:     map[string]string{},
		publicLB:       map[string]string{},
		sandboxSetup:   "install gVisor (runsc) on the sandbox nodes and create RuntimeClass gvisor",
		recipeRuntimes: "Kata Containers with Firecracker or Cloud Hypervisor (kata-fc or kata-clh)",
	},
}

func awsLoadBalancer(scheme string) map[string]string {
	return map[string]string{
		"service.beta.kubernetes.io/aws-load-balancer-type":            "external",
		"service.beta.kubernetes.io/aws-load-balancer-nlb-target-type": "ip",
		"service.beta.kubernetes.io/aws-load-balancer-scheme":          scheme,
	}
}

// platforms are the values of platform.
var platforms = func() []string {
	names := make([]string, 0, len(platformPresets))
	for _, preset := range platformPresets {
		names = append(names, preset.name)
	}
	return names
}()

// presetOf returns the preset of platform, and false for an unknown platform.
func presetOf(platform string) (platformPreset, bool) {
	i := slices.IndexFunc(platformPresets, func(p platformPreset) bool { return p.name == platform })
	if i < 0 {
		return platformPreset{}, false
	}
	return platformPresets[i], true
}

// knownClassKinds are the RuntimeClass names that the chart knows, with their
// isolation kind (nullify.runtimeClassKind). gvisorHandlers are the handlers
// that run gVisor: runsc, and gvisor on GKE Sandbox. hostHandlers run the
// container on the host kernel.
var (
	knownClassKinds = map[string]string{
		"gvisor": "gvisor", "runsc": "gvisor",
		"kata": "kata", "kata-remote": "kata", "runv": "kata", "kata-qemu": "kata", "kata-clh": "kata",
		"kata-vm-isolation": "kata", "kata-mshv-vm-isolation": "kata", "kata-fc": "kata-fc",
		"runc": "none", "crun": "none",
	}
	gvisorHandlers = []string{"runsc", "gvisor"}
	hostHandlers   = []string{"runc", "crun", "runhcs-wcow-process"}
)

// runtimeClassKind returns the isolation kind of RuntimeClass name as the
// chart resolves it: kind when set, else the kind of a known name, else
// empty (unknown).
func runtimeClassKind(name, kind string) string {
	if kind != "" {
		return kind
	}
	return knownClassKinds[name]
}

// sandboxRuntimeClass returns the RuntimeClass of the sandbox Jobs as the
// chart resolves it (nullify.sandboxRuntimeClass), and the value that sets it.
func (v *chartValues) sandboxRuntimeClass() (string, string) {
	const option = "advanced.jobs.sandbox.runtimeClassName"
	sandbox := v.Advanced.Jobs.Sandbox
	if sandbox.RuntimeClassName != "" {
		return sandbox.RuntimeClassName, option
	}
	if sandbox.RuntimeClassKind == "none" {
		return "", option
	}
	preset, _ := presetOf(v.Platform)
	return preset.sandboxClass, option + " (platform preset)"
}

// storageClass returns the storage class of the volumes that set none, as
// the chart resolves it (nullify.storageClass): empty is the cluster default.
func (v *chartValues) storageClass() string {
	if v.Advanced.StorageClassName != "" {
		return v.Advanced.StorageClassName
	}
	preset, _ := presetOf(v.Platform)
	return preset.storageClass
}

// ingressClass returns the IngressClass as the chart resolves it
// (nullify.ingressClass).
func (v *chartValues) ingressClass() string {
	if v.Ingress.ClassName != "" {
		return v.Ingress.ClassName
	}
	preset, _ := presetOf(v.Platform)
	return preset.ingressClass
}

// runtimeClassHandlerResult checks the handler of a sandbox RuntimeClass
// against its isolation kind (runtimeClassKind): a gVisor class must run
// gVisor, and a gVisor or Kata class must not run on the host kernel.
func runtimeClassHandlerResult(option, class, kind, handler string) checkResult {
	resolved := runtimeClassKind(class, kind)
	switch {
	case resolved == "gvisor" && !slices.Contains(gvisorHandlers, handler):
		return checkResult{check: option, status: statusFail,
			detail: fmt.Sprintf("RuntimeClass %s (kind gvisor) has handler %q, not runsc: sandbox Jobs would not run on gVisor", class, handler),
			fix:    "point the RuntimeClass at the runsc handler of containerd or CRI-O"}
	case (resolved == "kata" || resolved == "kata-fc") && slices.Contains(hostHandlers, handler):
		return checkResult{check: option, status: statusFail,
			detail: fmt.Sprintf("RuntimeClass %s (kind %s) has handler %q: sandbox Jobs would run on the host kernel, not in a VM", class, resolved, handler),
			fix:    "point the RuntimeClass at the Kata Containers handler of the node"}
	}
	return checkResult{check: option, status: statusPass, detail: fmt.Sprintf("RuntimeClass %s exists (handler %s)", class, handler)}
}

// recipeRuntimeResult says what an empty recipe sandbox class means on the
// platform.
func recipeRuntimeResult(platform string) checkResult {
	const option = "advanced.sandbox.recipe.runtimeClassName"
	preset, ok := presetOf(platform)
	if ok && !preset.vmRuntime {
		return checkResult{check: option, status: statusWarn,
			detail: fmt.Sprintf("empty: recipe sandboxes are not available on %s, which offers no VM runtime class", platform)}
	}
	if ok && preset.recipeRuntimes != "" {
		return checkResult{check: option, status: statusWarn,
			detail: "empty: recipe sandboxes are off; on " + platform + " use " + preset.recipeRuntimes}
	}
	return checkResult{check: option, status: statusWarn, detail: "empty: recipe sandboxes are off (needs a VM runtime class such as kata-fc)"}
}

// identityResults checks the cloud identity values against the platform: the
// chart renders the cloud identity values only on eks, gke and aks, and
// refuses an object store with workload identity on oke, iks and ack.
func identityResults(values *chartValues) []checkResult {
	preset, ok := presetOf(values.Platform)
	if !ok || preset.identity {
		return nil
	}
	var results []checkResult
	identity := values.Advanced.WorkloadIdentity
	set := map[string]string{
		"advanced.workloadIdentity.aws.roleArn":        identity.AWS.RoleArn,
		"advanced.workloadIdentity.gcp.serviceAccount": identity.GCP.ServiceAccount,
		"advanced.workloadIdentity.azure.clientId":     identity.Azure.ClientID,
	}
	for _, option := range slices.Sorted(maps.Keys(set)) {
		if set[option] != "" {
			results = append(results, checkResult{check: option, status: statusWarn,
				detail: fmt.Sprintf("set, but the chart renders no workload identity on %s: the value has no effect", values.Platform),
				fix:    "remove it, or put the annotation of your identity webhook in advanced.workloadIdentity.serviceAccountAnnotations"})
		}
	}
	if values.blobWorkloadIdentity() && slices.Contains(accessKeyStorePlatforms, values.Platform) {
		results = append(results, checkResult{check: "objectStore.external.auth", status: statusFail,
			detail: fmt.Sprintf("workloadIdentity on %s: the chart refuses it", values.Platform),
			fix:    "set objectStore.external.auth accessKey and objectStore.external.accessKey.existingSecret"})
	}
	return results
}

// accessKeyStorePlatforms are the platforms whose workload identity cannot
// sign S3 requests: the object store uses an access key there.
var accessKeyStorePlatforms = []string{"oke", "iks", "ack"}

// releaseLoadBalancer is a Service of type LoadBalancer of the release.
type releaseLoadBalancer struct {
	name        string
	annotations map[string]string
}

// loadBalancerResults says for each Service of type LoadBalancer of the
// release whether it carries the internal load balancer annotations of the
// platform. A public load balancer is a warning: only the webhook endpoint
// may be public.
func loadBalancerResults(platform string, services []releaseLoadBalancer) []checkResult {
	preset, ok := presetOf(platform)
	if !ok {
		return nil
	}
	var results []checkResult
	for _, service := range services {
		check := "load balancer " + service.name
		if len(preset.internalLB) == 0 {
			results = append(results, checkResult{check: check, status: statusSkip,
				detail: "the chart knows no internal load balancer annotation on " + platform + ": check the scope of the load balancer yourself"})
			continue
		}
		var missing []string
		for _, key := range slices.Sorted(maps.Keys(preset.internalLB)) {
			if service.annotations[key] != preset.internalLB[key] {
				missing = append(missing, key+"="+preset.internalLB[key])
			}
		}
		if len(missing) == 0 {
			results = append(results, checkResult{check: check, status: statusPass, detail: "internal"})
			continue
		}
		results = append(results, checkResult{check: check, status: statusWarn,
			detail: "public: it does not have " + strings.Join(missing, ", "),
			fix:    "make it internal with the annotations of the platform, unless it serves only the source-control webhooks"})
	}
	return results
}
