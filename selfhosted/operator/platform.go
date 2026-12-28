package operator

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// recipeSandboxDocs is the guide section on recipe sandboxes.
const recipeSandboxDocs = "https://docs.nullify.ai/self-hosted/security#recipe-sandboxes"

// platformSetup is what the CLI knows of a platform and the chart does not
// say. identity is true when the chart renders the workload identity of the
// platform. sandboxSetup and storageSetup tell the operator how to make the
// sandbox RuntimeClass and the storage class of the platform.
type platformSetup struct {
	name         string
	identity     bool
	sandboxSetup string
	storageSetup string
}

// applyClusterManifest says how to make the cluster objects of a Terraform module.
const applyClusterManifest = "which nullify selfhosted release download unpacks, and run terraform output -raw cluster_manifest | kubectl apply -f -"

// platformSetups has each value of platform, in the order that setup offers
// them.
var platformSetups = []platformSetup{
	{
		name: "eks", identity: true,
		sandboxSetup: "add the gVisor node group of the Terraform module infra/eks, " + applyClusterManifest,
		storageSetup: "EKS makes no gp3 class: use that of the Terraform module infra/eks, " + applyClusterManifest +
			", or set advanced.storageClassName to a class of your cluster",
	},
	{
		name: "gke", identity: true,
		sandboxSetup: "add a GKE Sandbox node pool (--sandbox type=gvisor)",
	},
	{
		name: "aks", identity: true,
		sandboxSetup: "add a node pool with --workload-runtime KataVmIsolation (Pod Sandboxing)",
	},
	{
		name:         "oke",
		sandboxSetup: "add the gVisor node pool of the Terraform module infra/oke, " + applyClusterManifest,
	},
	{
		name:         "iks",
		sandboxSetup: "add the sandbox worker pool of the Terraform module infra/iks, " + applyClusterManifest,
	},
	{
		name:         "ack",
		sandboxSetup: "add a node pool with the Sandboxed-Container runtime: the Terraform module infra/ack, which nullify selfhosted release download unpacks, makes it",
	},
	{
		name:         "openshift",
		sandboxSetup: "install the OpenShift sandboxed containers operator and create a KataConfig: the Terraform module infra/openshift, which nullify selfhosted release download unpacks, does both",
	},
	{
		name:         "onprem",
		sandboxSetup: "install gVisor (runsc) on the sandbox nodes and create RuntimeClass gvisor: gvisor-installer.yaml and runtimeclass-gvisor.yaml of infra/gvisor, which nullify selfhosted release download unpacks, do both",
	},
}

// platforms are the values of platform.
var platforms = func() []string {
	names := make([]string, 0, len(platformSetups))
	for _, platform := range platformSetups {
		names = append(names, platform.name)
	}
	return names
}()

// setupOf returns the platformSetup of platform, and an empty one for an
// unknown platform.
func setupOf(platform string) platformSetup {
	i := slices.IndexFunc(platformSetups, func(p platformSetup) bool { return p.name == platform })
	if i < 0 {
		return platformSetup{}
	}
	return platformSetups[i]
}

// gvisorHandlers are the handlers that run gVisor: runsc, and gvisor on GKE
// Sandbox. hostHandlers run the container on the host kernel.
var (
	gvisorHandlers = []string{"runsc", "gvisor"}
	hostHandlers   = []string{"runc", "crun", "runhcs-wcow-process"}
)

// runtimeClassKind returns the isolation kind of RuntimeClass name as the
// chart resolves it: kind when set, else the kind of a known name, else
// empty (unknown).
func (c *Catalog) runtimeClassKind(name, kind string) string {
	return firstNonEmpty(kind, c.RuntimeClasses[name])
}

// sandboxRuntimeClass returns the RuntimeClass of the sandbox Jobs as the
// chart resolves it (nullify.sandboxRuntimeClass), and the value that sets it.
func (v *chartValues) sandboxRuntimeClass(catalog *Catalog) (string, string) {
	const option = "advanced.jobs.sandbox.runtimeClassName"
	sandbox := v.Advanced.Jobs.Sandbox
	if sandbox.RuntimeClassName != "" {
		return sandbox.RuntimeClassName, option
	}
	if sandbox.RuntimeClassKind == "none" {
		return "", option
	}
	return catalog.Platforms[v.Platform].Sandbox, option + " (platform preset)"
}

// storageClass returns the storage class of the volumes that set none, as
// the chart resolves it (nullify.storageClass): empty is the cluster default.
func (v *chartValues) storageClass(catalog *Catalog) string {
	return firstNonEmpty(v.Advanced.StorageClassName, catalog.Platforms[v.Platform].Storage)
}

// ingressClass returns the IngressClass as the chart resolves it
// (nullify.ingressClass).
func (v *chartValues) ingressClass(catalog *Catalog) string {
	return firstNonEmpty(v.Ingress.ClassName, catalog.Platforms[v.Platform].Ingress)
}

// runtimeClassHandlerResult checks the handler of a sandbox RuntimeClass
// against its isolation kind (runtimeClassKind): a gVisor class must run
// gVisor, and a gVisor or Kata class must not run on the host kernel.
func (c *Catalog) runtimeClassHandlerResult(option, class, kind, handler string) checkResult {
	resolved := c.runtimeClassKind(class, kind)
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

// recipeSandboxResults warns when the values turn on recipe sandboxes, which a
// self-hosted installation does not support.
func recipeSandboxResults(values *chartValues) []checkResult {
	if values.Advanced.Sandbox.Recipe.RuntimeClassName == "" {
		return nil
	}
	return []checkResult{{check: "advanced.sandbox.recipe.runtimeClassName", status: statusWarn,
		detail: "recipe sandboxes are not supported on a self-hosted installation (" + recipeSandboxDocs + ")",
		fix:    "clear advanced.sandbox.recipe.runtimeClassName"}}
}

// identityResults checks the cloud identity values against the platform: the
// chart renders the cloud identity values only on eks, gke and aks, and
// refuses an object store with workload identity on oke, iks and ack.
func identityResults(values *chartValues) []checkResult {
	if !slices.Contains(platforms, values.Platform) || setupOf(values.Platform).identity {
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
func (c *Catalog) loadBalancerResults(platform string, services []releaseLoadBalancer) []checkResult {
	preset, ok := c.Platforms[platform]
	if !ok {
		return nil
	}
	var results []checkResult
	for _, service := range services {
		check := "load balancer " + service.name
		if len(preset.InternalLB) == 0 {
			results = append(results, checkResult{check: check, status: statusSkip,
				detail: "the chart knows no internal load balancer annotation on " + platform + ": check the scope of the load balancer yourself"})
			continue
		}
		var missing []string
		for _, key := range slices.Sorted(maps.Keys(preset.InternalLB)) {
			if service.annotations[key] != preset.InternalLB[key] {
				missing = append(missing, key+"="+preset.InternalLB[key])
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
