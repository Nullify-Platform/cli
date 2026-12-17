package operator

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// detectedCluster is what setup detects about the cluster of a context.
type detectedCluster struct {
	Context string `json:"context"`
	// ClusterID is the UID of the kube-system namespace, which stays the same
	// for the life of the cluster.
	ClusterID string `json:"clusterId"`
	// Platform is the platform preset of the chart: eks, gke, aks, oke, iks,
	// ack, openshift or onprem.
	Platform string `json:"platform"`
	// Cloud is the cloud of the nodes: aws, gcp, azure, oci, ibm, alibaba or
	// empty.
	Cloud string `json:"cloud,omitempty"`
	Nodes int    `json:"nodes"`
	// MilliCPU is the allocatable CPU of the schedulable nodes, or 0 when the
	// nodes do not report it.
	MilliCPU int64 `json:"milliCPU,omitempty"`
}

// smallClusterMilliCPU is the allocatable CPU at which a cluster counts as
// small, and smallClusterJobs is the limit of its concurrent Jobs. With more
// Jobs the scheduler keeps some of them Pending while their deadline runs.
const (
	smallClusterMilliCPU = 16000
	smallClusterJobs     = 4
)

// concurrentJobs is the limit of concurrent Jobs that setup writes for the
// cluster, or 0 for the default of the chart.
func (d detectedCluster) concurrentJobs() int {
	if d.MilliCPU > 0 && d.MilliCPU <= smallClusterMilliCPU {
		return smallClusterJobs
	}
	return 0
}

// cloudOfProvider maps the scheme of a node providerID to its cloud.
var cloudOfProvider = map[string]string{
	"aws": "aws", "gce": "gcp", "azure": "azure", "oci": "oci", "ibm": "ibm", "alicloud": "alibaba",
}

// managedPlatformOfCloud is the managed Kubernetes preset of each cloud.
var managedPlatformOfCloud = map[string]string{
	"aws": "eks", "gcp": "gke", "azure": "aks", "oci": "oke", "ibm": "iks", "alibaba": "ack",
}

// managedNodeLabels are node label prefixes that only the managed service
// of a cloud sets.
var managedNodeLabels = map[string][]string{
	"eks": {"eks.amazonaws.com/"},
	"gke": {"cloud.google.com/gke-"},
	"aks": {"kubernetes.azure.com/"},
	"oke": {"oke.oraclecloud.com/", "oci.oraclecloud.com/"},
	"iks": {"ibm-cloud.kubernetes.io/"},
	"ack": {"alibabacloud.com/nodepool-id", "ack.aliyun.com"},
}

// detectCluster reads the cluster identity and the platform of the nodes.
func detectCluster(ctx context.Context, k *kube) (detectedCluster, error) {
	facts := detectedCluster{Context: k.context}
	id, err := clusterID(ctx, k)
	if err != nil {
		return facts, err
	}
	facts.ClusterID = id

	var nodes nodeList
	if err := k.getAny(ctx, &nodes, "nodes"); err != nil {
		return facts, fmt.Errorf("read the nodes of context %s: %w (setup needs get and list on nodes)", k.context, err)
	}
	facts.Platform, facts.Cloud = platformOf(nodes)
	facts.Nodes = len(nodes.Items)
	if capacity, err := schedulableCapacity(nodes, nil); err == nil {
		facts.MilliCPU = capacity.allocatable.milliCPU
	}
	if facts.Platform != "openshift" && openshiftAPI(ctx, k) {
		facts.Platform = "openshift"
	}
	return facts, nil
}

// openshiftAPIGroups are API groups that only OpenShift serves.
var openshiftAPIGroups = []string{"config.openshift.io", "route.openshift.io", "security.openshift.io"}

// openshiftAPI reports a cluster that serves an API group of OpenShift, such
// as a ROSA or ARO cluster whose nodes carry no OpenShift label.
func openshiftAPI(ctx context.Context, k *kube) bool {
	out, err := k.kubectl(ctx, "api-versions")
	if err != nil {
		return false
	}
	for _, line := range strings.Fields(string(out)) {
		group, _, _ := strings.Cut(line, "/")
		if slices.Contains(openshiftAPIGroups, group) {
			return true
		}
	}
	return false
}

// clusterID returns the UID of the kube-system namespace.
func clusterID(ctx context.Context, k *kube) (string, error) {
	out, err := k.kubectl(ctx, "get", "namespace", "kube-system", "--request-timeout", "30s", "--output", "jsonpath={.metadata.uid}")
	if err != nil {
		return "", fmt.Errorf("read the identity of the cluster of context %s (namespace kube-system): %w", k.context, unreachable(err))
	}
	id := strings.TrimSpace(string(out))
	if id == "" {
		return "", fmt.Errorf("%w: namespace kube-system of context %s has no uid", ErrCommand, k.context)
	}
	return id, nil
}

// platformOf returns the platform preset and the cloud of the nodes. A node
// label of OpenShift wins over the cloud; a cloud without a label of its
// managed service is onprem on that cloud.
func platformOf(nodes nodeList) (string, string) {
	cloud := ""
	openshift := false
	managed := map[string]bool{}
	for _, n := range nodes.Items {
		scheme, _, found := strings.Cut(n.Spec.ProviderID, "://")
		if found && cloud == "" {
			cloud = cloudOfProvider[scheme]
		}
		for label := range n.Metadata.Labels {
			if strings.HasPrefix(label, "node.openshift.io/") {
				openshift = true
			}
			for platform, prefixes := range managedNodeLabels {
				for _, prefix := range prefixes {
					if strings.HasPrefix(label, prefix) {
						managed[platform] = true
					}
				}
			}
		}
	}
	if cloud == "" {
		for platform := range managed {
			for c, p := range managedPlatformOfCloud {
				if p == platform {
					cloud = c
				}
			}
		}
	}
	switch platform := managedPlatformOfCloud[cloud]; {
	case openshift:
		return "openshift", cloud
	case platform != "" && managed[platform]:
		return platform, cloud
	default:
		return "onprem", cloud
	}
}

// internalLoadBalancerAnnotations are the Service annotations that ask each
// cloud for a load balancer on a private address.
var internalLoadBalancerAnnotations = map[string][2]string{
	"aws-scheme":   {"service.beta.kubernetes.io/aws-load-balancer-scheme", "internal"},
	"aws-internal": {"service.beta.kubernetes.io/aws-load-balancer-internal", "true"},
	"gke":          {"networking.gke.io/load-balancer-type", "internal"},
	"gke-legacy":   {"cloud.google.com/load-balancer-type", "internal"},
	"azure":        {"service.beta.kubernetes.io/azure-load-balancer-internal", "true"},
	"oci":          {"service.beta.kubernetes.io/oci-load-balancer-internal", "true"},
	"oci-nlb":      {"oci-network-load-balancer.oraclecloud.com/internal", "true"},
	"ibm":          {"service.kubernetes.io/ibm-load-balancer-cloud-provider-ip-type", "private"},
	"alibaba":      {"service.beta.kubernetes.io/alibaba-cloud-loadbalancer-address-type", "intranet"},
}

// loadBalancerService is the part of a Service of type LoadBalancer that the
// exposure checks read.
type loadBalancerService struct {
	Metadata struct {
		Name        string            `json:"name"`
		Namespace   string            `json:"namespace"`
		Annotations map[string]string `json:"annotations"`
	} `json:"metadata"`
	Spec struct {
		Type string `json:"type"`
	} `json:"spec"`
	Status struct {
		LoadBalancer struct {
			Ingress []struct {
				IP       string `json:"ip"`
				Hostname string `json:"hostname"`
			} `json:"ingress"`
		} `json:"loadBalancer"`
	} `json:"status"`
}

// internal reports whether the load balancer of the Service has a private
// address: an annotation asks the cloud for one, or every address it has is
// private.
func (s loadBalancerService) internal() bool {
	for _, want := range internalLoadBalancerAnnotations {
		if strings.EqualFold(s.Metadata.Annotations[want[0]], want[1]) {
			return true
		}
	}
	addresses := s.Status.LoadBalancer.Ingress
	if len(addresses) == 0 {
		return false
	}
	for _, address := range addresses {
		ip, err := netip.ParseAddr(address.IP)
		if err != nil || (!ip.IsPrivate() && !ip.IsLoopback()) {
			return false
		}
	}
	return true
}

// String names the Service.
func (s loadBalancerService) String() string {
	return s.Metadata.Namespace + "/" + s.Metadata.Name
}
