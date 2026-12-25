package operator

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestPodStartupResult(t *testing.T) {
	tests := []struct {
		name       string
		pods       string
		wantStatus string
		wantDetail string
		wantFix    string
	}{
		{name: "running Pods",
			pods:       `{"items":[{"metadata":{"name":"nullify-api-1"},"status":{"phase":"Running","containerStatuses":[{"name":"api","state":{"running":{}}}]}}]}`,
			wantStatus: statusPass},
		{name: "an image that cannot be pulled names the image and the registry answer",
			pods: `{"items":[{"metadata":{"name":"nullify-api-1"},"status":{"phase":"Pending","containerStatuses":[{"name":"api","image":"registry.example.com/nullify/api:1.2.0",
				"state":{"waiting":{"reason":"ImagePullBackOff","message":"Back-off pulling image: pull access denied, repository does not exist or may require authorization"}}}]}}]}`,
			wantStatus: statusFail,
			wantDetail: "nullify-api-1 container api (image registry.example.com/nullify/api:1.2.0) ImagePullBackOff: Back-off pulling image: pull access denied, repository does not exist or may require authorization",
			wantFix:    imagePullFix},
		{name: "a Pod that no node accepts for CPU",
			pods: `{"items":[{"metadata":{"name":"nullify-temporal-history-1"},"status":{"phase":"Pending","conditions":[{"type":"PodScheduled","status":"False","reason":"Unschedulable",
				"message":"0/3 nodes are available: 3 Insufficient cpu."}]}}]}`,
			wantStatus: statusFail,
			wantDetail: "nullify-temporal-history-1 Pod Unschedulable: 0/3 nodes are available: 3 Insufficient cpu.",
			wantFix:    "no node has the requested CPU or memory free: add nodes, or lower the requests of the components (sizing.md)"},
		{name: "a Pod that waits for a volume",
			pods: `{"items":[{"metadata":{"name":"nullify-postgresql-0"},"status":{"phase":"Pending","conditions":[{"type":"PodScheduled","status":"False","reason":"Unschedulable",
				"message":"0/1 nodes are available: pod has unbound immediate PersistentVolumeClaims."}]}}]}`,
			wantStatus: statusFail,
			wantDetail: "nullify-postgresql-0 Pod Unschedulable: 0/1 nodes are available: pod has unbound immediate PersistentVolumeClaims.",
			wantFix:    "a PersistentVolumeClaim is not bound: kubectl get pvc,storageclass; set a default StorageClass or the storageClassName of the dependency"},
		{name: "an init container with a missing Secret key",
			pods: `{"items":[{"metadata":{"name":"nullify-api-1"},"status":{"phase":"Pending","initContainerStatuses":[{"name":"wait-for-schema","image":"i:1",
				"state":{"waiting":{"reason":"CreateContainerConfigError","message":"couldn't find key token in Secret nullify/nullify-gitlab"}}}]}}]}`,
			wantStatus: statusFail,
			wantDetail: "nullify-api-1 init container wait-for-schema (image i:1) CreateContainerConfigError: couldn't find key token in Secret nullify/nullify-gitlab",
			wantFix:    "a Secret or ConfigMap key that the Pod mounts is missing: nullify selfhosted doctor lists every Secret and ConfigMap the values name"},
		{name: "a container killed for memory",
			pods:       `{"items":[{"metadata":{"name":"nullify-api-1"},"status":{"phase":"Running","containerStatuses":[{"name":"api","state":{"running":{}},"lastState":{"terminated":{"reason":"OOMKilled"}}}]}}]}`,
			wantStatus: statusFail,
			wantDetail: "nullify-api-1 container api OOMKilled",
			wantFix:    "raise advanced.<component>.resources.limits.memory, or lower the load (sizing.md)"},
		{name: "a container killed for memory a minute ago and ready still fails",
			pods:       `{"items":[{"metadata":{"name":"nullify-api-1"},"status":{"phase":"Running","containerStatuses":[{"name":"api","ready":true,"state":{"running":{}},"lastState":{"terminated":{"reason":"OOMKilled","finishedAt":"2026-12-07T11:59:00Z"}}}]}}]}`,
			wantStatus: statusFail,
			wantDetail: "nullify-api-1 container api OOMKilled",
			wantFix:    "raise advanced.<component>.resources.limits.memory, or lower the load (sizing.md)"},
		{name: "a ready container killed for memory an hour ago only warns",
			pods:       `{"items":[{"metadata":{"name":"nullify-api-1"},"status":{"phase":"Running","containerStatuses":[{"name":"api","ready":true,"restartCount":1,"state":{"running":{}},"lastState":{"terminated":{"reason":"OOMKilled","finishedAt":"2026-12-07T11:00:00Z"}}}]}}]}`,
			wantStatus: statusWarn,
			wantDetail: "nullify-api-1 container api OOMKilled",
			wantFix:    "raise advanced.<component>.resources.limits.memory, or lower the load (sizing.md)"},
		{name: "a container killed for memory an hour ago that is not ready fails",
			pods:       `{"items":[{"metadata":{"name":"nullify-api-1"},"status":{"phase":"Running","containerStatuses":[{"name":"api","ready":false,"state":{"running":{}},"lastState":{"terminated":{"reason":"OOMKilled","finishedAt":"2026-12-07T11:00:00Z"}}}]}}]}`,
			wantStatus: statusFail,
			wantDetail: "nullify-api-1 container api OOMKilled",
			wantFix:    "raise advanced.<component>.resources.limits.memory, or lower the load (sizing.md)"},
		{name: "a Pod of a background Job that no node accepts only warns",
			pods: `{"items":[{"metadata":{"name":"nullify-vulndb-first-import-1-x","labels":{"app.kubernetes.io/component":"vulndb-refresh"},"ownerReferences":[{"kind":"Job"}]},"status":{"phase":"Pending",
				"conditions":[{"type":"PodScheduled","status":"False","reason":"Unschedulable","message":"0/3 nodes are available: 3 Insufficient cpu."}]}}]}`,
			wantStatus: statusWarn,
			wantDetail: "nullify-vulndb-first-import-1-x Pod Unschedulable: 0/3 nodes are available: 3 Insufficient cpu.",
			wantFix:    "no node has the requested CPU or memory free: add nodes, or lower the requests of the components (sizing.md)"},
		{name: "a Pod of the migration Job that no node accepts fails",
			pods: `{"items":[{"metadata":{"name":"nullify-migrate-1","labels":{"app.kubernetes.io/component":"migrate"},"ownerReferences":[{"kind":"Job"}]},"status":{"phase":"Pending",
				"conditions":[{"type":"PodScheduled","status":"False","reason":"Unschedulable","message":"0/3 nodes are available: 3 Insufficient cpu."}]}}]}`,
			wantStatus: statusFail,
			wantDetail: "nullify-migrate-1 Pod Unschedulable: 0/3 nodes are available: 3 Insufficient cpu.",
			wantFix:    "no node has the requested CPU or memory free: add nodes, or lower the requests of the components (sizing.md)"},
		{name: "a finished Job Pod is not stuck",
			pods:       `{"items":[{"metadata":{"name":"nullify-migrate-1"},"status":{"phase":"Succeeded"}}]}`,
			wantStatus: statusPass},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := podStartupResult(decodeJSON[podList](t, tt.pods), time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC), "")

			require.Equal(t, "pod startup", got.check)
			require.Equal(t, tt.wantStatus, got.status)
			if tt.wantStatus != statusPass {
				require.Equal(t, tt.wantDetail, got.detail)
				require.Equal(t, tt.wantFix, got.fix)
			}
		})
	}
}

func TestTruncate(t *testing.T) {
	tests := []struct {
		name  string
		text  string
		limit int
		want  string
	}{
		{name: "short text", text: "image not found", limit: 240, want: "image not found"},
		{name: "cut inside a word", text: "pull access denied", limit: 7, want: "pull ac..."},
		{name: "cut inside a UTF-8 character", text: "näme", limit: 2, want: "n..."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, truncate(tt.text, tt.limit))
		})
	}
}

func TestImagePullAdvice(t *testing.T) {
	const ecr = "123456789012.dkr.ecr.us-east-1.amazonaws.com"
	tests := []struct {
		name, image, managed, want string
	}{
		{name: "managed ECR takes precedence", image: ecr + "/nullify/api:1.2.0", managed: ecr,
			want: "check the managed pull Secret in the Pod's namespace and run nullify selfhosted registry pull-secret refresh --apply if it has expired; check that the image tag or digest exists"},
		{name: "direct ECR", image: ecr + "/nullify/api:1.2.0",
			want: "check the node IAM role or Fargate pod execution role, the ECR repository grant, region and image digest; if using a Docker registry Secret, check its credentials"},
		{name: "different private registry", image: "another.example.com/nullify/api:1.2.0", managed: ecr, want: imagePullFix},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, imagePullAdvice(tt.image, tt.managed))
		})
	}
}
