package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// deletableKinds are the kinds, with their API group, that a rollback deletes
// when only the interrupted upgrade made them. None of them holds data, a
// credential or other objects.
var deletableKinds = []string{
	"apps/Deployment", "apps/DaemonSet", "batch/CronJob", "batch/Job",
	"/Service", "/ServiceAccount", "/ConfigMap", "networking.k8s.io/Ingress", "networking.k8s.io/NetworkPolicy",
	"autoscaling/HorizontalPodAutoscaler", "policy/PodDisruptionBudget",
	"rbac.authorization.k8s.io/Role", "rbac.authorization.k8s.io/RoleBinding",
	"rbac.authorization.k8s.io/ClusterRole", "rbac.authorization.k8s.io/ClusterRoleBinding",
	"admissionregistration.k8s.io/ValidatingAdmissionPolicy", "admissionregistration.k8s.io/ValidatingAdmissionPolicyBinding",
}

// chartObject identifies an object of a chart.
type chartObject struct {
	APIVersion string `yaml:"apiVersion" json:"apiVersion"`
	Kind       string `yaml:"kind" json:"kind"`
	Metadata   struct {
		Name        string            `yaml:"name" json:"name"`
		Namespace   string            `yaml:"namespace" json:"namespace,omitempty"`
		Labels      map[string]string `yaml:"labels" json:"labels,omitempty"`
		Annotations map[string]string `yaml:"annotations" json:"annotations,omitempty"`
	} `yaml:"metadata" json:"metadata"`
}

// groupKind returns the API group and the kind, such as apps/Deployment.
func (o chartObject) groupKind() string {
	group, _, found := strings.Cut(o.APIVersion, "/")
	if !found {
		group = ""
	}
	return group + "/" + o.Kind
}

// same reports whether both name the same object. A cluster object has no
// namespace in the cluster, and one in the objects of a revision.
func (o chartObject) same(other chartObject) bool {
	namespaces := o.Metadata.Namespace == other.Metadata.Namespace || o.Metadata.Namespace == "" || other.Metadata.Namespace == ""
	return o.groupKind() == other.groupKind() && o.Metadata.Name == other.Metadata.Name && namespaces
}

func (o chartObject) String() string {
	if o.Metadata.Namespace == "" {
		return o.Kind + " " + o.Metadata.Name
	}
	return o.Kind + " " + o.Metadata.Namespace + "/" + o.Metadata.Name
}

const (
	keptByChart  = "the chart keeps it"
	notOfRelease = "it is not marked as an object of this helm release"
)

// marks reports the marks that helm gives to the objects of the release.
func (k *kube) marks(labels, annotations map[string]string) bool {
	return labels["app.kubernetes.io/managed-by"] == "Helm" && annotations["meta.helm.sh/release-name"] == k.release &&
		annotations["meta.helm.sh/release-namespace"] == k.namespace
}

// holdsData reports an object whose delete loses data or a credential.
func (o chartObject) holdsData() bool {
	return slices.Contains([]string{"/PersistentVolumeClaim", "/Secret", "postgresql.cnpg.io/Cluster"}, o.groupKind())
}

// kept returns why a rollback leaves the object, or "".
func (o chartObject) kept(k *kube) string {
	switch {
	case o.Metadata.Annotations["helm.sh/resource-policy"] == "keep":
		return keptByChart
	case !k.marks(o.Metadata.Labels, o.Metadata.Annotations):
		return notOfRelease
	case !slices.Contains(deletableKinds, o.groupKind()):
		return "the CLI never deletes this kind"
	}
	return ""
}

// leftObject is an object of the interrupted upgrade that a rollback leaves.
type leftObject struct {
	object chartObject
	reason string
}

// newObjects are the objects in the cluster that only the last revision has:
// those of an interrupted upgrade that a rollback deletes and those that it
// leaves, and those that helm itself can delete when it rolls back.
type newObjects struct {
	remove []chartObject
	left   []leftObject
	byHelm []chartObject
}

// readNewObjects finds the objects that revision last has, that revision to
// does not have and that exist. After an upgrade that finished, only helm
// deletes them.
func readNewObjects(ctx context.Context, k *kube, last helmState, to int) (newObjects, error) {
	var found newObjects
	if last.Version == to {
		return found, nil
	}
	target, err := revisionObjects(ctx, k, to)
	if err != nil || len(target) == 0 {
		return found, err
	}
	made, err := revisionObjects(ctx, k, last.Version)
	if err != nil {
		return found, err
	}
	made = slices.DeleteFunc(made, func(o chartObject) bool { return slices.ContainsFunc(target, o.same) })
	if len(made) == 0 {
		return found, nil
	}

	out, err := objectsCommand(ctx, k, made, "get", "--ignore-not-found", "-o", "json")
	if err != nil {
		return found, fmt.Errorf("read the objects that only revision %d has: %w", last.Version, err)
	}
	live, err := decodeObjects(out)
	if err != nil {
		return found, err
	}
	for _, object := range live {
		if !slices.ContainsFunc(made, object.same) {
			continue
		}
		finished, reason := last.Info.Status == "deployed", object.kept(k)
		if reason != keptByChart && (finished || reason != "") {
			found.byHelm = append(found.byHelm, object)
		}
		if finished {
			continue
		}
		if reason != "" {
			found.left = append(found.left, leftObject{object: object, reason: reason})
			continue
		}
		found.remove = append(found.remove, object)
	}
	return found, nil
}

// print lists each object that the rollback deletes or leaves.
func (n newObjects) print(w io.Writer) {
	for _, object := range n.remove {
		_, _ = fmt.Fprintf(w, "delete, because only the interrupted upgrade has it: %s\n", object)
	}
	for _, left := range n.left {
		_, _ = fmt.Fprintf(w, "note: only the interrupted upgrade has %s. The CLI does not delete it: %s\n", left.object, left.reason)
	}
	for _, object := range n.byHelm {
		warning := ""
		if object.holdsData() {
			warning = ". WARNING: it holds data or a credential; save it first when you need it"
		}
		_, _ = fmt.Fprintf(w, "helm itself can delete, because the revision to go back to does not have it: %s%s\n", object, warning)
	}
}

func (n newObjects) removed() []string {
	var names []string
	for _, object := range n.remove {
		names = append(names, object.String())
	}
	return names
}

// kept returns the names of the objects that the CLI leaves.
func (n newObjects) kept() []string {
	var names []string
	for _, left := range n.left {
		names = append(names, left.object.String())
	}
	return names
}

// delete deletes the objects of remove, and no other.
func (n newObjects) delete(ctx context.Context, k *kube, timeout string) error {
	if len(n.remove) == 0 {
		return nil
	}
	if _, err := objectsCommand(ctx, k, n.remove, "delete", "--ignore-not-found", "--timeout="+timeout); err != nil {
		return fmt.Errorf("delete the objects that only the interrupted upgrade has: %w", err)
	}
	return nil
}

// objectsCommand runs a kubectl command on the objects.
func objectsCommand(ctx context.Context, k *kube, objects []chartObject, verb string, flags ...string) ([]byte, error) {
	var manifest bytes.Buffer
	encoder := json.NewEncoder(&manifest)
	for _, object := range objects {
		object.Metadata.Labels, object.Metadata.Annotations = nil, nil
		if err := encoder.Encode(object); err != nil {
			return nil, fmt.Errorf("encode %s: %w", object, err)
		}
	}
	return capture(ctx, &manifest, "kubectl "+verb, "kubectl", k.kubectlArgs(append([]string{verb, "-f", "-"}, flags...))...)
}

// decodeObjects decodes the answer of kubectl get: nothing, one object or a
// list.
func decodeObjects(out []byte) ([]chartObject, error) {
	if len(bytes.TrimSpace(out)) == 0 {
		return nil, nil
	}
	var answer struct {
		chartObject
		Items []chartObject `json:"items"`
	}
	if err := json.Unmarshal(out, &answer); err != nil {
		return nil, fmt.Errorf("decode the objects of the release: %w", err)
	}
	if answer.Kind == "List" {
		return answer.Items, nil
	}
	return []chartObject{answer.chartObject}, nil
}

// revisionObjects returns the objects of a helm revision, without its hooks.
// One without a namespace gets that of the release.
func revisionObjects(ctx context.Context, k *kube, revision int) ([]chartObject, error) {
	manifest, err := k.helm(ctx, "get", "manifest", k.release, "--revision", strconv.Itoa(revision))
	if err != nil {
		return nil, fmt.Errorf("read the objects of revision %d: %w", revision, err)
	}
	var objects []chartObject
	decoder := yaml.NewDecoder(bytes.NewReader(manifest))
	for {
		var object chartObject
		err := decoder.Decode(&object)
		if errors.Is(err, io.EOF) {
			return objects, nil
		}
		if err != nil {
			return nil, fmt.Errorf("decode the objects of revision %d: %w", revision, err)
		}
		if object.Kind == "" {
			continue
		}
		object.Metadata.Namespace = firstNonEmpty(object.Metadata.Namespace, k.namespace)
		objects = append(objects, object)
	}
}
