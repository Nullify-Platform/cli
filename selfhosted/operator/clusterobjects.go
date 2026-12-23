package operator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

const clusterObjectsCheck = "cluster objects"

// clusterKinds are the kinds of a chart whose objects have no namespace, so that
// two releases of one cluster can ask for the same object.
var clusterKinds = map[string]bool{
	"APIService": true, "ClusterIssuer": true, "ClusterRole": true, "ClusterRoleBinding": true, "CustomResourceDefinition": true,
	"IngressClass": true, "MutatingWebhookConfiguration": true, "Namespace": true, "PersistentVolume": true, "PriorityClass": true,
	"RuntimeClass": true, "StorageClass": true, "ValidatingAdmissionPolicy": true, "ValidatingAdmissionPolicyBinding": true, "ValidatingWebhookConfiguration": true,
}

// clusterObject is an object without a namespace.
type clusterObject struct {
	APIVersion string `yaml:"apiVersion" json:"apiVersion"`
	Kind       string `yaml:"kind" json:"kind"`
	Metadata   struct {
		Name        string            `yaml:"name" json:"name"`
		Labels      map[string]string `yaml:"labels" json:"labels"`
		Annotations map[string]string `yaml:"annotations" json:"annotations"`
	} `yaml:"metadata" json:"metadata"`
}

// resource is the kind as kubectl takes it, with the API group.
func (o clusterObject) resource() string {
	group, _, grouped := strings.Cut(o.APIVersion, "/")
	if !grouped {
		return strings.ToLower(o.Kind)
	}
	return strings.ToLower(o.Kind) + "." + group
}

// otherOwner names the release that owns the object when it is not release
// in namespace. Helm records the owner in annotations, but not on the objects
// of hooks, which have only the label of the release.
func (o clusterObject) otherOwner(release, namespace string) string {
	owner, home := o.Metadata.Annotations["meta.helm.sh/release-name"], o.Metadata.Annotations["meta.helm.sh/release-namespace"]
	if owner != "" {
		if owner == release && home == namespace {
			return ""
		}
		return "release " + owner + " in namespace " + home
	}
	if label := o.Metadata.Labels["app.kubernetes.io/instance"]; label != "" && label != release {
		return "release " + label
	}
	return ""
}

// clusterObjects returns the objects without a namespace of a rendered
// manifest, each one time.
func clusterObjects(manifest string) ([]clusterObject, error) {
	var objects []clusterObject
	seen := map[string]bool{}
	decoder := yaml.NewDecoder(strings.NewReader(manifest))
	for {
		var object clusterObject
		err := decoder.Decode(&object)
		if errors.Is(err, io.EOF) {
			return objects, nil
		}
		if err != nil {
			return nil, fmt.Errorf("decode rendered manifest: %w", err)
		}
		key := object.Kind + "/" + object.Metadata.Name
		if clusterKinds[object.Kind] && !seen[key] {
			seen[key] = true
			objects = append(objects, object)
		}
	}
}

// clusterObjectsText lists objects for a person: each kind with its names.
func clusterObjectsText(objects []clusterObject) []string {
	names := map[string][]string{}
	for _, object := range objects {
		names[object.Kind] = append(names[object.Kind], object.Metadata.Name)
	}
	var lines []string
	for _, kind := range sortedKeys(names) {
		lines = append(lines, kind+" "+strings.Join(names[kind], ", "))
	}
	return lines
}

// readClusterObjects reads the objects of the cluster that have the kind and
// name of objects.
func readClusterObjects(ctx context.Context, k *kube, objects []clusterObject) ([]clusterObject, error) {
	args := map[string][]string{}
	for _, object := range objects {
		args[object.resource()] = append(args[object.resource()], object.Metadata.Name)
	}
	var found []clusterObject
	for _, resource := range sortedKeys(args) {
		out, err := k.kubectl(ctx, append(append([]string{"get", resource}, args[resource]...), "--ignore-not-found", "--output=json")...)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", resource, err)
		}
		if len(strings.TrimSpace(string(out))) == 0 {
			continue
		}
		var list struct {
			clusterObject
			Items []clusterObject `json:"items"`
		}
		if err := json.Unmarshal(out, &list); err != nil {
			return nil, fmt.Errorf("decode %s: %w", resource, err)
		}
		if list.Kind != "List" {
			list.Items = []clusterObject{list.clusterObject}
		}
		found = append(found, list.Items...)
	}
	return found, nil
}

// checkClusterObjects fails when an object without a namespace that the
// planned release makes belongs to another release, because Helm refuses to
// take it over. A PriorityClass is a warning: it is a hook, so each install
// or upgrade deletes the one of the other release and makes it again. All are
// warnings for an installed release.
func checkClusterObjects(ctx context.Context, k *kube, values *chartValues, r *report) {
	manifest, hooks, installed := values.manifest, values.hooks, values.manifest == ""
	if installed {
		for _, part := range []struct {
			name string
			text *string
		}{{"manifest", &manifest}, {"hooks", &hooks}} {
			out, err := k.helm(ctx, "get", part.name, k.release)
			if err != nil {
				r.fail(clusterObjectsCheck, err.Error())
				return
			}
			*part.text = string(out)
		}
	}
	planned, err := clusterObjects(manifest + "\n---\n" + hooks)
	if err != nil {
		r.fail(clusterObjectsCheck, err.Error())
		return
	}
	if len(planned) == 0 {
		return
	}
	found, err := readClusterObjects(ctx, k, planned)
	if err != nil {
		r.notChecked(clusterObjectsCheck, err.Error(), "ask an administrator of the cluster if another release has these objects: "+strings.Join(clusterObjectsText(planned), "; "))
		return
	}

	others := map[string][]clusterObject{}
	for _, object := range found {
		if owner := object.otherOwner(k.release, k.namespace); owner != "" {
			others[owner] = append(others[owner], object)
		}
	}
	for _, owner := range sortedKeys(others) {
		status := statusFail
		if installed || !slices.ContainsFunc(others[owner], notPriorityClass) {
			status = statusWarn
		}
		r.add(checkResult{check: clusterObjectsCheck, status: status, detail: strings.Join(clusterObjectsText(others[owner]), "; ") + " belong to " + owner + ", and this release uses the same names",
			fix: clusterObjectsFix(others[owner])})
	}
	if len(others) == 0 {
		r.pass(clusterObjectsCheck, fmt.Sprintf("no other release has the names of the %d objects without a namespace", len(planned)))
	}
}

func notPriorityClass(o clusterObject) bool { return o.Kind != "PriorityClass" }

func clusterObjectsFix(objects []clusterObject) string {
	if slices.ContainsFunc(objects, notPriorityClass) {
		return "give this release another name (--release) or another Job namespace (advanced.jobs.namespace)"
	}
	return "install or upgrade to a release whose PriorityClasses have the name of the namespace and the release, or set advanced.jobs.priorityClasses.create=false on this release"
}

// priorityClassesLeft returns the PriorityClasses with the label of the
// release. They are hooks of the chart, so helm uninstall keeps them.
func priorityClassesLeft(ctx context.Context, k *kube) ([]string, error) {
	out, err := k.kubectl(ctx, "get", "priorityclasses", "--selector", releaseSelector(k.release), "--output=json")
	if err != nil {
		return nil, err
	}
	var list struct {
		Items []clusterObject `json:"items"`
	}
	if err := json.Unmarshal(out, &list); err != nil {
		return nil, fmt.Errorf("decode PriorityClasses: %w", err)
	}
	var names []string
	for _, object := range list.Items {
		// A name of a chart that gives each release its own classes starts
		// with the namespace and the release. An older name does not say which
		// namespace the release has.
		if !strings.Contains(object.Metadata.Name, ".") || strings.HasPrefix(object.Metadata.Name, k.namespace+"."+k.release+".") {
			names = append(names, object.Metadata.Name)
		}
	}
	slices.Sort(names)
	return names, nil
}
