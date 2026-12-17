package operator

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// databaseCheck is the row that says why the database was not checked. The
// checks of k8s-preflight have their own rows (postgres.*).
const databaseCheck = "database"

// checkInstalledDatabase runs the PostgreSQL checks of k8s-preflight in a
// toolbox Pod of the installed release.
func checkInstalledDatabase(ctx context.Context, k *kube, values *chartValues, r *report) {
	box, err := startToolboxMode(ctx, k, values, toolboxWorkload)
	if err != nil {
		r.add(checkResult{check: databaseCheck, status: statusFail, detail: "not checked: " + err.Error(),
			fix: "nullify selfhosted status; the toolbox Pod runs the schema-runner image of the api Deployment. Add --no-pods when no Pod may be created"})
		return
	}
	defer box.stop(ctx)
	runPostgresPreflight(ctx, box, "health", r)
}

// checkPlannedDatabase runs the PostgreSQL checks of the chart before helm
// installs or upgrades it, so a wrong external database stops the operation
// before anything changes. It uses the Pod of the preflight hook of the chart.
// The internal database does not exist before the release.
func checkPlannedDatabase(ctx context.Context, k *kube, values *chartValues, r *report) {
	if values.PostgreSQL.Mode != "external" {
		return
	}
	notChecked := func(why, fix string) {
		r.add(checkResult{check: databaseCheck, status: statusSkip, detail: "not checked: " + why, fix: fix})
	}
	pod, objects, err := plannedPreflight(values.hooks, k.release)
	if err != nil {
		r.fail(databaseCheck, err.Error())
		return
	}
	if pod == nil {
		notChecked("the values turn the preflight of the chart off", "set advanced.preflight.enabled to true")
		return
	}

	spec, _ := pod["spec"].(map[string]any)
	missing, err := missingReferences(ctx, k, spec, objects)
	if err != nil {
		notChecked(err.Error(), "check that the namespace exists and that your kubeconfig user can read it")
		return
	}
	if len(missing) > 0 {
		notChecked("the Pod of the check needs "+strings.Join(missing, ", ")+", which does not exist yet",
			"nullify selfhosted setup --apply makes the Secrets and runs this check before it installs; or create them and run doctor again")
		return
	}

	remove, err := createHookObjects(ctx, k, objects)
	defer remove()
	if err != nil {
		notChecked(err.Error(), "check that your kubeconfig user can create Pods, ConfigMaps and ServiceAccounts in namespace "+k.namespace)
		return
	}
	box, err := startPod(ctx, k, pod)
	if err != nil {
		r.add(checkResult{check: databaseCheck, status: statusFail, detail: "not checked: " + err.Error(),
			fix: "kubectl --namespace " + k.namespace + " get events shows why; the install needs the same image and Secrets. Add --no-pods to doctor when no Pod may be created"})
		return
	}
	defer box.stop(ctx)
	runPostgresPreflight(ctx, box, "install", r)
}

func runPostgresPreflight(ctx context.Context, box *toolbox, phase string, r *report) {
	out, err := box.output(ctx, "/usr/local/bin/k8s-preflight", "-phase", phase, "-format", "json", "-checks", "postgres")
	for _, result := range databaseResults(preflightResults(out, err)) {
		r.add(result)
	}
}

// databaseResults adds a row that says what an older schema-runner image did
// not check. Its preflight has one row for all the extensions.
func databaseResults(results []checkResult) []checkResult {
	for _, result := range results {
		if result.check == "postgres.extensions" && result.status == statusPass {
			return append(results, checkResult{check: databaseCheck, status: statusSkip,
				detail: "not checked: extension versions, a query with vector, a writable primary, long transactions and the database size; the images of this release are older than these checks",
				fix:    "upgrade the release"})
		}
	}
	return results
}

// plannedPreflight returns a Pod of the preflight hook Job of the rendered
// hooks that waits for commands, and the hook objects by kind/name that the
// Pod refers to. The Pod is nil when the chart renders no preflight.
func plannedPreflight(hooks, release string) (map[string]any, map[string]map[string]any, error) {
	rendered := map[string]map[string]any{}
	decoder := yaml.NewDecoder(strings.NewReader(hooks))
	for {
		var object map[string]any
		err := decoder.Decode(&object)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("decode the hooks of the chart: %w", err)
		}
		metadata, _ := object["metadata"].(map[string]any)
		rendered[strings.ToLower(fmt.Sprintf("%v/%v", object["kind"], metadata["name"]))] = object
	}
	job := rendered["job/"+name(release, "preflight")]
	if job == nil {
		return nil, nil, nil
	}

	jobSpec, _ := job["spec"].(map[string]any)
	template, _ := jobSpec["template"].(map[string]any)
	spec, _ := template["spec"].(map[string]any)
	containers, _ := spec["containers"].([]any)
	if len(containers) != 1 {
		return nil, nil, fmt.Errorf("%w: the preflight Job of the chart has %d containers, not 1", ErrCommand, len(containers))
	}
	container, _ := containers[0].(map[string]any)
	container["name"] = toolboxContainer
	container["command"] = []any{"sleep", "900"}
	delete(container, "args")
	spec["activeDeadlineSeconds"] = 900
	spec["terminationGracePeriodSeconds"] = 5

	suffix := make([]byte, 3)
	if _, err := rand.Read(suffix); err != nil {
		return nil, nil, fmt.Errorf("name the preflight Pod: %w", err)
	}
	metadata, _ := template["metadata"].(map[string]any)
	if metadata == nil {
		metadata = map[string]any{}
	}
	metadata["name"] = name(release, "preflight-"+hex.EncodeToString(suffix))
	pod := map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": metadata, "spec": spec}

	objects := map[string]map[string]any{}
	for _, ref := range podReferences(spec) {
		if object := rendered[ref]; object != nil {
			objects[ref] = object
		}
	}
	return pod, objects, nil
}

// missingReferences lists the objects that a Pod needs and that neither the
// cluster nor objects hold.
func missingReferences(ctx context.Context, k *kube, spec map[string]any, objects map[string]map[string]any) ([]string, error) {
	var missing []string
	for _, ref := range podReferences(spec) {
		if objects[ref] != nil {
			continue
		}
		kind, object, _ := strings.Cut(ref, "/")
		out, err := k.kubectlIn(ctx, "get", kind, object, "--ignore-not-found", "--output=name")
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(string(out)) == "" {
			missing = append(missing, ref)
		}
	}
	return missing, nil
}

// podReferences lists the Secrets, ConfigMaps and the ServiceAccount that a
// Pod needs to start, as kind/name.
func podReferences(spec map[string]any) []string {
	var refs []string
	add := func(kind string, value any, key string) {
		ref, _ := value.(map[string]any)
		object, _ := ref[key].(string)
		optional, _ := ref["optional"].(bool)
		if object != "" && !optional {
			refs = append(refs, kind+"/"+object)
		}
	}
	add("serviceaccount", spec, "serviceAccountName")
	for _, secret := range anyList(spec["imagePullSecrets"]) {
		add("secret", secret, "name")
	}
	for _, volume := range anyList(spec["volumes"]) {
		v, _ := volume.(map[string]any)
		add("secret", v["secret"], "secretName")
		add("configmap", v["configMap"], "name")
		projected, _ := v["projected"].(map[string]any)
		for _, source := range anyList(projected["sources"]) {
			s, _ := source.(map[string]any)
			add("secret", s["secret"], "name")
			add("configmap", s["configMap"], "name")
		}
	}
	for _, item := range anyList(spec["containers"]) {
		container, _ := item.(map[string]any)
		for _, variable := range anyList(container["env"]) {
			v, _ := variable.(map[string]any)
			from, _ := v["valueFrom"].(map[string]any)
			add("secret", from["secretKeyRef"], "name")
			add("configmap", from["configMapKeyRef"], "name")
		}
	}
	return refs
}

func anyList(value any) []any {
	list, _ := value.([]any)
	return list
}

// createHookObjects creates the hook objects that do not exist. The returned
// function removes what it created, so helm finds nothing of this check.
func createHookObjects(ctx context.Context, k *kube, objects map[string]map[string]any) (func(), error) {
	var created []string
	remove := func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		for _, ref := range created {
			if _, err := k.kubectlIn(cleanup, "delete", ref, "--ignore-not-found", "--wait=false"); err != nil {
				_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: remove %s of the database check: %v\n", ref, err)
			}
		}
	}
	for _, ref := range sortedKeys(objects) {
		kind, object, _ := strings.Cut(ref, "/")
		out, err := k.kubectlIn(ctx, "get", kind, object, "--ignore-not-found", "--output=name")
		if err != nil {
			return remove, err
		}
		if strings.TrimSpace(string(out)) != "" {
			continue
		}
		data, err := json.Marshal(objects[ref])
		if err != nil {
			return remove, fmt.Errorf("encode %s: %w", ref, err)
		}
		created = append(created, ref)
		if err := k.apply(ctx, data); err != nil {
			return remove, fmt.Errorf("create %s for the database check: %w", ref, err)
		}
	}
	return remove, nil
}
