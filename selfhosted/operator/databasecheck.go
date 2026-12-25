package operator

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// databaseCheck is the row that says why the database was not checked. The
// checks of k8s-preflight have their own rows (postgres.*).
const databaseCheck = "database"

// plannedCheck is the row that says why the preflight of the chart did not
// run. Each of its checks has its own row.
const plannedCheck = "chart preflight"

// checkInstalledDatabase runs the PostgreSQL checks of k8s-preflight and the
// sign-ins of the database roles in a toolbox Pod of the installed release.
func checkInstalledDatabase(ctx context.Context, k *kube, values *chartValues, r *report) {
	box, err := startToolboxMode(ctx, k, values, toolboxWorkload)
	if err != nil {
		r.add(checkResult{check: databaseCheck, status: statusFail, detail: "the checks did not run: " + err.Error(),
			fix: "nullify selfhosted status; the toolbox Pod runs the schema-runner image of the api Deployment. Add --no-pods when no Pod may be created"})
		return
	}
	defer box.stop(ctx)
	runPostgresPreflight(ctx, box, "health", r)
	checkRoleSignIns(ctx, k, box, values, r)
	checkSandboxStarts(ctx, box, values, r)
}

// checkPlannedPreflight runs the checks of the preflight hook of the chart
// before helm installs or upgrades it, so a check that fails stops the
// operation before the workloads stop. It uses the Pod and the command of the
// rendered hook: the images, the settings and the list of checks are those of
// the target chart with the values of this operation. It also takes the CA
// bundle, the cloud identity and the network policies of the target, so that
// the installed release changes only after the checks passed.
func checkPlannedPreflight(ctx context.Context, k *kube, values *chartValues, upgrade bool, r *report) {
	notChecked := func(why, fix string) {
		r.notChecked(plannedCheck, why, fix)
	}
	pod, command, accounts, err := selfContainedPreflight(values.hooks, k.release)
	if errors.Is(err, errHookFilesTooLarge) {
		notChecked(err.Error(), "the preflight of the chart checks it in the upgrade, before the migrations")
		return
	}
	if err != nil {
		r.fail(plannedCheck, err.Error())
		return
	}
	if pod == nil && !values.UsesExternalPostgres() {
		return
	}
	if pod == nil {
		notChecked("the values turn the preflight of the chart off", "set advanced.preflight.enabled to true")
		return
	}

	command = preflightCommand(command, upgrade)
	if len(command) == 0 {
		return
	}

	spec, _ := pod["spec"].(map[string]any)
	for _, ref := range podReferences(spec) {
		account := accounts[ref]
		if account == nil {
			continue
		}
		why, err := changedIdentity(ctx, k, strings.TrimPrefix(ref, "serviceaccount/"), account)
		if err != nil {
			notChecked(err.Error(), "check that your kubeconfig user can read the ServiceAccounts of namespace "+k.namespace)
			return
		}
		if why != "" {
			notChecked(why, "check that the new identity may use the database and the object store; the preflight of the chart checks it in the upgrade, before the migrations")
			return
		}
	}
	missing, err := missingReferences(ctx, k, spec, accounts)
	if err != nil {
		notChecked(err.Error(), "check that the namespace exists and that your kubeconfig user can read it")
		return
	}
	if len(missing) > 0 {
		notChecked("the Pod of the check needs "+strings.Join(missing, ", ")+", which does not exist yet",
			"nullify selfhosted setup --apply makes the Secrets of an install, and nullify selfhosted secrets init --apply those of an upgrade; or create them, and run the command again")
		return
	}

	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: the preflight of the chart runs in a short-lived Pod %s in namespace %s, which is deleted after the checks\n",
		stringAt(pod, "metadata", "name"), k.namespace)
	objects := maps.Clone(accounts)
	policies, err := plannedEgress(ctx, k, values, pod, upgrade)
	if err != nil {
		notChecked(err.Error(), "check that your kubeconfig user can read the NetworkPolicies of namespace "+k.namespace)
		return
	}
	if len(policies.copies) > 0 {
		policies.deleteEnded(ctx, k, time.Now())
	}
	maps.Copy(objects, policies.copies)
	remove, err := createHookObjects(ctx, k, objects)
	defer remove()
	if err != nil && !refusedByRBAC(err) {
		r.fail(plannedCheck, err.Error())
		return
	}
	if err != nil {
		notChecked(err.Error(), "check that your kubeconfig user can create Pods, ServiceAccounts and NetworkPolicies in namespace "+k.namespace)
		return
	}
	box, err := startPod(ctx, k, pod)
	r.noteImagePull(err, pullKey(k.namespace, spec))
	if refusedByRBAC(err) {
		notChecked(err.Error(), podRightsFix+k.namespace)
		return
	}
	if err != nil {
		r.add(checkResult{check: plannedCheck, status: statusFail, detail: "the checks did not run: " + err.Error(),
			fix: "kubectl --namespace " + k.namespace + " get events shows why; the install or upgrade needs the same image and Secrets. Add --no-pods to doctor when no Pod may be created"})
		return
	}
	defer box.stop(ctx)
	if len(policies.copies) > 0 {
		_ = sleep(ctx, policyWait)
	}
	out, err := box.output(ctx, command...)
	if refusedByRBAC(err) {
		notChecked(err.Error(), podRightsFix+k.namespace)
		return
	}
	failed := false
	for _, result := range databaseResults(preflightResults(out, err)) {
		if result.check == postgresTLSCheck && result.status == statusFail && postgresTLSIsMadeLater(ctx, k, values) {
			result = checkResult{check: postgresTLSCheck, status: statusPass, detail: "secrets init makes the certificate of the bundled PostgreSQL before the release changes"}
		}
		failed = failed || result.status == statusFail
		r.add(result)
	}
	switch {
	case failed && upgrade && len(policies.copies) > 0:
		r.warn(plannedCheck, "the Pod of the checks has no label "+instanceLabel+": if a rule outside this namespace, a Cilium or Calico policy of yours or a security group admits the Pods of the release by that label, it does not admit this Pod")
	case !failed && policies.hookDiffers:
		checkInstalledEgress(ctx, k, box, policies, command, values, r)
	}
}

// checkInstalledEgress runs the checks again under the network policies of the
// installed release. The preflight Job of the chart runs under them in the
// upgrade, after the workloads stopped, so what fails here must stop the
// operation now.
func checkInstalledEgress(ctx context.Context, k *kube, box *toolbox, policies preflightPolicies, command []string, values *chartValues, r *report) {
	if err := policies.underInstalledPolicies(ctx, k, box.pod); err != nil {
		r.notChecked(plannedCheck, "the network policies of the installed release: "+err.Error(), "check that your kubeconfig user can change Pods in namespace "+k.namespace)
		return
	}
	_ = sleep(ctx, policyWait)
	out, err := box.output(ctx, command...)
	if err != nil && len(out) == 0 && !errors.Is(err, ErrTimeout) {
		r.fail(plannedCheck, "the checks under the network policies of the installed release did not run: "+err.Error())
		return
	}
	for _, result := range preflightResults(out, err) {
		if result.status != statusFail || result.check == postgresTLSCheck {
			continue
		}
		first := "first add the address that does not answer to advanced.networkPolicy.allowedEgressCIDRs, in a command of its own"
		cidrs := values.Advanced.NetworkPolicy.AllowedEgressCIDRs
		if slices.ContainsFunc(cidrs, func(cidr string) bool { return !strings.Contains(policies.installedEgress, `"`+cidr+`"`) }) {
			first = "first open the addresses: " + "nullify selfhosted config set 'advanced.networkPolicy.allowedEgressCIDRs=[" + strings.Join(cidrs, ",") + "]' --apply"
		}
		r.add(checkResult{check: plannedCheck, status: statusFail,
			detail: "the new values pass, but this chart starts its own preflight under the network policies of the installed release, which block it: " + result.check + ": " + result.detail,
			fix:    first + ". Then run this command again"})
		return
	}
}

// postgresTLSCheck is the row of the chart preflight on the certificate of the
// bundled PostgreSQL.
const postgresTLSCheck = "datastore.postgresTLS"

// postgresTLSIsMadeLater reports whether the certificate Secret is missing only
// because secrets init, a later step of the same command, makes it. With
// migrations as a hook the answer is false: the preflight then has another
// reason to stop, which it gives only when the Secret exists.
func postgresTLSIsMadeLater(ctx context.Context, k *kube, values *chartValues) bool {
	tls := values.PostgreSQL.Internal.TLS
	if !tls.Enabled || tls.ExistingSecret != "" || values.Advanced.Migrations.Mode == "hook" {
		return false
	}
	_, _, found, err := readSecret(ctx, k, name(k.release, "postgresql-tls"))
	return err == nil && !found
}

const podRightsFix = "run it as a kubeconfig user that can create, watch and delete Pods and run commands in them (pods/exec) in namespace "

// refusedByRBAC reports an error that comes from the rights of the kubeconfig
// user. A quota or an admission policy refuses the hook Job in the same way,
// so those are not among them.
func refusedByRBAC(err error) bool {
	return err != nil && strings.Contains(err.Error(), "forbidden: User ")
}

// changedIdentity says why a Pod cannot have the cloud identity of the planned
// ServiceAccount: the installed one has the same name and another identity. It
// is empty when they are equal or when none is installed.
func changedIdentity(ctx context.Context, k *kube, account string, planned map[string]any) (string, error) {
	var installed struct {
		Items []struct {
			Metadata objectMeta `json:"metadata"`
		} `json:"items"`
	}
	if err := k.getJSON(ctx, &installed, "serviceaccounts", "--field-selector", "metadata.name="+account); err != nil {
		return "", err
	}
	if len(installed.Items) == 0 {
		return "", nil
	}

	metadata, _ := planned["metadata"].(map[string]any)
	annotations, _ := metadata["annotations"].(map[string]any)
	want := map[string]string{}
	for key, value := range annotations {
		want[key] = fmt.Sprint(value)
	}
	ofTools := func(key, _ string) bool {
		return strings.HasPrefix(key, "helm.sh/") || strings.HasPrefix(key, "kubectl.kubernetes.io/")
	}
	maps.DeleteFunc(want, ofTools)
	got := maps.Clone(installed.Items[0].Metadata.Annotations)
	maps.DeleteFunc(got, ofTools)
	if maps.Equal(got, want) {
		return "", nil
	}
	return "this upgrade changes the cloud identity of ServiceAccount " + account + ", and its Pod would get the identity of the installed release", nil
}

// preflightCommand returns the command of the preflight hook with JSON
// output. An install has no data stores to compare, so it leaves that check
// out; the command is empty when nothing is left to check.
func preflightCommand(command []string, upgrade bool) []string {
	command = slices.Clone(command)
	set := func(flag, value string) {
		if i := slices.Index(command, flag); i >= 0 && i+1 < len(command) {
			command[i+1] = value
			return
		}
		command = append(command, flag, value)
	}
	set("-format", "json")

	if i := slices.Index(command, "-checks"); i >= 0 && i+1 < len(command) && !upgrade {
		checks := slices.DeleteFunc(strings.Split(command[i+1], ","), func(check string) bool { return check == "datastore" })
		if len(checks) == 0 {
			return nil
		}
		set("-checks", strings.Join(checks, ","))
	}
	return command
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
			return append(results, checkResult{check: databaseCheck, status: statusNotChecked,
				detail: "extension versions, a query with vector, a writable primary, long transactions and the database size; the images of this release are older than these checks",
				fix:    "upgrade the release"})
		}
	}
	return results
}

// renderedObjects returns the objects of a rendered chart by kind/name.
func renderedObjects(manifest string) (map[string]map[string]any, error) {
	rendered := map[string]map[string]any{}
	decoder := yaml.NewDecoder(strings.NewReader(manifest))
	for {
		var object map[string]any
		err := decoder.Decode(&object)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("decode the objects of the chart: %w", err)
		}
		metadata, _ := object["metadata"].(map[string]any)
		rendered[strings.ToLower(fmt.Sprintf("%v/%v", object["kind"], metadata["name"]))] = object
	}
	return rendered, nil
}

// plannedPreflight returns a Pod of the preflight hook Job of the rendered
// hooks that waits for commands, the command of the Job, and the hook objects
// by kind/name that the Pod refers to. The Pod is nil when the chart renders no
// preflight.
func plannedPreflight(hooks, release string) (map[string]any, []string, map[string]map[string]any, error) {
	rendered, err := renderedObjects(hooks)
	if err != nil {
		return nil, nil, nil, err
	}
	job := rendered["job/"+name(release, "preflight")]
	if job == nil {
		return nil, nil, nil, nil
	}

	jobSpec, _ := job["spec"].(map[string]any)
	template, _ := jobSpec["template"].(map[string]any)
	spec, _ := template["spec"].(map[string]any)
	containers, _ := spec["containers"].([]any)
	if len(containers) != 1 {
		return nil, nil, nil, fmt.Errorf("%w: the preflight Job of the chart has %d containers, not 1", ErrCommand, len(containers))
	}
	container, _ := containers[0].(map[string]any)
	var command []string
	for _, argument := range append(slices.Clone(anyList(container["command"])), anyList(container["args"])...) {
		command = append(command, fmt.Sprint(argument))
	}
	container["name"] = toolboxContainer
	container["command"] = []any{"sleep", "900"}
	delete(container, "args")
	spec["activeDeadlineSeconds"] = checkPodDeadline
	spec["terminationGracePeriodSeconds"] = 5

	suffix := make([]byte, 3)
	if _, err := rand.Read(suffix); err != nil {
		return nil, nil, nil, fmt.Errorf("name the preflight Pod: %w", err)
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
	return pod, command, objects, nil
}

// selfContainedPreflight is plannedPreflight with a Pod that carries the hook
// ConfigMaps itself, such as the CA bundle: the installed release has those of
// its own values. Of the hook objects, it returns the ServiceAccounts.
func selfContainedPreflight(hooks, release string) (map[string]any, []string, map[string]map[string]any, error) {
	pod, command, objects, err := plannedPreflight(hooks, release)
	if err != nil || pod == nil {
		return nil, nil, nil, err
	}
	if err := inlineConfigMaps(objects, pod["spec"].(map[string]any), pod["metadata"].(map[string]any)); err != nil {
		return nil, nil, nil, err
	}

	maps.DeleteFunc(objects, func(ref string, _ map[string]any) bool { return !strings.HasPrefix(ref, "serviceaccount/") })
	return pod, command, objects, nil
}

// maxInlineBytes bounds the files that a Pod carries in annotations: 256 KiB
// for all of them, and kubectl apply keeps a second copy of each.
const maxInlineBytes = 100_000

var errHookFilesTooLarge = errors.New("the files are too large for the Pod of the check")

// inlineConfigMaps replaces the volume sources of spec that are rendered
// ConfigMaps with annotations of the Pod, so the Pod reads the planned content
// and no object besides the Pod is made.
func inlineConfigMaps(rendered map[string]map[string]any, spec, metadata map[string]any) error {
	size := 0
	inline := func(source map[string]any) error {
		ref, _ := source["configMap"].(map[string]any)
		object, _ := ref["name"].(string)
		data, _ := rendered["configmap/"+object]["data"].(map[string]any)
		if len(data) == 0 || ref["items"] != nil {
			return nil
		}

		annotations, _ := metadata["annotations"].(map[string]any)
		if annotations == nil {
			annotations = map[string]any{}
			metadata["annotations"] = annotations
		}
		var items []any
		for _, file := range sortedKeys(data) {
			content := fmt.Sprint(data[file])
			size += len(content)
			key := fmt.Sprintf("nullify.io/hook-file-%d", len(annotations))
			annotations[key] = content
			items = append(items, map[string]any{"path": file, "fieldRef": map[string]any{"fieldPath": "metadata.annotations['" + key + "']"}})
		}
		if size > maxInlineBytes {
			return fmt.Errorf("%w: with ConfigMap %s they have more than %d bytes", errHookFilesTooLarge, object, maxInlineBytes)
		}
		delete(source, "configMap")
		source["downwardAPI"] = map[string]any{"items": items}
		return nil
	}

	for _, item := range anyList(spec["volumes"]) {
		volume, _ := item.(map[string]any)
		if err := inline(volume); err != nil {
			return err
		}
		projected, _ := volume["projected"].(map[string]any)
		for _, source := range anyList(projected["sources"]) {
			s, _ := source.(map[string]any)
			if err := inline(s); err != nil {
				return err
			}
		}
	}
	return nil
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
				_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: remove %s of the chart preflight: %v\n", ref, err)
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
			return remove, fmt.Errorf("create %s for the chart preflight: %w", ref, err)
		}
	}
	return remove, nil
}
