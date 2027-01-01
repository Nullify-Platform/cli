package operator

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

const terraformUpgradeDocs = "https://docs.nullify.ai/self-hosted/operations#apply-the-terraform-module-of-the-release-first"

const (
	identityCheck            = "cloud identity"
	olderIdentityImageDetail = "the schema-runner image of this release is older than the check"
	notPulledDetail          = "not tried, because the nodes cannot pull the image that this check uses"
	// identityPods is how many identity Pods run at the same time.
	identityPods = 6
)

var (
	// errNoIdentityPod is returned when no identity Pod ran.
	errNoIdentityPod = errors.New("no identity Pod ran")
	// errPodChecksLimit ends the checks that run in Pods.
	errPodChecksLimit = errors.New("the checks in Pods took too long")
)

// podChecksLimit is the time for all the checks of a planned release that run
// in Pods. The slow first pull of an image fits in it.
var podChecksLimit = 20 * time.Minute

// checkPodDeadline is the activeDeadlineSeconds of the Pod of a check: the
// longest image pull (toolboxStartLimit and toolboxPullLimit) and the check.
const checkPodDeadline = 1500

// checkPlannedPods runs the checks of a planned release that need Pods: the
// preflight of the chart and the cloud identities.
func checkPlannedPods(ctx context.Context, k *kube, values *chartValues, upgrade bool, r *report) {
	limitPodChecks(ctx, r, func(ctx context.Context) {
		checkPlannedPreflight(ctx, k, values, upgrade, r)
		checkCloudIdentities(ctx, k, values, r)
	})
}

// limitPodChecks runs check for podChecksLimit at most. When the time ends, the
// checks did not finish, so it adds a FAIL.
func limitPodChecks(ctx context.Context, r *report, check func(context.Context)) {
	limited, cancel := context.WithTimeoutCause(ctx, podChecksLimit, errPodChecksLimit)
	defer cancel()
	check(limited)
	if errors.Is(context.Cause(limited), errPodChecksLimit) {
		r.add(checkResult{check: "checks in Pods", status: statusFail, detail: fmt.Sprintf("they did not finish in %s", podChecksLimit),
			fix: "kubectl get events in the namespaces of the release shows why their Pods start slowly; then run the command again"})
	}
}

// pullKey names the image pulls that use the same login. everyPull is the key of
// a failure that no login changes.
func pullKey(namespace string, spec map[string]any) string {
	return fmt.Sprint(namespace, spec["imagePullSecrets"])
}

const everyPull = "*"

// noteImagePull keeps the failure of an image pull, so that no other Pod with
// the same image and login starts.
func (r *report) noteImagePull(err error, key string) {
	switch {
	case errors.Is(err, errPullLogin):
		r.unpulled = append(r.unpulled, key)
	case errors.Is(err, ErrImagePull):
		r.unpulled = append(r.unpulled, everyPull)
	}
}

func (r *report) cannotPull(key string) bool {
	return slices.Contains(r.unpulled, everyPull) || slices.Contains(r.unpulled, key)
}

// identityAnnotations maps the ServiceAccount annotation of each cloud to the
// name that k8s-preflight uses for that cloud.
var identityAnnotations = map[string]string{
	"eks.amazonaws.com/role-arn":        "aws",
	"iam.gke.io/gcp-service-account":    "gcp",
	"azure.workload.identity/client-id": "azure",
}

// podIdentityLabel marks the Pods that get their role from an EKS Pod Identity
// association, which has no annotation.
const podIdentityLabel = "nullify.io/eks-pod-identity"

// cloudAccount is a ServiceAccount of the chart that signs in to a cloud.
type cloudAccount struct {
	namespace  string
	name       string
	cloud      string
	annotation string
	role       string
	// object is the rendered ServiceAccount, nil when the chart renders none.
	object map[string]any
	// template is the Pod template of a workload that uses the account.
	template podTemplate
	// configs are the rendered ConfigMaps by namespace/name.
	configs map[string]map[string]any
}

func (a cloudAccount) notChecked(why, fix string) checkResult {
	return checkResult{check: identityCheck + " " + a.name, status: statusNotChecked,
		detail: firstNonEmpty(a.role, "its EKS Pod Identity association") + ": " + why, fix: fix}
}

// checkCloudIdentities proves that the cloud accepts each ServiceAccount of
// the planned release that has a cloud identity. A new ServiceAccount that the
// role does not trust would start, and then fail at its first cloud call.
func checkCloudIdentities(ctx context.Context, k *kube, values *chartValues, r *report) {
	accounts, err := cloudAccounts(values.manifest+"\n---\n"+values.hooks, k.namespace)
	if err != nil {
		r.fail(identityCheck, err.Error())
		return
	}
	shared := *k
	shared.stderr = sharedWriter(k.stderr)
	results := make([]checkResult, len(accounts))
	// Every Pod has the same image, so the first one that starts proves it, and
	// the others then start at the same time. The first Pod of each login starts
	// alone, so that a refused login stops the others with it.
	told, started := false, false
	tried := map[string]bool{}
	slots := make(chan struct{}, identityPods)
	var group sync.WaitGroup
	for i, account := range accounts {
		login := pullKey(account.namespace, account.template.Spec)
		if r.cannotPull(login) {
			results[i] = account.notChecked(notPulledDetail, "")
			continue
		}

		if !told {
			_, _ = fmt.Fprintf(shared.stderr, "nullify selfhosted: checking %d cloud identities, each in its own Pod (about a minute)\n", len(accounts))
			told = true
		}
		// begun gets nil when the Pod runs, and else the error of the check.
		begun := make(chan error, 2)
		slots <- struct{}{}
		group.Go(func() {
			defer func() { <-slots }()
			var err error
			results[i], err = checkCloudAccount(ctx, shared.in(account.namespace), values, account, func() { begun <- nil })
			begun <- err
		})
		if started && tried[login] {
			continue
		}
		err := <-begun
		started = started || err == nil
		tried[login] = tried[login] || !errors.Is(err, errNoIdentityPod)
		if started && errors.Is(err, ErrImagePull) {
			err = errPullLogin
		}
		r.noteImagePull(err, login)
	}
	group.Wait()
	for _, result := range results {
		r.add(result)
	}
}

// moduleManifestSteps maps each Terraform module to the cluster manifest
// commands that apply cluster objects the chart does not own.
var moduleManifestSteps = map[string]string{
	"eks": "; terraform output -raw storage_class_manifest | kubectl apply -f -; kubectl apply -f runtimeclass-gvisor.yaml",
	"aks": "; terraform output -raw ingress_controllers_manifest | kubectl apply -f -",
	"oke": "; kubectl apply -f runtimeclass-gvisor.yaml",
	"iks": "; kubectl apply -f gvisor-installer.yaml -f runtimeclass-gvisor.yaml",
}

// checkTerraformModule fails when the planned release does not work with the
// cloud resources of the install until its Terraform module is applied, and
// warns when they come from another revision of the module. The modules of
// older releases wrote no revision: then a cloud identity in the values is the
// sign that a module can have made them.
func checkTerraformModule(ctx context.Context, k *kube, values *chartValues, r *report) {
	const check = "terraform module"
	used := values.Advanced.Install.TerraformModule
	module, _, _ := strings.Cut(used, "-")
	needed := values.facts.TerraformModuleNeeded
	if groups := values.Advanced.Jobs.Sandbox.SecurityGroupIDs; used == "" && len(groups) > 0 {
		r.add(sandboxGroupResult(ctx, k, groups, neededSandboxPorts(values), needed.Module != "", check))
		return
	}
	if used == "" {
		module = firstNonEmpty(needed.Module, cloudModule(values))
	}
	released := values.facts.TerraformModules[module]
	manifest := moduleManifestSteps[module]
	fix := fmt.Sprintf("nullify selfhosted release download %s unpacks the modules of the release. Copy your variables, backend and state files to its %s module, then run there: "+
		"terraform init; terraform plan -var-file=nullify.tfvars -out=upgrade.tfplan (use the name of your own variables file: without it, the plan removes the database. Read the plan); "+
		"terraform apply upgrade.tfplan; terraform output -raw values_overlay > values-infra.yaml%s. "+
		"Then run this command again with -f values-infra.yaml and your other values files. See "+terraformUpgradeDocs, firstNonEmpty(values.facts.Version, "<version>"), module, manifest)
	ownResources := ". If you made them yourself, compare them with the module and set advanced.install.terraformModule to none"
	switch {
	case needed.Module != "":
		if used == "" {
			fix += ownResources
		}
		r.add(checkResult{check: check, status: statusFail, detail: "apply the " + needed.Module + " module first: " + needed.Reason, fix: fix})
	case released == "":
	case used == "":
		r.add(checkResult{check: check, status: statusWarn,
			detail: fmt.Sprintf("the values name no revision of the %s module, and this release has %s: cloud resources that the release needs can be missing", module, released),
			fix:    "if the " + module + " module made your cloud resources: " + fix + ownResources})
	case used == released:
		r.pass(check, "the values come from the "+module+" module of this release")
	default:
		r.add(checkResult{check: check, status: statusWarn,
			detail: fmt.Sprintf("the values come from revision %s of the %s module, and this release has %s", used, module, released),
			fix:    fix})
	}
}

// cloudModule names the Terraform module of the cloud whose identity or
// platform the values use.
func cloudModule(values *chartValues) string {
	identity := values.Advanced.WorkloadIdentity
	switch {
	case identity.AWS.RoleArn != "":
		return "eks"
	case identity.GCP.ServiceAccount != "":
		return "gke"
	case identity.Azure.ClientID != "":
		return "aks"
	}
	switch values.Platform {
	case "eks", "gke", "aks", "oke", "iks", "ack", "openshift":
		return values.Platform
	}
	return ""
}

// checkInstalledPods runs the checks of the installed release that wait for Pods
// at the same time: the cloud identities, when identities is true, and the
// isolation of the sandboxes. It adds their rows in this order.
func checkInstalledPods(ctx context.Context, k *kube, values *chartValues, identities bool, r *report) {
	shared := *k
	shared.stderr = sharedWriter(k.stderr)
	sandboxes := &report{out: io.Discard, table: true}
	var group sync.WaitGroup
	group.Go(func() { probeSandboxIsolation(ctx, &shared, values, sandboxes) })
	if identities {
		checkInstalledIdentities(ctx, &shared, values, r)
	}
	group.Wait()
	for _, result := range sandboxes.results {
		r.add(result)
	}
}

// checkInstalledIdentities is checkCloudIdentities for the installed release.
func checkInstalledIdentities(ctx context.Context, k *kube, values *chartValues, r *report) {
	manifest, err := helmManifest(ctx, k)
	if errors.Is(err, errNoHelmRecord) {
		r.notChecked(identityCheck, errNoHelmRecord.Error(), "")
		return
	}
	if err != nil {
		r.fail(identityCheck, err.Error())
		return
	}
	installed := *values
	installed.manifest = string(manifest)
	limitPodChecks(ctx, r, func(ctx context.Context) { checkCloudIdentities(ctx, k, &installed, r) })
}

// checkCloudAccount returns the row of one account. It calls started when the
// Pod runs. The error says that no Pod tested the account.
func checkCloudAccount(ctx context.Context, k *kube, values *chartValues, account cloudAccount, started func()) (checkResult, error) {
	notChecked := func(why, fix string) (checkResult, error) {
		return account.notChecked(why, fix), errNoIdentityPod
	}

	var live struct {
		Items []struct {
			Metadata objectMeta `json:"metadata"`
		} `json:"items"`
	}
	if err := k.getJSON(ctx, &live, "serviceaccounts", "--field-selector", "metadata.name="+account.name); err != nil {
		return notChecked(err.Error(), "check that the namespace exists and that your kubeconfig user can read it")
	}
	if len(live.Items) == 0 && account.object == nil {
		return notChecked("the ServiceAccount does not exist yet", "run doctor after the install")
	}
	if len(live.Items) > 0 && account.annotation != "" && live.Items[0].Metadata.Annotations[account.annotation] != account.role {
		return notChecked("the installed ServiceAccount names "+firstNonEmpty(live.Items[0].Metadata.Annotations[account.annotation], "no role")+", and the upgrade changes it",
			"run doctor after the upgrade")
	}

	manifest, err := identityProbeManifest(k.release, account, values, len(live.Items) > 0)
	if err != nil {
		return notChecked(err.Error(), "")
	}
	objects := map[string]map[string]any{}
	if account.object != nil {
		objects["serviceaccount/"+account.name] = account.object
	}
	remove, err := createHookObjects(ctx, k, objects)
	defer remove()
	if err != nil {
		return notChecked(err.Error(), "check that your kubeconfig user can create ServiceAccounts in namespace "+k.namespace)
	}
	box, err := startPod(ctx, k, manifest)
	if err != nil {
		result := account.notChecked(err.Error(), "kubectl --namespace "+k.namespace+" get events shows why")
		if errors.Is(err, ErrImagePull) {
			result.status = statusFail
		}
		return result, err
	}
	defer box.stop(ctx)
	started()
	waitPolicies(ctx, k, values, false)

	results := checkIdentityIn(ctx, box)
	if results[0].check == identityCheck && results[0].status == statusWarn {
		if again := checkIdentityIn(ctx, box); again[0].check == identityCheck {
			results = again
		}
	}
	if results[0].check != identityCheck {
		if isUnsupportedIdentityCheck(results) {
			return account.notChecked(olderIdentityImageDetail, ""), nil
		}
		return account.notChecked(results[0].detail, results[0].fix), nil
	}
	result := results[0]
	checked := account.notChecked(result.detail, result.fix)
	checked.status = result.status
	return checked, nil
}

// checkIdentityIn signs in to the cloud from the Pod box. It gives a warning
// when the cloud does not answer within the time limit of the image, and a
// failure when the cloud refuses the identity.
func checkIdentityIn(ctx context.Context, box *toolbox) []checkResult {
	out, err := box.output(ctx, "/usr/local/bin/k8s-preflight", "-phase", "health", "-format", "json", "-checks", "identity")
	return preflightResults(out, err)
}

// isUnsupportedIdentityCheck reports whether k8s-preflight rejected -checks
// identity because the schema-runner image predates the identity check.
func isUnsupportedIdentityCheck(results []checkResult) bool {
	if len(results) == 0 {
		return false
	}
	r := results[0]
	if r.check == "config" && strings.Contains(strings.ToLower(r.detail), "identity") {
		return true
	}
	return r.check == "k8s-preflight" && strings.Contains(r.detail, "flag provided but not defined: -checks")
}

// cloudAccounts lists the ServiceAccounts of the rendered chart that have a
// cloud identity and that a workload uses.
func cloudAccounts(manifest, namespace string) ([]cloudAccount, error) {
	objects, configs := map[string]map[string]any{}, map[string]map[string]any{}
	var accounts []cloudAccount
	var templates []cloudAccount
	documents, err := decodeManifest[yaml.Node](manifest)
	if err != nil {
		return nil, err
	}
	for i := range documents {
		document := &documents[i]
		var object map[string]any
		var parsed struct {
			Kind     string `yaml:"kind"`
			Metadata struct {
				Name      string `yaml:"name"`
				Namespace string `yaml:"namespace"`
			} `yaml:"metadata"`
			Spec struct {
				Template    renderedTemplate `yaml:"template"`
				JobTemplate struct {
					Spec struct {
						Template renderedTemplate `yaml:"template"`
					} `yaml:"spec"`
				} `yaml:"jobTemplate"`
			} `yaml:"spec"`
		}
		if document.Decode(&object) != nil || object == nil {
			continue
		}
		in := firstNonEmpty(stringAt(object, "metadata", "namespace"), namespace)
		switch stringAt(object, "kind") {
		case "ServiceAccount":
			objects[in+"/"+stringAt(object, "metadata", "name")] = object
		case "ConfigMap":
			configs[in+"/"+stringAt(object, "metadata", "name")], _ = object["data"].(map[string]any)
		case "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob":
			if err := document.Decode(&parsed); err != nil {
				return nil, fmt.Errorf("decode %s %s of the chart: %w", parsed.Kind, parsed.Metadata.Name, err)
			}
			template := parsed.Spec.Template
			if parsed.Kind == "CronJob" {
				template = parsed.Spec.JobTemplate.Spec.Template
			}
			if account, _ := template.Spec["serviceAccountName"].(string); account != "" {
				templates = append(templates, cloudAccount{namespace: in, name: account, template: template.podTemplate()})
			}
		}
	}

	seen := map[string]bool{}
	for _, account := range templates {
		key := account.namespace + "/" + account.name
		if seen[key] {
			continue
		}
		account.object, account.configs = objects[key], configs
		metadata, _ := account.object["metadata"].(map[string]any)
		annotations, _ := metadata["annotations"].(map[string]any)
		for _, annotation := range sortedKeys(identityAnnotations) {
			if role, _ := annotations[annotation].(string); role != "" {
				account.cloud, account.annotation, account.role = identityAnnotations[annotation], annotation, role
				break
			}
		}
		if account.cloud == "" && account.template.Metadata.Labels[podIdentityLabel] == "true" {
			account.cloud = "aws"
		}
		if account.cloud == "" {
			continue
		}
		seen[key] = true
		accounts = append(accounts, account)
	}
	slices.SortFunc(accounts, func(a, b cloudAccount) int { return strings.Compare(a.namespace+"/"+a.name, b.namespace+"/"+b.name) })
	return accounts, nil
}

type renderedTemplate struct {
	Metadata struct {
		Labels      map[string]string `yaml:"labels"`
		Annotations map[string]string `yaml:"annotations"`
	} `yaml:"metadata"`
	Spec map[string]any `yaml:"spec"`
}

func (t renderedTemplate) podTemplate() podTemplate {
	var template podTemplate
	template.Metadata.Labels, template.Metadata.Annotations, template.Spec = t.Metadata.Labels, t.Metadata.Annotations, t.Spec
	return template
}

func stringAt(object map[string]any, keys ...string) string {
	for _, key := range keys[:len(keys)-1] {
		object, _ = object[key].(map[string]any)
	}
	value, _ := object[keys[len(keys)-1]].(string)
	return value
}

// egressEnv returns the outbound proxy and the folder of the private CAs of the
// workload, from where the workload has them: its env or its ConfigMap. When the
// ServiceAccount is live, the Pod refers to the ConfigMap and does not get its
// planned values, because it runs under the network policies of the installed
// release. The clouds sign in with HTTPS. HTTP_PROXY is not among them, because it
// would send a call to the agent of EKS Pod Identity on the node to the proxy.
func (a cloudAccount) egressEnv(installed bool) []any {
	var env []any
	containers, _ := a.template.Spec["containers"].([]any)
	for _, key := range []string{"HTTPS_PROXY", "NO_PROXY", "SSL_CERT_DIR"} {
		for _, container := range containers {
			if entry := a.containerEnv(container, key, installed); entry != nil {
				env = append(env, entry)
				break
			}
		}
	}
	return env
}

func (a cloudAccount) containerEnv(container any, key string, installed bool) map[string]any {
	fields, _ := container.(map[string]any)
	entries, _ := fields["env"].([]any)
	for _, item := range entries {
		if entry, _ := item.(map[string]any); entry["name"] == key {
			return entry
		}
	}
	sources, _ := fields["envFrom"].([]any)
	for _, item := range sources {
		source, _ := item.(map[string]any)
		config := stringAt(source, "configMapRef", "name")
		switch value, found := a.configs[a.namespace+"/"+config][key]; {
		case config == "":
		case installed:
			return map[string]any{"name": key, "valueFrom": map[string]any{"configMapKeyRef": map[string]any{"name": config, "key": key, "optional": true}}}
		case found:
			return map[string]any{"name": key, "value": value}
		}
	}
	return nil
}

// trustVolume returns the volume with the private CAs of the workload and its
// mount, or nothing. Its sources are optional: before the first install, the
// ConfigMap of the chart does not exist.
func (a cloudAccount) trustVolume() (volumes, mounts []any) {
	const trust = "trust"
	rendered, _ := a.template.Spec["volumes"].([]any)
	for _, item := range rendered {
		volume, _ := item.(map[string]any)
		projected, _ := volume["projected"].(map[string]any)
		planned, _ := projected["sources"].([]any)
		if volume["name"] != trust || len(planned) == 0 {
			continue
		}
		var sources []any
		for _, item := range planned {
			source := map[string]any{}
			kinds, _ := item.(map[string]any)
			for kind, fields := range kinds {
				from := map[string]any{"optional": true}
				rendered, _ := fields.(map[string]any)
				maps.Copy(from, rendered)
				source[kind] = from
			}
			sources = append(sources, source)
		}
		volumes = []any{map[string]any{"name": trust, "projected": map[string]any{"sources": sources}}}
	}
	if volumes == nil {
		return nil, nil
	}

	containers, _ := a.template.Spec["containers"].([]any)
	for _, container := range containers {
		fields, _ := container.(map[string]any)
		rendered, _ := fields["volumeMounts"].([]any)
		for _, item := range rendered {
			if mount, _ := item.(map[string]any); mount["name"] == trust {
				return volumes, []any{mount}
			}
		}
	}
	return nil, nil
}

// identityProbeManifest is a Pod with the ServiceAccount, the network labels, the
// outbound proxy, the private CAs and the scheduling of a workload of the account,
// and nothing else of it. The component stays toolbox, so that no Service sends requests to the Pod.
func identityProbeManifest(release string, account cloudAccount, values *chartValues, installed bool) (map[string]any, error) {
	if values.facts.SchemaRunnerImage == "" {
		return nil, fmt.Errorf("%w: the chart names no schema-runner image", ErrReleaseMissing)
	}
	suffix := make([]byte, 3)
	if _, err := rand.Read(suffix); err != nil {
		return nil, fmt.Errorf("name the identity probe Pod: %w", err)
	}
	labels := map[string]string{}
	for key, value := range account.template.Metadata.Labels {
		labels[key] = value
	}
	labels["app.kubernetes.io/component"] = "toolbox"
	if labels["app.kubernetes.io/name"] == "nullify" && labels["nullify.io/job-class"] == "" {
		labels["nullify.io/workload"] = "true"
	}

	env := []any{map[string]any{"name": "PREFLIGHT_CLOUD", "value": account.cloud}}
	if region := values.facts.Blob.Region; account.cloud == "aws" && region != "" {
		env = append(env, map[string]any{"name": "AWS_REGION", "value": region})
	}
	env = append(env, account.egressEnv(installed)...)
	spec := map[string]any{
		"serviceAccountName":            account.name,
		"automountServiceAccountToken":  false,
		"restartPolicy":                 "Never",
		"activeDeadlineSeconds":         checkPodDeadline,
		"enableServiceLinks":            false,
		"terminationGracePeriodSeconds": 1,
		"containers": []any{map[string]any{
			"name":            "toolbox",
			"image":           values.facts.SchemaRunnerImage,
			"imagePullPolicy": firstNonEmpty(values.facts.SchemaRunnerPullPolicy, "IfNotPresent"),
			"command":         []any{"sleep", "600"},
			"env":             env,
			"securityContext": map[string]any{
				"allowPrivilegeEscalation": false,
				"readOnlyRootFilesystem":   true,
				"capabilities":             map[string]any{"drop": []any{"ALL"}},
			},
			"resources": map[string]any{
				"requests": map[string]any{"cpu": "10m", "memory": "32Mi"},
				"limits":   map[string]any{"memory": "128Mi"},
			},
		}},
	}
	if volumes, mounts := account.trustVolume(); volumes != nil {
		spec["volumes"] = volumes
		spec["containers"].([]any)[0].(map[string]any)["volumeMounts"] = mounts
	}
	for _, key := range []string{"securityContext", "imagePullSecrets", "nodeSelector", "tolerations", "affinity", "priorityClassName"} {
		if value, ok := account.template.Spec[key]; ok {
			spec[key] = value
		}
	}
	return map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{
		"name":   name(release, "identity-"+hex.EncodeToString(suffix)),
		"labels": labels,
	}, "spec": spec}, nil
}
