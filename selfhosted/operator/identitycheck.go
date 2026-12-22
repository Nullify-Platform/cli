package operator

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

const terraformUpgradeDocs = "https://docs.nullify.ai/self-hosted/operations#apply-the-terraform-module-of-the-release-first"

const (
	identityCheck            = "cloud identity"
	olderIdentityImageDetail = "the schema-runner image of this release is older than the check"
)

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
	unsupportedImage := false
	for _, account := range accounts {
		if unsupportedImage {
			role := firstNonEmpty(account.role, "its EKS Pod Identity association")
			r.add(checkResult{
				check:  identityCheck + " " + account.name,
				status: statusNotChecked,
				detail: role + ": " + olderIdentityImageDetail,
			})
			continue
		}
		result, unsupported := checkCloudAccount(ctx, k.in(account.namespace), values, account)
		r.add(result)
		if unsupported {
			unsupportedImage = true
		}
	}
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
		r.add(sandboxGroupResult(ctx, k, groups, check))
		return
	}
	if used == "" {
		module = firstNonEmpty(needed.Module, cloudModule(values))
	}
	released := values.facts.TerraformModules[module]
	fix := fmt.Sprintf("nullify selfhosted release download %s unpacks the modules of the release. Copy your variables, backend and state files to its %s module, then run there: "+
		"terraform init; terraform plan -out=upgrade.tfplan (read the plan); terraform apply upgrade.tfplan; terraform output -raw values_overlay > values-infra.yaml. "+
		"Then run this command again with -f values-infra.yaml and your other values files. See "+terraformUpgradeDocs, firstNonEmpty(values.facts.Version, "<version>"), module)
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

// cloudModule names the Terraform module of the cloud whose identity the
// values use.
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
	return ""
}

// checkInstalledIdentities is checkCloudIdentities for the installed release.
func checkInstalledIdentities(ctx context.Context, k *kube, values *chartValues, r *report) {
	manifest, err := k.helm(ctx, "get", "manifest", k.release)
	if err != nil {
		r.fail(identityCheck, "read the manifest of the release: "+err.Error())
		return
	}
	installed := *values
	installed.manifest = string(manifest)
	checkCloudIdentities(ctx, k, &installed, r)
}

func checkCloudAccount(ctx context.Context, k *kube, values *chartValues, account cloudAccount) (checkResult, bool) {
	check := identityCheck + " " + account.name
	role := firstNonEmpty(account.role, "its EKS Pod Identity association")
	notChecked := func(why, fix string) checkResult {
		return checkResult{check: check, status: statusNotChecked, detail: role + ": " + why, fix: fix}
	}

	var live struct {
		Items []struct {
			Metadata objectMeta `json:"metadata"`
		} `json:"items"`
	}
	if err := k.getJSON(ctx, &live, "serviceaccounts", "--field-selector", "metadata.name="+account.name); err != nil {
		return notChecked(err.Error(), "check that the namespace exists and that your kubeconfig user can read it"), false
	}
	if len(live.Items) == 0 && account.object == nil {
		return notChecked("the ServiceAccount does not exist yet", "run doctor after the install"), false
	}
	if len(live.Items) > 0 && account.annotation != "" && live.Items[0].Metadata.Annotations[account.annotation] != account.role {
		return notChecked("the installed ServiceAccount names "+firstNonEmpty(live.Items[0].Metadata.Annotations[account.annotation], "no role")+", and the upgrade changes it",
			"run doctor after the upgrade"), false
	}

	manifest, err := identityProbeManifest(k.release, account, values)
	if err != nil {
		return notChecked(err.Error(), ""), false
	}
	objects := map[string]map[string]any{}
	if account.object != nil {
		objects["serviceaccount/"+account.name] = account.object
	}
	remove, err := createHookObjects(ctx, k, objects)
	defer remove()
	if err != nil {
		return notChecked(err.Error(), "check that your kubeconfig user can create ServiceAccounts in namespace "+k.namespace), false
	}
	box, err := startPod(ctx, k, manifest)
	if err != nil {
		return notChecked(err.Error(), "kubectl --namespace "+k.namespace+" get events shows why"), false
	}
	defer box.stop(ctx)

	out, err := box.output(ctx, "/usr/local/bin/k8s-preflight", "-phase", "health", "-format", "json", "-checks", "identity")
	results := preflightResults(out, err)
	if results[0].check != identityCheck {
		if isUnsupportedIdentityCheck(results) {
			return notChecked(olderIdentityImageDetail, ""), true
		}
		return notChecked(results[0].detail, results[0].fix), false
	}
	result := results[0]
	result.check, result.detail = check, role+": "+result.detail
	return result, false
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
	objects := map[string]map[string]any{}
	var accounts []cloudAccount
	var templates []cloudAccount
	decoder := yaml.NewDecoder(strings.NewReader(manifest))
	for {
		var document yaml.Node
		err := decoder.Decode(&document)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("decode the manifest of the chart: %w", err)
		}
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
		account.object = objects[key]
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

// identityProbeManifest is a Pod with the ServiceAccount, the network labels and the
// scheduling of a workload of the account, and nothing else of it.
func identityProbeManifest(release string, account cloudAccount, values *chartValues) (map[string]any, error) {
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
	spec := map[string]any{
		"serviceAccountName":            account.name,
		"automountServiceAccountToken":  false,
		"restartPolicy":                 "Never",
		"activeDeadlineSeconds":         600,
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
