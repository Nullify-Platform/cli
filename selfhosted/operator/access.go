package operator

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

// accessLevels are the work that access rights lists rights for. Each level
// includes the rights of the levels before it.
var accessLevels = []string{"health", "doctor", "upgrade"}

// accessScope says where a rule applies.
type accessScope int

const (
	// scopeRelease is the release namespace and the Job namespaces.
	scopeRelease accessScope = iota
	// scopeCluster is the objects without a namespace, and those of every namespace.
	scopeCluster
	// scopeSystem is the namespace kube-system.
	scopeSystem
	// scopeDefault is the namespace default.
	scopeDefault
)

// rbacRule is a rule of a Role or a ClusterRole.
type rbacRule struct {
	APIGroups       []string `yaml:"apiGroups,omitempty" json:"apiGroups,omitempty"`
	Resources       []string `yaml:"resources,omitempty" json:"resources,omitempty"`
	ResourceNames   []string `yaml:"resourceNames,omitempty" json:"resourceNames,omitempty"`
	NonResourceURLs []string `yaml:"nonResourceURLs,omitempty" json:"nonResourceURLs,omitempty"`
	Verbs           []string `yaml:"verbs" json:"verbs"`
}

// accessRule is a right that the commands of a level use.
type accessRule struct {
	level string
	scope accessScope
	group string
	// resources of the group, a subresource as pods/exec.
	resources []string
	verbs     []string
	why       string
}

var (
	readVerbs   = []string{"get", "list", "watch"}
	createVerbs = []string{"create", "patch", "delete"}
)

// accessRules are the rights that health and doctor use. A check whose right is
// missing is NOT CHECKED when the object is outside the namespaces of the
// release. Get on nodes/proxy, which the use of the volumes can also be read
// with, is left out: it reaches every Pod of a node.
var accessRules = []accessRule{
	{"health", scopeRelease, "", []string{"pods", "pods/log", "services", "endpoints", "configmaps", "events", "persistentvolumeclaims", "serviceaccounts", "resourcequotas"}, readVerbs, "the workloads and their logs"},
	{"health", scopeRelease, "", []string{"secrets"}, readVerbs, "Helm keeps the release in Secrets, and the checks read the names, the keys and the end dates of the others"},
	{"health", scopeRelease, "apps", []string{"deployments", "statefulsets", "daemonsets", "replicasets"}, readVerbs, "the state of each rollout"},
	{"health", scopeRelease, "batch", []string{"jobs", "cronjobs"}, readVerbs, "the migrations, the scans and the scheduled work"},
	{"health", scopeRelease, "networking.k8s.io", []string{"ingresses", "networkpolicies"}, readVerbs, "the public address and its certificate"},
	{"health", scopeRelease, "coordination.k8s.io", []string{"leases"}, readVerbs, "the lock of a running change"},
	{"health", scopeRelease, "postgresql.cnpg.io", []string{"clusters", "backups", "scheduledbackups"}, readVerbs, "a database that CloudNativePG runs"},
	{"health", scopeRelease, "barmancloud.cnpg.io", []string{"objectstores"}, readVerbs, "the archive of a database that CloudNativePG runs"},
	{"health", scopeRelease, "", []string{"pods"}, createVerbs, "a short-lived Pod tests the dependencies from inside the cluster; --no-pods needs none"},
	{"health", scopeRelease, "", []string{"pods/exec", "pods/portforward"}, []string{"create"}, "the questions to that Pod, to the API and to the volumes"},
	{"health", scopeCluster, "", []string{"namespaces"}, []string{"get"}, "the id and the Pod Security level of the namespaces"},
	{"health", scopeCluster, "", []string{"nodes"}, []string{"get", "list"}, "the nodes that can run the workloads"},
	{"health", scopeCluster, "admissionregistration.k8s.io", []string{"validatingadmissionpolicies", "validatingadmissionpolicybindings"}, []string{"get", "list"}, "the limits on the service accounts of the release"},

	{"doctor", scopeRelease, "", []string{"serviceaccounts"}, createVerbs, "a Pod tests the identity and the database of a release before its install"},
	{"doctor", scopeRelease, "networking.k8s.io", []string{"networkpolicies"}, createVerbs, "the same Pod runs with the network rules of the release"},
	{"doctor", scopeRelease, "batch", []string{"jobs"}, createVerbs, "a Job of the release checks the licence with the trusted keys"},
	{"doctor", scopeCluster, "", []string{"pods", "services"}, []string{"get", "list"}, "the network plugin, the free capacity, and addresses that are in use"},
	{"doctor", scopeCluster, "apps", []string{"deployments"}, []string{"get", "list"}, "a node autoscaler"},
	{"doctor", scopeCluster, "storage.k8s.io", []string{"storageclasses", "csidrivers"}, []string{"get", "list"}, "the volumes that the cluster can make"},
	{"doctor", scopeCluster, "node.k8s.io", []string{"runtimeclasses"}, []string{"get", "list"}, "the sandbox runtime"},
	{"doctor", scopeCluster, "networking.k8s.io", []string{"ingressclasses"}, []string{"get", "list"}, "the ingress controller"},
	{"doctor", scopeCluster, "cert-manager.io", []string{"clusterissuers"}, []string{"get", "list"}, "the issuer of the certificates"},
	{"doctor", scopeCluster, "scheduling.k8s.io", []string{"priorityclasses"}, []string{"get", "list"}, "names that another release uses"},
	{"doctor", scopeCluster, "rbac.authorization.k8s.io", []string{"clusterroles", "clusterrolebindings"}, []string{"get", "list"}, "names that another release uses"},
	{"doctor", scopeCluster, "apiextensions.k8s.io", []string{"customresourcedefinitions"}, []string{"get", "list"}, "the operators that the cluster runs"},
	{"doctor", scopeSystem, "apps", []string{"daemonsets"}, []string{"get", "list"}, "the settings of the Amazon VPC CNI"},
	{"doctor", scopeSystem, "", []string{"configmaps"}, []string{"get", "list"}, "the settings of the Amazon VPC CNI and of the cluster autoscaler"},
	{"doctor", scopeDefault, "", []string{"services"}, []string{"get", "list"}, "the address of the Kubernetes API"},
	{"doctor", scopeDefault, "discovery.k8s.io", []string{"endpointslices"}, []string{"get", "list"}, "the addresses of the Kubernetes API"},

	{"upgrade", scopeRelease, "*", []string{"*"}, []string{"*"}, "Helm makes and changes every object of the release, also its Roles"},
}

// writeClusterVerbs are what Helm does with an object of the cluster.
var writeClusterVerbs = []string{"get", "list", "watch", "create", "update", "patch", "delete"}

// levelRules returns the rules of a level, with those of the levels before it.
func levelRules(level string) []accessRule {
	included := accessLevels[:slices.Index(accessLevels, level)+1]
	var rules []accessRule
	for _, rule := range accessRules {
		if slices.Contains(included, rule.level) {
			rules = append(rules, rule)
		}
	}
	return rules
}

// clusterWriteRules returns a rule for each kind of object without a namespace in
// manifest, which an install and an upgrade write.
func clusterWriteRules(manifest string) ([]accessRule, error) {
	objects, err := clusterObjects(manifest)
	if err != nil {
		return nil, err
	}
	var rules []accessRule
	seen := map[string]bool{}
	for _, object := range objects {
		if seen[object.resource()] {
			continue
		}
		seen[object.resource()] = true
		group, _, grouped := strings.Cut(object.APIVersion, "/")
		if !grouped {
			group = ""
		}
		rules = append(rules, accessRule{"upgrade", scopeCluster, group, []string{object.plural()}, writeClusterVerbs, "the release has objects of the kind " + object.Kind})
	}
	return rules, nil
}

// plural is the name of the kind in a rule of a ClusterRole.
func (o clusterObject) plural() string {
	kind := strings.ToLower(o.Kind)
	switch {
	case strings.HasSuffix(kind, "s"):
		return kind + "es"
	case strings.HasSuffix(kind, "y"):
		return strings.TrimSuffix(kind, "y") + "ies"
	}
	return kind + "s"
}

// grantedRules returns the rules of the ClusterRoles in manifest. Kubernetes
// lets an account write a ClusterRole only when the account has its rights.
func grantedRules(manifest string) ([]rbacRule, error) {
	documents, err := decodeManifest[struct {
		Kind  string     `yaml:"kind"`
		Rules []rbacRule `yaml:"rules"`
	}](manifest)
	if err != nil {
		return nil, err
	}
	var rules []rbacRule
	for _, document := range documents {
		if document.Kind == "ClusterRole" {
			rules = append(rules, document.Rules...)
		}
	}
	return rules, nil
}

// accessPlan is the rights of a level for one install.
type accessPlan struct {
	level string
	// role is the name of the printed roles.
	role string
	// namespaces are the namespaces of the release.
	namespaces []string
	rules      []accessRule
	// granted are the rules of the ClusterRoles that an upgrade writes.
	granted []rbacRule
	// account is the ServiceAccount that gets the rights, as namespace and name.
	account [2]string
}

// scopeNamespaces returns the namespaces of a scope, nil for the cluster.
func (p accessPlan) scopeNamespaces(scope accessScope) []string {
	switch scope {
	case scopeSystem:
		return []string{"kube-system"}
	case scopeDefault:
		return []string{"default"}
	case scopeCluster:
		return nil
	}
	return p.namespaces
}

// accessObject is a printed RBAC object, with a comment for each rule.
type accessObject struct {
	APIVersion string         `yaml:"apiVersion" json:"apiVersion"`
	Kind       string         `yaml:"kind" json:"kind"`
	Metadata   accessMetadata `yaml:"metadata" json:"metadata"`
	Rules      []rbacRule     `yaml:"rules,omitempty" json:"rules,omitempty"`
	RoleRef    *accessRef     `yaml:"roleRef,omitempty" json:"roleRef,omitempty"`
	Subjects   []accessRef    `yaml:"subjects,omitempty" json:"subjects,omitempty"`

	comments []string
}

type accessMetadata struct {
	Name      string `yaml:"name" json:"name"`
	Namespace string `yaml:"namespace,omitempty" json:"namespace,omitempty"`
}

type accessRef struct {
	APIGroup  string `yaml:"apiGroup,omitempty" json:"apiGroup,omitempty"`
	Kind      string `yaml:"kind" json:"kind"`
	Name      string `yaml:"name" json:"name"`
	Namespace string `yaml:"namespace,omitempty" json:"namespace,omitempty"`
}

const (
	rbacGroup   = "rbac.authorization.k8s.io"
	rbacVersion = rbacGroup + "/v1"
)

// objects returns a Role for each namespace and a ClusterRole, with their
// bindings when the plan has a ServiceAccount.
func (p accessPlan) objects() []accessObject {
	var objects []accessObject
	add := func(kind, namespace string, scope accessScope, granted []rbacRule) {
		object := accessObject{APIVersion: rbacVersion, Kind: kind, Metadata: accessMetadata{Name: p.role, Namespace: namespace}}
		for _, rule := range p.rules {
			if rule.scope == scope {
				object.Rules = append(object.Rules, rbacRule{APIGroups: []string{rule.group}, Resources: rule.resources, Verbs: rule.verbs})
				object.comments = append(object.comments, strings.Join(rule.resources, ", ")+": "+rule.why)
			}
		}
		if len(object.Rules) == 0 {
			return
		}
		if len(granted) > 0 {
			object.Rules = append(object.Rules, granted...)
			object.comments = append(object.comments, "the last rules are those of the ClusterRoles of the release: Kubernetes lets an account write only rights that it has")
		}
		objects = append(objects, object)
		if p.account[1] == "" {
			return
		}
		objects = append(objects, accessObject{APIVersion: rbacVersion, Kind: kind + "Binding", Metadata: object.Metadata,
			RoleRef:  &accessRef{APIGroup: rbacGroup, Kind: kind, Name: p.role},
			Subjects: []accessRef{{Kind: "ServiceAccount", Name: p.account[1], Namespace: p.account[0]}}})
	}
	for _, scope := range []accessScope{scopeRelease, scopeSystem, scopeDefault} {
		for _, namespace := range p.scopeNamespaces(scope) {
			add("Role", namespace, scope, nil)
		}
	}
	add("ClusterRole", "", scopeCluster, p.granted)
	return objects
}

// print writes the objects as YAML for kubectl apply.
func (p accessPlan) print(w io.Writer) error {
	for i, object := range p.objects() {
		if i > 0 {
			_, _ = fmt.Fprintln(w, "---")
		}
		for _, comment := range object.comments {
			_, _ = fmt.Fprintln(w, "# "+comment)
		}
		raw, err := yaml.Marshal(object)
		if err != nil {
			return fmt.Errorf("encode the %s: %w", object.Kind, err)
		}
		if _, err := w.Write(raw); err != nil {
			return err
		}
	}
	return nil
}

// check asks the cluster for each rule, one row for each resource and place.
func (p accessPlan) check(ctx context.Context, k *kube, r *report) {
	for _, rule := range p.rules {
		namespaces := p.scopeNamespaces(rule.scope)
		if namespaces == nil {
			namespaces = []string{""}
		}
		for _, namespace := range namespaces {
			for _, resource := range rule.resources {
				r.add(p.checkRight(ctx, k, rule, resource, namespace))
			}
		}
	}
}

func (p accessPlan) checkRight(ctx context.Context, k *kube, rule accessRule, resource, namespace string) checkResult {
	place := "the cluster"
	if namespace != "" {
		place = "namespace " + namespace
	}
	result := checkResult{check: resource + " in " + place, status: statusPass, detail: strings.Join(rule.verbs, ", ")}
	var refused []string
	for _, verb := range rule.verbs {
		allowed, err := k.canI(ctx, p.account, verb, resource, rule.group, namespace)
		if err != nil {
			return checkResult{check: result.check, status: statusNotChecked, detail: err.Error(), fix: "correct the cause and run the command again"}
		}
		if !allowed {
			refused = append(refused, verb)
		}
	}
	if len(refused) > 0 {
		result.status, result.detail = statusFail, "may not "+strings.Join(refused, ", ")+": "+rule.why
		result.fix = "nullify selfhosted access rights --for " + p.level + " prints a role with this right"
	}
	return result
}

// canI asks the cluster whether the account, or the kubeconfig user when it is
// empty, may use verb on the resource. An empty namespace is every namespace.
func (k *kube) canI(ctx context.Context, account [2]string, verb, resource, group, namespace string) (bool, error) {
	resource, subresource, _ := strings.Cut(resource, "/")
	if group != "" && group != "*" {
		resource += "." + group
	}
	args := []string{"auth", "can-i", verb, resource}
	if subresource != "" {
		args = append(args, "--subresource="+subresource)
	}
	if namespace == "" {
		args = append(args, "--all-namespaces")
	} else {
		args = append(args, "--namespace", namespace)
	}
	if account[1] != "" {
		args = append(args, "--as", "system:serviceaccount:"+account[0]+":"+account[1])
	}
	out, err := k.kubectl(ctx, args...)
	if err != nil && strings.HasPrefix(string(out), "no") {
		return false, nil
	}
	return err == nil, err
}

const clusterRightsCheck = "cluster rights"

// checkClusterRights checks before an install or an upgrade that the account may
// write the objects without a namespace of the planned release. Helm would
// otherwise stop in the middle of the change.
func checkClusterRights(ctx context.Context, k *kube, values *chartValues, r *report) {
	if values.manifest == "" {
		return
	}
	rules, err := clusterWriteRules(values.manifest + "\n---\n" + values.hooks)
	if err != nil {
		r.fail(clusterRightsCheck, err.Error())
		return
	}
	if len(rules) == 0 {
		return
	}
	var refused []string
	for _, rule := range rules {
		allowed, err := k.canI(ctx, [2]string{}, "create", rule.resources[0], rule.group, "")
		if err != nil {
			r.notChecked(clusterRightsCheck, err.Error(), "kubectl auth can-i create "+rule.resources[0]+" shows the cause")
			return
		}
		if !allowed {
			refused = append(refused, rule.resources[0])
		}
	}
	if len(refused) > 0 {
		r.add(checkResult{check: clusterRightsCheck, status: statusFail, detail: "your account may not create " + strings.Join(refused, ", ") + ", which the release needs",
			fix: "use an account that can write objects of the cluster; nullify selfhosted access rights --for upgrade prints the rights"})
		return
	}
	r.pass(clusterRightsCheck, "your account can write the objects of the cluster that the release has")
}

func accessCommand(s *settings) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "access",
		Short: "The Kubernetes rights that the commands need, and the network allowlist of an organization",
	}
	cmd.AddCommand(accessRightsCommand(s), networkAllowlistCommand(s))
	return cmd
}

func accessRightsCommand(s *settings) *cobra.Command {
	var level, account string
	var check bool
	cmd := &cobra.Command{
		Use:   "rights",
		Short: "Print the Kubernetes roles for health, doctor or an upgrade, or check that you have them",
		Long: "rights prints a Role for each namespace and a ClusterRole that hold the rights of a command, as YAML for\n" +
			"kubectl apply. With --service-account it also prints the bindings, for example for a pipeline or an AI tool. It\n" +
			"changes nothing: review the roles, then apply them with an account that manages the cluster.\n" +
			"health reads the release and its namespaces. doctor also reads the network, the storage and the classes of the\n" +
			"cluster; a check whose cluster right is missing is NOT CHECKED, not a failure. An upgrade writes objects of the\n" +
			"cluster, such as PriorityClasses and admission policies, so its rights hold the kinds of the chart, with the\n" +
			"values of -f files or of the installed release.\n" +
			"With --check it asks the cluster for each right and prints one row for each.",
		Example: "  nullify selfhosted access rights --for doctor --service-account ci/nullify-check\n" +
			"  nullify selfhosted access rights --for upgrade --check",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !slices.Contains(accessLevels, level) {
				return fmt.Errorf("%w: --for %q is not one of %s", ErrInvalidOption, level, strings.Join(accessLevels, ", "))
			}
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			plan, err := s.accessPlan(cmd, k, level)
			if err != nil {
				return err
			}
			if account != "" {
				namespace, name, found := strings.Cut(account, "/")
				if !found || namespace == "" || name == "" {
					return fmt.Errorf("%w: --service-account %q is not <namespace>/<name>", ErrInvalidOption, account)
				}
				plan.account = [2]string{namespace, name}
			}
			if check {
				r := &report{out: k.stdout, table: true}
				defer r.flush()
				plan.check(cmd.Context(), k, r)
				return r.result()
			}
			return emit(cmd, plan.objects(), plan.print)
		},
	}
	f := cmd.Flags()
	f.StringVar(&level, "for", "doctor", "the command that needs the rights: "+strings.Join(accessLevels, ", "))
	f.BoolVar(&check, "check", false, "ask the cluster whether you, or the ServiceAccount, have the rights")
	f.StringVar(&account, "service-account", "", "ServiceAccount that gets the rights, as <namespace>/<name>")
	return cmd
}

// accessPlan returns the rights of a level for the release of k.
func (s *settings) accessPlan(cmd *cobra.Command, k *kube, level string) (accessPlan, error) {
	ctx := cmd.Context()
	plan := accessPlan{level: level, role: k.release + "-" + level, rules: levelRules(level)}
	jobs := jobsNamespaceOf(ctx, k)
	if level == "upgrade" {
		values, err := s.upgradeTarget(cmd, k)
		if err != nil {
			return plan, err
		}
		manifest := values.manifest + "\n---\n" + values.hooks
		writes, err := clusterWriteRules(manifest)
		if err != nil {
			return plan, err
		}
		plan.rules = append(plan.rules, writes...)
		if plan.granted, err = grantedRules(manifest); err != nil {
			return plan, err
		}
		jobs = values.jobsNamespace(k.namespace)
	}
	plan.namespaces = slices.Compact([]string{k.namespace, jobs})
	return plan, nil
}

// upgradeTarget renders the release that an install or an upgrade with the
// values of the settings would make.
func (s *settings) upgradeTarget(cmd *cobra.Command, k *kube) (*chartValues, error) {
	ctx := cmd.Context()
	record, err := k.installRecord(ctx)
	if err != nil {
		return nil, err
	}
	if record == recordNone {
		chart, err := resolveChart(s.chart, s.version)
		if err != nil {
			return nil, err
		}
		return plannedRelease(ctx, k, s.releaseOptions(releaseOptions{}, chart), false)
	}
	chart, cleanup, err := s.installedChart(cmd, k)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	return plannedRelease(ctx, k, s.releaseOptions(releaseOptions{}, chart), record == recordHelm)
}

// NetworkAllowlistJob shows or clears the network allowlist of an organization.
//
//	/api selfhosted network-allowlist show|clear --tenant <id>
//
// The result is a NetworkAllowlist.
var NetworkAllowlistJob = JobContract{Args: []string{"selfhosted", "network-allowlist"}}

// NetworkAllowlist is the result of NetworkAllowlistJob.
type NetworkAllowlist struct {
	TenantID string   `json:"tenantId"`
	CIDRs    []string `json:"cidrs"`
	Cleared  bool     `json:"cleared"`
}

func networkAllowlistCommand(s *settings) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "network-allowlist",
		Short: "Show or clear the network allowlist of an organization, when it keeps everybody out",
	}
	cmd.AddCommand(networkAllowlistActionCommand(s, "show"), networkAllowlistActionCommand(s, "clear"))
	return cmd
}

func networkAllowlistActionCommand(s *settings, action string) *cobra.Command {
	var tenant string
	var apply bool
	cmd := &cobra.Command{
		Use:   action,
		Short: "Show the networks that can open the organization",
		Long:  "show runs a Job of the release that reads the network allowlist of the organization. An empty list admits every\nnetwork.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			run := "show"
			if apply {
				run = "clear"
			}
			var list NetworkAllowlist
			if err := runAPIJob(cmd.Context(), k, NetworkAllowlistJob, []string{run, "--tenant", tenant}, nil, &list); err != nil {
				return err
			}
			return emit(cmd, list, func(w io.Writer) error { return printNetworkAllowlist(w, list, action, apply) })
		},
	}
	cmd.Flags().StringVar(&tenant, "tenant", "", "id of the organization, for example GitHub-1234 (required)")
	_ = cmd.MarkFlagRequired("tenant")
	if action == "clear" {
		cmd.Short = "Remove every network from the allowlist of the organization, so that every network can open it"
		cmd.Long = "clear shows the network allowlist of the organization. With --apply a Job of the release removes every entry, so\n" +
			"people can sign in from every network and correct the list in the web app. The audit log of the organization\n" +
			"records the change."
		cmd.Flags().BoolVar(&apply, "apply", false, "remove the entries (default: show them)")
	}
	return cmd
}

func printNetworkAllowlist(w io.Writer, list NetworkAllowlist, action string, apply bool) error {
	networks := firstNonEmpty(strings.Join(list.CIDRs, ", "), "every network (the list is empty)")
	var out bytes.Buffer
	switch {
	case apply && list.Cleared:
		_, _ = fmt.Fprintf(&out, "The network allowlist of %s is empty now: every network can open the organization.\n", list.TenantID)
	case apply:
		_, _ = fmt.Fprintf(&out, "The network allowlist of %s was empty already.\n", list.TenantID)
	default:
		_, _ = fmt.Fprintf(&out, "%s admits %s\n", list.TenantID, networks)
		if action == "clear" {
			_, _ = fmt.Fprintln(&out, "Preview only: nothing changed. Run the same command with --apply to remove every entry.")
		}
	}
	_, err := out.WriteTo(w)
	return err
}
