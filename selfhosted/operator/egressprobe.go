package operator

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// egressTarget is an address outside the cluster that the release calls.
type egressTarget struct {
	url string
	// source is the value or the licence field that names the address.
	source string
	use    string
	// direct is true for a server that the release reaches without the proxy.
	direct bool
	// tcp is true for a server that gets only a connection and no HTTP request.
	tcp bool
	// optional is true when the release works without the address, or when the
	// real port is not known.
	optional bool
}

// egressProbePodWait is how long the egress probe Pod may take to start.
var egressProbePodWait = 3 * time.Minute

// egressProbePullGrace is how long an image pull may fail before the probe
// reports it: the kubelet tries again, and one failed pull is often short.
var egressProbePullGrace = 30 * time.Second

// policyWait is the time that the network plugin gets to apply the
// NetworkPolicies to a new Pod. Before that, the Pod can reach addresses that
// the policies block, and a connection that is open when they apply can lose
// its answer.
var policyWait = 10 * time.Second

// waitPolicies waits for the NetworkPolicies that apply to a new Pod: those of
// an installed release, and those that the namespace already has. It returns
// the names of the policies of the namespace before the install.
func waitPolicies(ctx context.Context, k *kube, values *chartValues, installed bool) []string {
	if installed {
		if values.Advanced.NetworkPolicy.Enabled {
			_ = sleep(ctx, policyWait)
		}
		return nil
	}

	var list struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if err := k.getJSON(ctx, &list, "networkpolicies"); err == nil && len(list.Items) == 0 {
		return nil
	}
	_ = sleep(ctx, policyWait)

	var names []string
	for _, policy := range list.Items {
		names = append(names, policy.Metadata.Name)
	}
	return names
}

// withNamespacePolicies adds the NetworkPolicies that the namespace had before
// the install to the fix of a failed connection.
func withNamespacePolicies(result checkResult, namespace string, policies []string) checkResult {
	if result.status == statusFail && len(policies) > 0 {
		result.fix = fmt.Sprintf("namespace %s already has the NetworkPolicy %s: make sure that it allows this connection and DNS for the Pods of the release. Else %s",
			namespace, strings.Join(policies, ", "), result.fix)
	}
	return result
}

// outboundDownloadHost serves the downloads of a connected install.
const outboundDownloadHost = "https://downloads.nullify.ai"

// Uses of an outbound address.
const (
	useDistribution  = "registry logins and the release list"
	useSourceControl = "the API of the source control system"
)

// egressTargets lists the addresses outside the cluster that the workloads of the
// release call. An air-gapped install p calls no Nullify service. The OIDC issuer
// has a check of its own (probeIssuer).
func egressTargets(values *chartValues, claims LicenseClaims, p InstallProfile, catalog *Catalog) []egressTarget {
	var targets []egressTarget
	if !p.IsAirgapped() && !values.Advanced.AirGapped {
		targets = nullifyTargets(values, claims, p)
	}
	targets = append(targets, sourceControlTargets(values)...)
	targets = append(targets, aiTargets(values, catalog)...)

	if external := values.PostgreSQL.External; values.UsesExternalPostgres() && external.Host != "" {
		address := net.JoinHostPort(external.Host, firstNonEmpty(string(external.Port), "5432"))
		targets = append(targets, egressTarget{url: address, source: "postgresql.external.host", use: "the database", direct: true, tcp: true})
	}
	if endpoint := values.facts.Blob.Endpoint; values.ObjectStore.Mode == "external" && endpoint != "" {
		targets = append(targets, egressTarget{url: endpoint, source: "objectStore.external", use: "the object store", direct: true})
	}
	if temporal := values.Advanced.Temporal; temporal.Mode == "external" {
		targets = append(targets, egressTarget{url: temporal.External.Address, source: "advanced.temporal.external.address", use: "Temporal", direct: true, tcp: true})
	}
	if email := values.Advanced.Email; email.Mode == "smtp" && email.SMTP.Host != "" {
		targets = append(targets, egressTarget{url: net.JoinHostPort(email.SMTP.Host, string(email.SMTP.Port)), source: "advanced.email.smtp.host", use: "email", direct: true, tcp: true})
	}
	if endpoint := values.Observability.OTLP.Endpoint; values.Observability.Mode == "otlp" && endpoint != "" {
		targets = append(targets, egressTarget{url: endpoint, source: "observability.otlp.endpoint", use: "traces, metrics and logs", tcp: true})
	}
	return targets
}

// nullifyTargets are the Nullify services that a connected install calls.
func nullifyTargets(values *chartValues, claims LicenseClaims, p InstallProfile) []egressTarget {
	var targets []egressTarget
	if endpoints, err := claims.Endpoints(); err == nil {
		targets = append(targets, egressTarget{url: outboundDownloadHost, source: "the vulnerability data", use: outboundDownloads, optional: true},
			egressTarget{url: endpoints.BillingURL, source: "the licence region", use: "licence sync, usage reports and billing"})
		if p.UsesNullifyGateway() && endpoints.GatewayURL != "" {
			targets = append(targets, egressTarget{url: endpoints.GatewayURL, source: "the licence (AI from the Nullify gateway)", use: "AI models through the Nullify AI gateway"})
		}
	}
	if credentials := values.Advanced.Images.PullCredentials; credentials.Enabled {
		distribution := egressTarget{url: credentials.TokenServiceURL, source: tokenServiceValue, use: useDistribution}
		if distribution.url == "" {
			distribution.url, distribution.source = p.DistributionURL, "the licence (the pull credential refresh)"
		}
		if distribution.url != "" {
			targets = append(targets, distribution)
		}
	}
	return targets
}

// sourceControlTargets are the API addresses of the source control systems
// that the values turn on. GitHub.com serves its API at api.github.com. The
// servers of the customer have only a host name in the values, so their port
// can be another one.
func sourceControlTargets(values *chartValues) []egressTarget {
	var targets []egressTarget
	for _, endpoint := range scmEndpoints(values) {
		address := endpoint.baseURL
		if endpoint.option == "github.baseURL" && strings.TrimSuffix(address, "/") == githubCom {
			address = "https://api.github.com"
		}
		targets = append(targets, egressTarget{url: address, source: endpoint.option, use: useSourceControl, optional: endpoint.server})
	}
	scm := values.Advanced.SCM
	if scm.Bitbucket.Enabled {
		targets = append(targets, egressTarget{url: "https://api.bitbucket.org", source: "advanced.scm.bitbucket.enabled", use: useSourceControl})
	}
	return targets
}

// aiTargets are the addresses of the AI providers, each one time.
func aiTargets(values *chartValues, catalog *Catalog) []egressTarget {
	if !values.AI.Enabled {
		return nil
	}
	var targets []egressTarget
	for i, provider := range values.AI.Providers {
		address := providerEndpoint(provider, catalog)
		if address == "" || slices.ContainsFunc(targets, func(t egressTarget) bool { return t.url == address }) {
			continue
		}
		source := fmt.Sprintf("ai.providers[%d]", i)
		if provider.BaseURL != "" {
			source += ".baseURL"
		}
		targets = append(targets, egressTarget{url: address, source: source, use: "AI provider " + provider.Type})
	}
	return targets
}

func (c *setupCheck) egressTargets() []egressTarget {
	return egressTargets(c.values, c.lic.claims, c.s.installProfileFor(c.lic.claims), c.k.catalog())
}

// probeClusterEgress starts a short-lived Pod in the release namespace with
// the labels, scheduling and image pull Secrets of the api Pods of the
// planned release, and tests each target from it (probeTargets). Before the
// install the release has no NetworkPolicies yet, so the rows test the DNS, the
// firewall and the proxy of the cluster; after the install they also test the
// policies.
// The Pod also proves that the nodes pull the images of the release.
func (c *setupCheck) probeClusterEgress(ctx context.Context, r *report) {
	const check = "cluster egress"
	targets := c.egressTargets()
	if len(targets) == 0 {
		return
	}
	template, err := plannedPodTemplate(c.values, name(c.k.release, "api"))
	if err != nil {
		r.warn(check, "no probe Pod: "+err.Error())
		return
	}
	manifest, err := egressProbeManifest(c.k.release, template, c.values)
	if err != nil {
		r.warn(check, "no probe Pod: "+err.Error())
		return
	}
	box, result := startEgressProbe(ctx, c.k, c.values.managedPullRegistry(), manifest)
	if box == nil {
		r.add(result)
		return
	}
	defer box.stop(ctx)
	policies := waitPolicies(ctx, c.k, c.values, c.installed)

	rows, clock := box.probeTargets(ctx, targets, c.values, c.installed)
	for _, row := range rows {
		r.add(withNamespacePolicies(row, c.k.namespace, policies))
	}
	for _, row := range clock {
		r.add(row)
	}
}

// probeTargets tests each target from the Pod, and returns their rows and that of
// the clock of the node. An HTTP server gets a request, and every answer passes.
// The others get a TCP connection.
func (t *toolbox) probeTargets(ctx context.Context, targets []egressTarget, values *chartValues, installed bool) (rows, clock []checkResult) {
	addresses := map[string]egressTarget{}
	var order, requests []string
	for _, target := range targets {
		host, port, err := hostPort(target.url)
		if err != nil {
			rows = append(rows, checkResult{check: "cluster egress", status: statusFail, detail: target.source + ": " + err.Error(), fix: "correct " + target.source})
			continue
		}
		address := net.JoinHostPort(host, port)
		if _, known := addresses[address]; known {
			continue
		}
		addresses[address] = target
		order = append(order, address)
		if !target.tcp {
			requests = append(requests, target.url)
		}
	}
	answers, err := t.askEndpoints(ctx, requests)
	if row, ok := answers[clockCheck]; ok {
		clock = append(clock, row)
	}

	for _, address := range order {
		target := addresses[address]
		var row checkResult
		switch {
		case target.tcp:
			row = t.dialTarget(ctx, target, address, values, installed)
		case err != nil:
			row = notAsked("cluster egress "+hostOf(target.url), address, err)
		default:
			row = answerResult(target, address, answers[address], values, installed)
		}
		if target.optional && row.status == statusFail {
			row.status = statusWarn
		}
		rows = append(rows, row)
	}
	return rows, clock
}

// clockCheck is the row of askEndpoints that compares the clock of the node with
// the servers.
const clockCheck = "clock.skew"

// errNoEndpointCheck means that the image of the Pod cannot send the requests.
var errNoEndpointCheck = errors.New("the image of the release has no check of outbound addresses")

// preflightUnsupported reports output or error text from an older k8s-preflight
// binary that does not recognize a requested flag or check group.
func preflightUnsupported(out []byte, err error) bool {
	text := string(out)
	if err != nil {
		text += "\n" + err.Error()
	}
	return strings.Contains(text, "flag provided but not defined:") ||
		strings.Contains(text, "unknown check") ||
		strings.Contains(text, "unknown checks")
}

// askEndpoints sends a request to each HTTP address from the Pod with
// k8s-preflight: through the proxy and with the CAs that the Pod has from the
// release. It returns a row for each host:port, and clockCheck. The request has
// no path, user name or key. It returns ErrConnectionLost when kubectl could not
// run the check in the Pod: that says nothing about the addresses.
func (t *toolbox) askEndpoints(ctx context.Context, addresses []string) (map[string]checkResult, error) {
	if len(addresses) == 0 {
		return nil, nil
	}
	entries := make([]string, len(addresses))
	for i, address := range addresses {
		host, port, err := hostPort(address)
		if err != nil {
			return nil, err
		}
		scheme, _, _ := strings.Cut(address, "://")
		entries[i] = net.JoinHostPort(host, port) + "=" + scheme + "://" + net.JoinHostPort(host, port)
	}

	for attempt := 1; ; attempt++ {
		out, err := t.output(ctx, "/usr/local/bin/k8s-preflight", "-phase", "health", "-format", "json", "-checks", "endpoints", "-endpoints", strings.Join(entries, ","))
		if preflightUnsupported(out, err) {
			detail := strings.TrimSpace(lastLines(out, 1))
			if detail == "" && err != nil {
				detail = err.Error()
			}
			return nil, fmt.Errorf("%w: %s", errNoEndpointCheck, detail)
		}
		results := preflightResults(out, err)
		failed := slices.ContainsFunc(results, func(result checkResult) bool { return result.status == statusFail })
		if failed && attempt < dialAttempts && sleep(ctx, dialRetryWait) == nil {
			continue
		}

		rows := map[string]checkResult{}
		for _, result := range results {
			rows[strings.TrimPrefix(result.check, "endpoint.")] = result
		}
		if _, answered := rows[clockCheck]; answered {
			return rows, nil
		}
		if refused, ok := rows["config"]; ok {
			return nil, fmt.Errorf("%w: %s", errNoEndpointCheck, refused.detail)
		}
		return nil, fmt.Errorf("%w: %s", ErrConnectionLost, results[len(results)-1].detail)
	}
}

// notAsked is the row of an address that askEndpoints could not test.
func notAsked(check, address string, err error) checkResult {
	if errors.Is(err, errNoEndpointCheck) {
		return checkResult{check: check, status: statusNotChecked, detail: address + " is not tested: " + err.Error(), fix: upgradeForFacts}
	}
	return dialNotTested(check, address, err)
}

// answerResult is the row of a target that got a request.
func answerResult(target egressTarget, address string, answer checkResult, values *chartValues, installed bool) checkResult {
	host := hostOf(target.url)
	result := checkResult{check: "cluster egress " + host, status: answer.status}
	if answer.status != statusFail {
		result.detail = "a Pod of the release reaches " + address + beforePolicies(installed)
		return result
	}

	result.detail = fmt.Sprintf("a Pod of the release cannot reach %s, which %s names: %s%s", address, target.source, answer.detail, beforePolicies(installed))
	result.fix = answer.fix
	if installed && values.Advanced.NetworkPolicy.Enabled {
		result.fix += ". When " + host + " or the proxy has a private address, list it in advanced.networkPolicy.allowedEgressCIDRs"
	}
	return result
}

// beforePolicies says what a probe before the install does not test.
func beforePolicies(installed bool) string {
	if installed {
		return ""
	}
	return " (before the install: the NetworkPolicies of the release do not exist yet)"
}

func (t *toolbox) dialTarget(ctx context.Context, target egressTarget, address string, values *chartValues, installed bool) checkResult {
	host, port, _ := net.SplitHostPort(address)
	out, err := t.dial(ctx, host, port)
	if errors.Is(err, ErrConnectionLost) {
		return dialNotTested("cluster egress "+host, address, err)
	}
	return dialResult(target, address, out, err, values, installed)
}

// plannedPodTemplate returns the Pod template of a Deployment of the
// rendered chart.
func plannedPodTemplate(values *chartValues, deployment string) (podTemplate, error) {
	if values.manifest == "" {
		return podTemplate{}, fmt.Errorf("%w: no rendered chart", ErrReleaseMissing)
	}
	document, err := (&helmPlan{Manifest: values.manifest}).document("Deployment", deployment)
	if err != nil {
		return podTemplate{}, err
	}
	var object map[string]any
	if err := yaml.Unmarshal(document, &object); err != nil {
		return podTemplate{}, fmt.Errorf("decode Deployment %s: %w", deployment, err)
	}
	data, err := json.Marshal(object)
	if err != nil {
		return podTemplate{}, fmt.Errorf("encode Deployment %s: %w", deployment, err)
	}
	var parsed struct {
		Spec struct {
			Template podTemplate `json:"template"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return podTemplate{}, fmt.Errorf("decode Deployment %s: %w", deployment, err)
	}
	return parsed.Spec.Template, nil
}

// egressProbeManifest is the Pod of the egress probe: the labels of the api
// Pods with component toolbox, the image pull Secrets and scheduling of the
// api Pods, and the schema-runner image, which has nc. The NetworkPolicies of
// the release give the toolbox the egress of the api, also to the addresses of
// the Kubernetes API, which can serve the issuer too. The Pod has the outbound
// proxy and the private CAs of the api, mounts nothing else and has no service
// account token. It takes no priority class: the chart makes the class, so before
// the install the cluster does not have it.
func egressProbeManifest(release string, template podTemplate, values *chartValues) (map[string]any, error) {
	api := cloudAccount{template: template}
	if values.manifest != "" {
		var err error
		if api.configs, err = plannedConfig(values, name(release, "config")); err != nil {
			return nil, err
		}
	}
	schemaWait := namedContainer(template.Spec, "initContainers", "wait-for-schema")
	image, pullPolicy, securityContext := schemaWait["image"], schemaWait["imagePullPolicy"], schemaWait["securityContext"]
	if schemaWait == nil {
		if values.facts.SchemaRunnerImage == "" {
			return nil, fmt.Errorf("%w: the chart names no schema-runner image", ErrReleaseMissing)
		}
		image, pullPolicy = values.facts.SchemaRunnerImage, values.facts.SchemaRunnerPullPolicy
		if api := namedContainer(template.Spec, "containers", "api"); api != nil {
			securityContext = api["securityContext"]
		}
	}

	labels := map[string]string{}
	for key, value := range template.Metadata.Labels {
		labels[key] = value
	}
	labels["app.kubernetes.io/component"] = "toolbox"

	suffix := make([]byte, 3)
	if _, err := rand.Read(suffix); err != nil {
		return nil, fmt.Errorf("name the egress probe Pod: %w", err)
	}
	spec := map[string]any{
		"restartPolicy":                 "Never",
		"activeDeadlineSeconds":         600,
		"automountServiceAccountToken":  false,
		"enableServiceLinks":            false,
		"terminationGracePeriodSeconds": 1,
		"containers": []any{map[string]any{
			"name":            "toolbox",
			"image":           image,
			"imagePullPolicy": pullPolicy,
			"command":         []any{"sleep", "600"},
			"securityContext": securityContext,
			"resources": map[string]any{
				"requests": map[string]any{"cpu": "10m", "memory": "32Mi"},
				"limits":   map[string]any{"memory": "128Mi"},
			},
		}},
	}
	env := api.egressEnv(values.manifest == "")
	if entry := api.containerEnv(namedContainer(template.Spec, "containers", "api"), "HTTP_PROXY", values.manifest == ""); entry != nil {
		env = append(env, entry)
	}
	if len(env) > 0 {
		spec["containers"].([]any)[0].(map[string]any)["env"] = env
	}
	metadata := map[string]any{"name": name(release, "egress-probe-"+hex.EncodeToString(suffix)), "labels": labels}
	if volumes, mounts := api.trustVolume(); volumes != nil {
		if bundle := values.Advanced.Trust.CABundle; bundle != "" {
			metadata["annotations"] = map[string]string{plannedCAAnnotation: bundle}
			addPlannedCA(volumes[0])
		}
		spec["volumes"] = volumes
		spec["containers"].([]any)[0].(map[string]any)["volumeMounts"] = mounts
	}
	for _, key := range []string{"securityContext", "imagePullSecrets", "nodeSelector", "tolerations", "affinity"} {
		if value, ok := template.Spec[key]; ok {
			spec[key] = value
		}
	}
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   metadata,
		"spec":       spec,
	}, nil
}

// plannedConfig returns the data of a ConfigMap of the rendered chart in the form
// of cloudAccount.configs.
func plannedConfig(values *chartValues, configMap string) (map[string]map[string]any, error) {
	document, err := (&helmPlan{Manifest: values.manifest}).document("ConfigMap", configMap)
	if err != nil {
		return nil, err
	}
	var object struct {
		Data map[string]any `yaml:"data"`
	}
	if err := yaml.Unmarshal(document, &object); err != nil {
		return nil, fmt.Errorf("decode ConfigMap %s: %w", configMap, err)
	}
	return map[string]map[string]any{"/" + configMap: object.Data}, nil
}

// plannedCAAnnotation holds advanced.trust.caBundle on a probe Pod, which can run
// before the chart makes the ConfigMap with the bundle.
const plannedCAAnnotation = "nullify.io/planned-ca-bundle"

// addPlannedCA adds the file of plannedCAAnnotation to a projected volume.
func addPlannedCA(volume any) {
	fields, _ := volume.(map[string]any)
	projected, _ := fields["projected"].(map[string]any)
	sources, _ := projected["sources"].([]any)
	projected["sources"] = append(sources, map[string]any{"downwardAPI": map[string]any{"items": []any{map[string]any{
		"path": "planned-ca-bundle.pem", "fieldRef": map[string]any{"fieldPath": "metadata.annotations['" + plannedCAAnnotation + "']"}}}}})
}

// egressProbePod is the part of the probe Pod status that says whether it
// runs, or why it does not.
type egressProbePod struct {
	Spec struct {
		Containers []struct {
			Image string `json:"image"`
		} `json:"containers"`
		ImagePullSecrets []struct {
			Name string `json:"name"`
		} `json:"imagePullSecrets"`
	} `json:"spec"`
	Status struct {
		Phase             string `json:"phase"`
		ContainerStatuses []struct {
			Ready bool `json:"ready"`
			State struct {
				Waiting struct {
					Reason  string `json:"reason"`
					Message string `json:"message"`
				} `json:"waiting"`
			} `json:"state"`
		} `json:"containerStatuses"`
	} `json:"status"`
}

// startEgressProbe creates the probe Pod and waits until it runs. It returns
// the toolbox of the Pod, or nil and the row that says why the Pod does not
// run: a FAIL when the nodes cannot pull its image, a WARN otherwise, so
// that a probe that cannot start never stops setup.
func startEgressProbe(ctx context.Context, k *kube, managedRegistry string, manifest map[string]any) (*toolbox, checkResult) {
	box, result := createEgressProbe(ctx, k, manifest)
	if box == nil {
		return nil, result
	}
	if result := box.waitEgressProbe(ctx, managedRegistry, time.Now().Add(egressProbePodWait)); result.status != "" {
		box.stop(ctx)
		return nil, result
	}
	return box, checkResult{}
}

// createEgressProbe creates the probe Pod. It returns nil and a WARN row when
// the cluster refuses the Pod.
func createEgressProbe(ctx context.Context, k *kube, manifest map[string]any) (*toolbox, checkResult) {
	pod := manifest["metadata"].(map[string]any)["name"].(string)
	data, err := json.Marshal(manifest)
	if err != nil {
		return nil, checkResult{check: "cluster egress", status: statusWarn, detail: "encode the probe Pod: " + err.Error()}
	}
	box := &toolbox{k: k, pod: pod}
	if err := k.apply(ctx, data); err != nil {
		box.stop(ctx)
		return nil, checkResult{check: "cluster egress", status: statusWarn, detail: "create the probe Pod: " + err.Error(),
			fix: "nullify selfhosted doctor --in-cluster checks the egress after the install"}
	}
	return box, checkResult{}
}

// waitEgressProbe waits until the probe Pod runs. It returns an empty result,
// or the row that says why the Pod does not run.
func (t *toolbox) waitEgressProbe(ctx context.Context, managedRegistry string, deadline time.Time) checkResult {
	var pullFailed time.Time
	for {
		var status egressProbePod
		if err := t.k.getJSON(ctx, &status, "pod", t.pod); err == nil {
			result, done := probePodState(status, managedRegistry)
			if done && result.status == statusFail {
				if pullFailed.IsZero() {
					pullFailed = time.Now()
				}
				done = time.Since(pullFailed) >= egressProbePullGrace
			} else {
				pullFailed = time.Time{}
			}
			if done {
				return result
			}
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return checkResult{check: "cluster egress", status: statusWarn, detail: fmt.Sprintf("the probe Pod %s did not start within %s", t.pod, egressProbePodWait),
				fix: "kubectl --namespace " + t.k.namespace + " get events shows why; nullify selfhosted doctor --in-cluster checks the egress after the install"}
		}
		select {
		case <-ctx.Done():
		case <-time.After(3 * time.Second):
		}
	}
}

// probePodState returns done when the probe Pod runs (an empty result) or
// cannot run (the result that says why). managedRegistry is the registry of
// the managed pull credentials, or "".
func probePodState(pod egressProbePod, managedRegistry string) (checkResult, bool) {
	for _, container := range pod.Status.ContainerStatuses {
		if container.Ready {
			return checkResult{}, true
		}
		switch reason := container.State.Waiting.Reason; reason {
		case "ErrImagePull", "ImagePullBackOff", "InvalidImageName":
			image, secrets := "", []string{}
			if len(pod.Spec.Containers) > 0 {
				image = pod.Spec.Containers[0].Image
			}
			for _, secret := range pod.Spec.ImagePullSecrets {
				secrets = append(secrets, secret.Name)
			}
			fix := fmt.Sprintf("allow HTTPS (443) from the nodes to %s and check the image pull Secrets %s; or mirror the images (nullify selfhosted images mirror) and answer --image-registry",
				hostOf("https://"+image), strings.Join(secrets, ", "))
			if registry, _, _ := strings.Cut(image, "/"); managedRegistry != "" && registry == managedRegistry {
				fix = imagePullAdvice(image, managedRegistry) + ", and that the nodes reach " + registry + " over HTTPS (443)"
			}
			return checkResult{check: "registry pull from the nodes", status: statusFail,
				detail: fmt.Sprintf("the nodes cannot pull %s (%s: %s)", image, reason, container.State.Waiting.Message), fix: fix}, true
		case "CreateContainerConfigError", "CreateContainerError":
			return checkResult{check: "cluster egress", status: statusWarn, detail: "the probe Pod cannot start: " + container.State.Waiting.Message}, true
		}
	}
	if pod.Status.Phase == "Failed" || pod.Status.Phase == "Succeeded" {
		return checkResult{check: "cluster egress", status: statusWarn, detail: "the probe Pod stopped (" + pod.Status.Phase + ")"}, true
	}
	return checkResult{}, false
}

// dialResult is the row of a target that got a TCP connection, with the value to
// change when the connection fails.
func dialResult(target egressTarget, dest string, out []byte, err error, values *chartValues, installed bool) checkResult {
	host := hostOf(dest)
	result := checkResult{check: "cluster egress " + host}
	if err == nil {
		result.status = statusPass
		result.detail = "a Pod of the release reaches " + dest + beforePolicies(installed)
		return result
	}

	result.status = statusFail
	unresolved := strings.Contains(string(out)+" "+err.Error(), "bad address")
	result.detail = fmt.Sprintf("a Pod of the release cannot reach %s, which %s names%s", dest, target.source, beforePolicies(installed))
	switch {
	case !target.direct && values.Advanced.Proxy.HTTPSProxy != "":
		result.status = statusWarn
		result.detail += "; with advanced.proxy.httpsProxy set, the release may reach it only through the proxy"
		result.fix = "make sure that the proxy or the firewall allows " + dest
	case unresolved:
		result.detail = fmt.Sprintf("the cluster DNS does not resolve %s, which %s names", host, target.source)
		result.fix = "check the host, and make the DNS of the cluster resolve it (a private zone of your cloud, or a CoreDNS forwarder to your resolvers)"
	case installed && privateEgressOnly(values, host):
		result.fix = "list the address of " + host + " in advanced.networkPolicy.allowedEgressCIDRs (the release NetworkPolicies admit no other address)"
	default:
		result.fix = "allow port " + portOf(dest) + " from the cluster nodes (and from the Pods, when they have their own security groups) to " + host + " in your firewall or security groups, and check the host and the port"
	}
	return result
}

// privateEgressOnly reports whether the NetworkPolicies of the release admit
// host only through advanced.networkPolicy.allowedEgressCIDRs: with
// allowExternalEgress false, or for a host on a private network.
func privateEgressOnly(values *chartValues, host string) bool {
	np := values.Advanced.NetworkPolicy
	if !np.Enabled {
		return false
	}
	return np.AllowExternalEgress != nil && !*np.AllowExternalEgress || onPrivateNetwork(host, nil)
}

func portOf(hostPort string) string {
	_, port, err := net.SplitHostPort(hostPort)
	if err != nil {
		return "443"
	}
	return port
}
