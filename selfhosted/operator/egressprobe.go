package operator

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// clusterEgressTarget is an address outside the cluster that the release
// calls, and the value or licence field that names it.
type clusterEgressTarget struct {
	name   string
	url    string
	source string
	// direct is true for a server that the release reaches without the proxy.
	direct bool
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

// clusterEgressTargets lists the addresses outside the cluster that the
// workloads of the release call: billing and the image distribution service
// of the licence, the AI gateway of Nullify when it is the AI provider, the
// API of the source control system, and an external database and object store.
// probePlannedIssuer tests the OIDC issuer.
func (c *setupCheck) clusterEgressTargets() []clusterEgressTarget {
	var targets []clusterEgressTarget
	p := c.s.installProfileFor(c.lic.claims)
	if !p.IsAirgapped() {
		if endpoints, err := c.lic.claims.Endpoints(); err == nil {
			targets = append(targets, clusterEgressTarget{name: "billing", url: endpoints.BillingURL, source: "the licence region"})
			if p.UsesNullifyGateway() && endpoints.GatewayURL != "" {
				targets = append(targets, clusterEgressTarget{name: "ai gateway", url: endpoints.GatewayURL, source: "the licence (AI from the Nullify gateway)"})
			}
		}
		if address := c.values.Advanced.Images.PullCredentials.TokenServiceURL; address != "" && c.values.Advanced.Images.PullCredentials.Enabled {
			targets = append(targets, clusterEgressTarget{name: "distribution", url: address, source: tokenServiceValue})
		} else if dist, err := c.s.distributionURL(c.lic.claims); err == nil && c.values.Advanced.Images.PullCredentials.Enabled {
			targets = append(targets, clusterEgressTarget{name: "distribution", url: dist, source: "the licence (the pull credential refresh)"})
		}
	}
	targets = append(targets, sourceControlTargets(c.values)...)
	return append(targets, c.dataStoreTargets()...)
}

// dataStoreTargets are the external database and object store.
func (c *setupCheck) dataStoreTargets() []clusterEgressTarget {
	var targets []clusterEgressTarget
	if external := c.values.PostgreSQL.External; c.values.UsesExternalPostgres() && external.Host != "" {
		address := net.JoinHostPort(external.Host, firstNonEmpty(string(external.Port), "5432"))
		targets = append(targets, clusterEgressTarget{name: "postgresql", url: "postgresql://" + address, source: "postgresql.external.host", direct: true})
	}
	if c.a != nil && c.a.external(c.a.storeMode) && c.a.externalStore() {
		targets = append(targets, clusterEgressTarget{name: "object store", url: c.a.objectStoreEndpoint(), source: "objectStore.external", direct: true})
	}
	return targets
}

// sourceControlTargets are the API addresses of the source control systems
// that the values turn on. GitHub.com serves its API at api.github.com.
func sourceControlTargets(values *chartValues) []clusterEgressTarget {
	var targets []clusterEgressTarget
	for _, endpoint := range scmEndpoints(values) {
		target := endpoint.baseURL
		if endpoint.option == "github.baseURL" && strings.TrimSuffix(target, "/") == githubCom {
			target = "https://api.github.com"
		}
		targets = append(targets, clusterEgressTarget{name: "source control", url: target, source: endpoint.option})
	}
	if bitbucket := values.Advanced.SCM.Bitbucket; bitbucket.Enabled {
		targets = append(targets, clusterEgressTarget{name: "source control", url: firstNonEmpty(bitbucket.BaseURL, "https://api.bitbucket.org"), source: "advanced.scm.bitbucket.baseURL"})
	}
	return targets
}

// probeClusterEgress starts a short-lived Pod in the release namespace with
// the labels, scheduling and image pull Secrets of the api Pods of the
// planned release, and opens a TCP connection from it to each target, or to
// the proxy of advanced.proxy.httpsProxy. Before the install the release
// has no NetworkPolicies yet, so the rows test the DNS, the firewall and the
// proxy of the cluster; after the install they also test the policies.
// The Pod also proves that the nodes pull the images of the release.
func (c *setupCheck) probeClusterEgress(ctx context.Context, r *report) {
	const check = "cluster egress"
	targets := c.clusterEgressTargets()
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
	box, result := startEgressProbe(ctx, c.k, manifest)
	if box == nil {
		r.add(result)
		return
	}
	defer box.stop(ctx)
	policies := waitPolicies(ctx, c.k, c.values, c.installed)

	for _, target := range targets {
		through := c.values
		if target.direct {
			through = &chartValues{}
		}
		dest, proxy, err := probeDestination(target.url, through)
		if err != nil {
			r.fail(check+" "+target.name, err.Error())
			continue
		}
		host, port, _ := net.SplitHostPort(dest)
		out, err := box.dial(ctx, host, port)
		if errors.Is(err, ErrConnectionLost) {
			r.add(dialNotTested(check+" "+hostOf(target.url), dest, err))
			continue
		}
		r.add(withNamespacePolicies(egressProbeResult(target, dest, proxy, out, err, c.values, c.installed), c.k.namespace, policies))
	}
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
// the Kubernetes API, which can serve the issuer too. The Pod mounts nothing
// and has no service account token. It takes no priority class: the chart
// makes the class, so before the install the cluster does not have it.
func egressProbeManifest(release string, template podTemplate, values *chartValues) (map[string]any, error) {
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
				"requests": map[string]any{"cpu": "10m", "memory": "16Mi"},
				"limits":   map[string]any{"memory": "64Mi"},
			},
		}},
	}
	for _, key := range []string{"securityContext", "imagePullSecrets", "nodeSelector", "tolerations", "affinity"} {
		if value, ok := template.Spec[key]; ok {
			spec[key] = value
		}
	}
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]any{"name": name(release, "egress-probe-"+hex.EncodeToString(suffix)), "labels": labels},
		"spec":       spec,
	}, nil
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
func startEgressProbe(ctx context.Context, k *kube, manifest map[string]any) (*toolbox, checkResult) {
	box, result := createEgressProbe(ctx, k, manifest)
	if box == nil {
		return nil, result
	}
	if result := box.waitEgressProbe(ctx, time.Now().Add(egressProbePodWait)); result.status != "" {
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
func (t *toolbox) waitEgressProbe(ctx context.Context, deadline time.Time) checkResult {
	var pullFailed time.Time
	for {
		var status egressProbePod
		if err := t.k.getJSON(ctx, &status, "pod", t.pod); err == nil {
			result, done := probePodState(status)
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
// cannot run (the result that says why).
func probePodState(pod egressProbePod) (checkResult, bool) {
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
			return checkResult{check: "registry pull from the nodes", status: statusFail,
				detail: fmt.Sprintf("the nodes cannot pull %s (%s: %s)", image, reason, container.State.Waiting.Message),
				fix: fmt.Sprintf("allow HTTPS (443) from the nodes to %s and check the image pull Secrets %s; or mirror the images (nullify selfhosted images mirror) and answer --image-registry",
					hostOf("https://"+image), strings.Join(secrets, ", "))}, true
		case "CreateContainerConfigError", "CreateContainerError":
			return checkResult{check: "cluster egress", status: statusWarn, detail: "the probe Pod cannot start: " + container.State.Waiting.Message}, true
		}
	}
	if pod.Status.Phase == "Failed" || pod.Status.Phase == "Succeeded" {
		return checkResult{check: "cluster egress", status: statusWarn, detail: "the probe Pod stopped (" + pod.Status.Phase + ")"}, true
	}
	return checkResult{}, false
}

// chartNoProxy are the names of the cluster that the chart adds to NO_PROXY.
const chartNoProxy = ".svc,.cluster.local,"

// probeDestination returns the host:port that the probe connects to: the
// proxy of advanced.proxy.httpsProxy, unless advanced.proxy.noProxy names
// the host, else the target itself.
func probeDestination(target string, values *chartValues) (string, string, error) {
	host, port, err := hostPort(target)
	if err != nil {
		return "", "", err
	}
	proxy := values.Advanced.Proxy.HTTPSProxy
	if proxy == "" || noProxyMatches(chartNoProxy+values.Advanced.Proxy.NoProxy, host) {
		return net.JoinHostPort(host, port), "", nil
	}
	parsed, err := url.Parse(proxy)
	if err != nil || parsed.Hostname() == "" {
		return "", "", fmt.Errorf("%w: advanced.proxy.httpsProxy is not a URL such as http://proxy.example.com:3128", ErrInvalidOption)
	}
	proxyPort := parsed.Port()
	if proxyPort == "" {
		proxyPort = map[string]string{"http": "80", "https": "443"}[parsed.Scheme]
	}
	return net.JoinHostPort(parsed.Hostname(), proxyPort), proxy, nil
}

// noProxyMatches reports whether a NO_PROXY list names host: the host, or a
// domain that host is in (example.com and .example.com both match
// api.example.com), or *.
func noProxyMatches(list, host string) bool {
	for _, entry := range strings.Split(list, ",") {
		entry = strings.TrimPrefix(strings.TrimSpace(entry), ".")
		if entry == "*" || entry != "" && (host == entry || strings.HasSuffix(host, "."+entry)) {
			return true
		}
	}
	return false
}

// egressProbeResult is the row of one target of the egress probe, with the
// value to change when the connection fails.
func egressProbeResult(target clusterEgressTarget, dest, proxy string, out []byte, err error, values *chartValues, installed bool) checkResult {
	host := hostOf(target.url)
	result := checkResult{check: "cluster egress " + host}
	when := " (before the install: the NetworkPolicies of the release do not exist yet)"
	if installed {
		when = ""
	}
	if err == nil {
		result.status = statusPass
		result.detail = "a Pod of the release reaches " + dest + when
		if proxy != "" {
			result.detail = "a Pod of the release reaches the proxy " + dest + "; the proxy must allow " + host + ":443" + when
		}
		return result
	}

	result.status = statusFail
	message := strings.TrimSpace(string(out) + " " + err.Error())
	unresolved := strings.Contains(message, "bad address")
	switch {
	case proxy != "" && unresolved:
		result.detail = fmt.Sprintf("the cluster DNS does not resolve the proxy of advanced.proxy.httpsProxy (%s)", hostOf(proxy))
		result.fix = "correct advanced.proxy.httpsProxy, or make the DNS of the cluster resolve " + hostOf(proxy)
	case proxy != "":
		result.detail = fmt.Sprintf("a Pod of the release cannot open a connection to the proxy %s, which advanced.proxy.httpsProxy names for %s", dest, host)
		result.fix = "check advanced.proxy.httpsProxy. If the proxy is in your network, list its address in advanced.networkPolicy.allowedEgressCIDRs. " +
			"If " + host + " needs no proxy, add it to advanced.proxy.noProxy"
	case unresolved && target.direct:
		result.detail = fmt.Sprintf("the cluster DNS does not resolve %s, which %s names", host, target.source)
		result.fix = "check the host, and make the DNS of the cluster resolve it (a private zone of your cloud, or a CoreDNS forwarder to your resolvers). The release reaches it without advanced.proxy.httpsProxy"
	case unresolved:
		result.detail = fmt.Sprintf("the cluster DNS does not resolve %s, which %s names", host, target.source)
		result.fix = "make the DNS of the cluster resolve " + host + " (a CoreDNS forwarder to your resolvers), or set advanced.proxy.httpsProxy: <proxy URL> so that the proxy resolves it"
	case target.direct:
		result.detail = fmt.Sprintf("a Pod of the release cannot reach %s, which %s names%s", dest, target.source, when)
		result.fix = "allow port " + portOf(dest) + " from the cluster nodes (and from the Pods, when they have their own security groups) to " + host + " in your firewall or security groups, and check the host and the port"
	case installed && privateEgressOnly(values, host):
		result.detail = fmt.Sprintf("a Pod of the release cannot reach %s, which %s names", dest, target.source)
		result.fix = "list the address of " + host + " in advanced.networkPolicy.allowedEgressCIDRs (the release NetworkPolicies admit no other address), or set advanced.proxy.httpsProxy"
	default:
		result.detail = fmt.Sprintf("a Pod of the release cannot reach %s, which %s names%s", dest, target.source, when)
		result.fix = "allow HTTPS (" + portOf(dest) + ") from the cluster nodes to " + host + " in your firewall or security groups, " +
			"or set advanced.proxy.httpsProxy: <proxy URL> (and advanced.proxy.noProxy for the hosts of your network) in a values file and pass it with -f"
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
