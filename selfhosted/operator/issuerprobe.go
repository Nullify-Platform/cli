package operator

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"
)

// issuerProbeNodes is the most nodes that the issuer probe tests.
const issuerProbeNodes = 20

// checkIssuerReach is the name of the row of the issuer probe.
const checkIssuerReach = "identity issuer"

// notStartedFix is the fix for a probe Pod that did not start.
const notStartedFix = "remove the cause, because it can stop the Pods of the release too, then run the same command again"

// issuerReach is what the issuer probe found on each node.
type issuerReach struct {
	reached  []string
	failed   []string
	untested []string
	// cause and fix are those of the last node that cannot reach the issuer.
	cause string
	fix   string
	// lost is the error of a probe Pod that started and gave no result.
	lost error
	// notStarted says why a probe Pod did not start, or is "".
	notStarted string
}

// probePlannedIssuer tests the OIDC issuer from each node that can run an api
// Pod of the planned release.
func (c *setupCheck) probePlannedIssuer(ctx context.Context, r *report) {
	if !c.values.oidcIssuer() {
		return
	}
	template, err := plannedPodTemplate(c.values, name(c.k.release, "api"))
	if err != nil {
		r.warn(checkIssuerReach, "no probe Pod: "+err.Error())
		return
	}
	nodes, err := apiNodes(ctx, c.k, template)
	if err != nil {
		r.warn(checkIssuerReach, "no probe Pod: "+err.Error())
		return
	}
	probeIssuer(ctx, c.k, c.values, template, nodes, c.installed, r)
}

// probeInstalledIssuer tests the OIDC issuer from the node of each api Pod of
// the release. The api image has no shell, so a probe Pod with the labels of
// the api Pods stands for each of them.
func probeInstalledIssuer(ctx context.Context, k *kube, values *chartValues, r *report) {
	if !values.oidcIssuer() {
		return
	}
	var deployment struct {
		Spec struct {
			Template podTemplate `json:"template"`
		} `json:"spec"`
	}
	if err := k.getJSON(ctx, &deployment, "deployment", name(k.release, "api")); err != nil {
		r.fail(checkIssuerReach, "read the api Deployment: "+err.Error())
		return
	}
	var pods podList
	if err := k.getJSON(ctx, &pods, "pods", "--selector", releaseSelector(k.release)+",app.kubernetes.io/component=api"); err != nil {
		r.fail(checkIssuerReach, "list the api Pods: "+err.Error())
		return
	}

	var nodes []string
	for _, p := range pods.Items {
		if p.Spec.NodeName != "" && p.Metadata.DeletionTimestamp == nil {
			nodes = append(nodes, p.Spec.NodeName)
		}
	}
	slices.Sort(nodes)
	probeIssuer(ctx, k, values, deployment.Spec.Template, slices.Compact(nodes), true, r)
}

func (v *chartValues) oidcIssuer() bool {
	return v.Identity.Mode == "oidc" && v.Identity.IssuerURL != ""
}

// apiNodes returns the Ready, uncordoned nodes that accept the Pod template by
// its nodeSelector and tolerations.
func apiNodes(ctx context.Context, k *kube, template podTemplate) ([]string, error) {
	data, err := json.Marshal(template.Spec)
	if err != nil {
		return nil, fmt.Errorf("encode the api Pod: %w", err)
	}
	var spec podSpec
	if err := json.Unmarshal(data, &spec); err != nil {
		return nil, fmt.Errorf("decode the api Pod: %w", err)
	}
	var list nodeList
	if err := k.getAny(ctx, &list, "nodes"); err != nil {
		return nil, fmt.Errorf("list the nodes: %w", err)
	}

	var nodes []string
	for _, n := range list.Items {
		if !n.Spec.Unschedulable && n.ready() && spec.accepts(n) {
			nodes = append(nodes, n.Metadata.Name)
		}
	}
	slices.Sort(nodes)
	return nodes, nil
}

// probeIssuer starts a probe Pod on each node, and sends a request from it to the
// issuer, as the api Pods do. It also reports a node with a wrong clock.
func probeIssuer(ctx context.Context, k *kube, values *chartValues, template podTemplate, nodes []string, installed bool, r *report) {
	host, port, err := hostPort(values.Identity.IssuerURL)
	if err != nil {
		r.fail(checkIssuerReach, err.Error())
		return
	}
	if len(nodes) == 0 {
		r.warn(checkIssuerReach, "not tested: no node runs or accepts an api Pod")
		return
	}

	var reach issuerReach
	tested := nodes[:min(len(nodes), issuerProbeNodes)]
	reach.untested = slices.Clone(nodes[len(tested):])
	boxes := map[string]*toolbox{}
	defer func() {
		for _, box := range boxes {
			box.stop(ctx)
		}
	}()
	for _, node := range tested {
		manifest, err := egressProbeManifest(k.release, template, values)
		if err != nil {
			r.warn(checkIssuerReach, "no probe Pod: "+err.Error())
			return
		}
		manifest["spec"].(map[string]any)["nodeName"] = node
		box, result := createEgressProbe(ctx, k, manifest)
		if box == nil {
			reach.untested = append(reach.untested, node)
			reach.notStarted = result.detail
			continue
		}
		boxes[node] = box
	}

	deadline := time.Now().Add(egressProbePodWait)
	var running []string
	for _, node := range tested {
		if boxes[node] == nil {
			continue
		}
		if result := boxes[node].waitEgressProbe(ctx, values.managedPullRegistry(), deadline); result.status != "" {
			reach.untested = append(reach.untested, node)
			reach.notStarted = result.detail
			continue
		}
		running = append(running, node)
	}
	var policies []string
	if len(running) > 0 {
		policies = waitPolicies(ctx, k, values, installed)
	}

	address := net.JoinHostPort(host, port)
	for _, node := range running {
		answers, err := boxes[node].askEndpoints(ctx, []string{values.Identity.IssuerURL})
		answer := answers[address]
		switch {
		case err != nil:
			reach.untested = append(reach.untested, node)
			reach.lost = err
		case answer.status == statusFail:
			reach.failed = append(reach.failed, node)
			reach.cause, reach.fix = answer.detail, answer.fix
		default:
			reach.reached = append(reach.reached, node)
		}
		if clock := answers[clockCheck]; clock.status == statusFail {
			clock.detail = "node " + node + ": " + clock.detail
			r.add(clock)
		}
	}
	r.add(withNamespacePolicies(issuerReachResult(reach, address, values, installed), k.namespace, policies))
}

// issuerReachResult is the row of the issuer probe.
func issuerReachResult(reach issuerReach, dest string, values *chartValues, installed bool) checkResult {
	result := checkResult{check: checkIssuerReach, status: statusPass,
		detail: fmt.Sprintf("the api Pods reach %s from %d %s", dest, len(reach.reached), plural(len(reach.reached), "node", "nodes"))}
	untested := ""
	if len(reach.untested) > 0 {
		untested = "; not tested on " + strings.Join(reach.untested, ", ")
	}

	switch {
	case len(reach.failed) == 0 && len(reach.reached) == 0 && reach.lost != nil:
		return notAsked(checkIssuerReach, dest, reach.lost)
	case len(reach.failed) == 0 && len(reach.reached) == 0:
		result.status = statusWarn
		result.detail = "no probe Pod started, so " + dest + " is not tested: " + reach.notStarted
		result.fix = notStartedFix
		return result
	case len(reach.failed) == 0 && reach.notStarted != "":
		result.status = statusWarn
		result.detail += untested + ": " + reach.notStarted
		result.fix = notStartedFix
		return result
	case len(reach.failed) == 0:
		result.detail += untested
		return result
	}

	result.status = statusFail
	result.detail = fmt.Sprintf("an api Pod on %s cannot reach %s (%s)", strings.Join(reach.failed, ", "), dest, reach.cause)
	if len(reach.reached) > 0 {
		result.detail += fmt.Sprintf(", and an api Pod on %s can: some sign-ins fail", strings.Join(reach.reached, ", "))
	}
	result.detail += untested

	result.fix = reach.fix
	if installed && values.Advanced.NetworkPolicy.Enabled && values.Advanced.Proxy.HTTPSProxy == "" {
		host := hostOf(values.Identity.IssuerURL)
		result.fix = "list the address of " + host + " in advanced.networkPolicy.allowedEgressCIDRs. If an ingress controller of this cluster serves " + host +
			", list the address range of the controller Pods too: on their node, the connection goes to the Pod and not to the load balancer. Else " + result.fix
	}
	return result
}
