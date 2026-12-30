package operator

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

type signaturePolicy struct {
	crd         string
	name        string
	mode        string
	needs       string
	podSelector string
}

// signaturePolicies are the admission controllers that can check the
// signatures of the release images, the mode of
// advanced.images.verifySignatures that uses each, and what the mode needs.
var signaturePolicies = []signaturePolicy{
	{crd: "clusterpolicies.kyverno.io", name: "Kyverno", mode: "kyverno", needs: "Kyverno 1.12 or later",
		podSelector: "app.kubernetes.io/component=admission-controller,app.kubernetes.io/part-of=kyverno"},
	{crd: "clusterimagepolicies.policy.sigstore.dev", name: "Sigstore policy-controller", mode: "policyController",
		needs:       "the label policy.sigstore.dev/include=true on the release namespace, and on a Job or recipe sandbox namespace that you made yourself",
		podSelector: "app.kubernetes.io/name=policy-controller"},
}

// checkSignatureController verifies that the admission controller CRD (and
// running controller Pods, when cluster pod listing is available) exists for
// policy before reporting PASS.
func checkSignatureController(ctx context.Context, k *kube, policy signaturePolicy, r *report) bool {
	const check = "image signatures"
	out, err := k.kubectl(ctx, "get", "crd", policy.crd, "-o", "name", "--ignore-not-found")
	if err != nil {
		r.warn(check, fmt.Sprintf("could not check whether %s is installed (%s): %v", policy.name, policy.crd, err))
		return false
	}
	if strings.TrimSpace(string(out)) == "" {
		r.add(checkResult{
			check:  check,
			status: statusFail,
			detail: fmt.Sprintf("advanced.images.verifySignatures.mode is %s, but %s is not installed (CRD %s not found)", policy.mode, policy.name, policy.crd),
			fix:    "install " + policy.name + " (" + policy.needs + "), or set advanced.images.verifySignatures.mode to off",
		})
		return false
	}
	if policy.podSelector != "" {
		podOut, podErr := k.kubectl(ctx, "get", "pods", "--all-namespaces", "--selector", policy.podSelector, "-o", "json")
		if podErr == nil && strings.TrimSpace(string(podOut)) != "" {
			var pods podList
			if json.Unmarshal(podOut, &pods) == nil {
				running := false
				for _, p := range pods.Items {
					if p.Status.Phase == "Running" {
						running = true
						break
					}
				}
				if !running {
					r.add(checkResult{
						check:  check,
						status: statusFail,
						detail: fmt.Sprintf("advanced.images.verifySignatures.mode is %s and CRD %s exists, but no running %s admission controller Pod was found", policy.mode, policy.crd, policy.name),
						fix:    "check that " + policy.name + " admission controller Pods are running, or set advanced.images.verifySignatures.mode to off",
					})
					return false
				}
			}
		}
	}
	return true
}

// checkImageSignatures recommends the signature check that the cluster can
// do. It changes nothing: the mode is the choice of the operator, and setup
// installs no admission controller.
func (c *setupCheck) checkImageSignatures(ctx context.Context, r *report) {
	const check = "image signatures"
	if c.values == nil || c.k == nil {
		return
	}
	if mode := c.values.Advanced.Images.VerifySignatures.Mode; mode != "" && mode != "off" {
		var matched *signaturePolicy
		for i := range signaturePolicies {
			if signaturePolicies[i].mode == mode {
				matched = &signaturePolicies[i]
				break
			}
		}
		if matched == nil {
			r.add(checkResult{
				check:  check,
				status: statusFail,
				detail: fmt.Sprintf("advanced.images.verifySignatures.mode %q is not recognized (use off, kyverno, or policyController)", mode),
				fix:    "set advanced.images.verifySignatures.mode to off, kyverno, or policyController",
			})
			return
		}
		if !checkSignatureController(ctx, c.k, *matched, r) {
			return
		}
		if mode == policyControllerMode {
			checkSignatureNamespaces(ctx, c.k, c.values, c.installed, r)
			return
		}
		r.pass(check, "the cluster admits only signed Nullify images (advanced.images.verifySignatures.mode "+mode+")")
		return
	}

	for _, policy := range signaturePolicies {
		out, err := c.k.kubectl(ctx, "get", "crd", policy.crd, "-o", "name", "--ignore-not-found")
		if err != nil {
			r.warn(check, "could not look for Kyverno or Sigstore policy-controller, so this run cannot say whether the cluster can check the signatures of the release images: "+err.Error())
			return
		}
		if strings.TrimSpace(string(out)) == "" {
			continue
		}
		r.add(checkResult{check: check, status: statusWarn, detail: "the cluster has " + policy.name + ", but does not check the signatures of the release images",
			fix: "recommended: in a values file that you pass with -f, set advanced.images.verifySignatures.mode: " + policy.mode +
				", advanced.images.verifySignatures.publicKey: <the text of cosign.pub of the release> and advanced.images.registry. It needs " + policy.needs})
		return
	}
	r.skip(check, "the cluster does not check the signatures of the release images: it has no Kyverno and no Sigstore policy-controller")
}

// policyControllerMode is the mode of advanced.images.verifySignatures that
// uses Sigstore policy-controller.
const policyControllerMode = "policyController"

// policyIncludeLabel is the namespace label that makes Sigstore
// policy-controller check the images of the Pods of the namespace.
const policyIncludeLabel = "policy.sigstore.dev/include"

// checkSignatureNamespaces checks, with Sigstore policy-controller, that each
// namespace of the release has the label that makes policy-controller check
// its images: the release namespace, the Job namespace and the recipe sandbox
// namespace. The chart labels only the namespaces that it makes, and install
// and setup label the release namespace unless its label is false.
// It passes only when every namespace is covered.
func checkSignatureNamespaces(ctx context.Context, k *kube, values *chartValues, installed bool, r *report) {
	const check = "image signatures"
	if values.Advanced.Images.VerifySignatures.Mode != policyControllerMode {
		return
	}
	type releaseNamespace struct {
		name       string
		chartMakes bool
	}
	chartMakes := values.Advanced.Jobs.CreateNamespace == nil || *values.Advanced.Jobs.CreateNamespace
	namespaces := []releaseNamespace{{k.namespace, false}, {values.jobsNamespace(k.namespace), chartMakes}}
	if values.Advanced.Sandbox.Recipe.RuntimeClassName != "" {
		namespaces = append(namespaces, releaseNamespace{k.namespace + "-recipe-sandbox", chartMakes})
	}

	var covered, fixes, problems []string
	for _, ns := range namespaces {
		out, err := k.kubectl(ctx, "get", "namespace", ns.name, "--ignore-not-found", "-o", "json")
		if err != nil {
			r.warn(check, fmt.Sprintf("could not read namespace %s, so this run cannot say whether Sigstore policy-controller checks the images there: %v", ns.name, err))
			return
		}
		var namespace struct {
			Metadata struct {
				Labels map[string]string `json:"labels"`
			} `json:"metadata"`
		}
		found := strings.TrimSpace(string(out)) != ""
		if found {
			if err := json.Unmarshal(out, &namespace); err != nil {
				r.warn(check, fmt.Sprintf("could not decode namespace %s: %v", ns.name, err))
				return
			}
		}
		labels := namespace.Metadata.Labels
		switch {
		case labels[policyIncludeLabel] == "true":
			covered = append(covered, ns.name)
		case labels[policyIncludeLabel] == "false":
			problems = append(problems, "namespace "+ns.name+" has the label "+policyIncludeLabel+"=false")
			fixes = append(fixes, fmt.Sprintf("when the images of %s must be checked: kubectl%s label namespace %s %s=true --overwrite", ns.name, k.clusterFlags("--context"), ns.name, policyIncludeLabel))
		case ns.chartMakes && (!found || labels["app.kubernetes.io/instance"] == k.release):
			covered = append(covered, ns.name+" (the chart labels it)")
		case ns.name == k.namespace && !installed:
			covered = append(covered, ns.name+" (the install labels it)")
		case !found:
			problems = append(problems, "namespace "+ns.name+" does not exist")
			fixes = append(fixes, fmt.Sprintf("kubectl%s create namespace %s && kubectl%s label namespace %s %s=true", k.clusterFlags("--context"), ns.name, k.clusterFlags("--context"), ns.name, policyIncludeLabel))
		default:
			problems = append(problems, "namespace "+ns.name+" has no label "+policyIncludeLabel+"=true")
			fixes = append(fixes, fmt.Sprintf("kubectl%s label namespace %s %s=true", k.clusterFlags("--context"), ns.name, policyIncludeLabel))
		}
	}
	if len(problems) > 0 {
		r.add(checkResult{check: check, status: statusFail,
			detail: "advanced.images.verifySignatures.mode is policyController, but Sigstore policy-controller does not check the images of every namespace of the release: " + strings.Join(problems, "; "),
			fix:    strings.Join(fixes, "; ")})
		return
	}
	r.pass(check, "Sigstore policy-controller admits only signed Nullify images in namespaces "+strings.Join(covered, ", "))
}

// labelReleaseNamespace gives the release namespace the label that makes
// Sigstore policy-controller check its images, when the values use
// policyController. The chart labels only the namespaces that it makes. It
// says when it adds the label, and it refuses to change the label when an
// operator set it to false.
func labelReleaseNamespace(ctx context.Context, k *kube, values *chartValues) error {
	if values.Advanced.Images.VerifySignatures.Mode != policyControllerMode {
		return nil
	}
	var namespace struct {
		Metadata struct {
			Labels map[string]string `json:"labels"`
		} `json:"metadata"`
	}
	if err := k.getJSON(ctx, &namespace, "namespace", k.namespace); err != nil {
		return fmt.Errorf("read namespace %s: %w", k.namespace, err)
	}
	switch namespace.Metadata.Labels[policyIncludeLabel] {
	case "true":
		return nil
	case "false":
		return fmt.Errorf("%w: namespace %s has the label %s=false, so Sigstore policy-controller does not check the images there, but advanced.images.verifySignatures.mode is policyController. "+
			"Set the label to true (%s) or choose another mode", ErrInvalidOption, k.namespace, policyIncludeLabel, k.kubectlHint("label namespace "+k.namespace+" "+policyIncludeLabel+"=true --overwrite"))
	}
	if _, err := k.kubectl(ctx, "label", "namespace", k.namespace, policyIncludeLabel+"=true"); err != nil {
		return fmt.Errorf("label namespace %s with %s=true for Sigstore policy-controller: %w", k.namespace, policyIncludeLabel, err)
	}
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: labelled namespace %s with %s=true, so that Sigstore policy-controller checks the images of its Pods\n", k.namespace, policyIncludeLabel)
	return nil
}
