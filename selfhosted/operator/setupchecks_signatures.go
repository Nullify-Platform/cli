package operator

import (
	"context"
	"strings"
)

// signaturePolicies are the admission controllers that can check the
// signatures of the release images, the mode of
// advanced.images.verifySignatures that uses each, and what the mode needs.
var signaturePolicies = []struct{ crd, name, mode, needs string }{
	{crd: "clusterpolicies.kyverno.io", name: "Kyverno", mode: "kyverno", needs: "Kyverno 1.12 or later"},
	{crd: "clusterimagepolicies.policy.sigstore.dev", name: "Sigstore policy-controller", mode: "policyController",
		needs: "the label policy.sigstore.dev/include=true on the release namespace, and on a Job or recipe sandbox namespace that you made yourself"},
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
