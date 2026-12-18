package operator

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
)

// licenseSyncAnnotation is the annotation of the licence Secret in which the
// licence sync of a connected install records its last result.
const licenseSyncAnnotation = "nullify.io/license-sync"

// checkLicenseSync warns when the last licence sync left a step for the
// operator. The Secret has no annotation before the first sync.
func checkLicenseSync(ctx context.Context, k *kube, values *chartValues, r *report) {
	secretName, ok := licenseSyncSecret(k, values)
	if !ok {
		return
	}
	var secret struct {
		Metadata struct {
			Annotations map[string]string `json:"annotations"`
		} `json:"metadata"`
	}
	if err := k.getJSON(ctx, &secret, "secret", secretName); err != nil {
		r.warn("licence sync", "the licence Secret cannot be read: "+err.Error())
		return
	}
	raw, ok := secret.Metadata.Annotations[licenseSyncAnnotation]
	if !ok {
		return
	}
	var sync InstallLicenseSync
	if err := json.Unmarshal([]byte(raw), &sync); err != nil {
		r.warn("licence sync", "annotation "+licenseSyncAnnotation+" of the licence Secret cannot be read: "+err.Error())
		return
	}

	sync.Enabled = true
	next := sync.Next
	sync.Next = ""
	line := licenseSyncLine(sync)
	if next == "" {
		r.pass("licence sync", line)
		return
	}
	r.add(checkResult{check: "licence sync", status: statusWarn, detail: strings.TrimSuffix(line, ".") + ". The next sync updates this result", fix: next})
}

// licenseSyncSecret returns the licence Secret that the licence sync of the
// release keeps current, and false when the release does not sync its
// licence. The chart syncs the Secret of the release, <release>-license, on a
// connected install. license.existingSecret empty or with that name is the
// same Secret. A Secret with another name belongs to the operator, and the
// chart does not sync it.
func licenseSyncSecret(k *kube, values *chartValues) (string, bool) {
	secret := name(k.release, "license")
	if values.License.ExistingSecret != "" && values.License.ExistingSecret != secret {
		return "", false
	}
	return secret, slices.Contains([]string{"local", "remote"}, values.facts.BillingMode)
}
