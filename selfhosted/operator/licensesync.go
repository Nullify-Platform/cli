package operator

import (
	"context"
	"encoding/json"
	"strings"
)

// licenseSyncAnnotation is the annotation of the licence Secret in which the
// licence sync of a connected install records its last result.
const licenseSyncAnnotation = "nullify.io/license-sync"

// checkLicenseSync warns when the last licence sync left a step for the
// operator. The Secret has no annotation on an install that does not sync its
// licence, and before the first sync.
func checkLicenseSync(ctx context.Context, k *kube, values *chartValues, r *report) {
	if values.License.ExistingSecret == "" {
		return
	}
	var secret struct {
		Metadata struct {
			Annotations map[string]string `json:"annotations"`
		} `json:"metadata"`
	}
	if err := k.getJSON(ctx, &secret, "secret", values.License.ExistingSecret); err != nil {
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
