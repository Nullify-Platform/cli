package operator

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/spf13/cobra"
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
	if isTerminalLicenseSyncResult(sync.Result) {
		fix := next
		if fix == "" {
			fix = "run nullify selfhosted license status and contact Nullify support"
		}
		r.add(checkResult{check: "licence sync", status: statusFail, detail: strings.TrimSuffix(line, ".") + ". The next sync updates this result", fix: fix})
		return
	}
	if next == "" {
		r.pass("licence sync", line)
		return
	}
	r.add(checkResult{check: "licence sync", status: statusWarn, detail: strings.TrimSuffix(line, ".") + ". The next sync updates this result", fix: next})
}

func isTerminalLicenseSyncResult(result string) bool {
	switch result {
	case "install_revoked", "credential_refused", "current_licence_invalid", "fetched_licence_invalid":
		return true
	}
	return false
}

// licenseSyncSecret returns the licence Secret that the licence sync of the
// release keeps current, and false when the release does not sync its
// licence. The chart syncs the Secret of the release on a connected install.
func licenseSyncSecret(k *kube, values *chartValues) (string, bool) {
	return name(k.release, "license"), !ownLicenseSecret(k, values) && values.InstallProfile().UsesCloudBilling()
}

// ownLicenseSecret reports a licence Secret that belongs to the operator:
// license.existingSecret names another Secret than <release>-license. The
// chart does not sync it.
func ownLicenseSecret(k *kube, values *chartValues) bool {
	return values.License.ExistingSecret != "" && values.License.ExistingSecret != name(k.release, "license")
}

// installedRenewalNote returns licenseNoRenewal for an installed release whose
// licence Secret belongs to the operator, else an empty string.
func installedRenewalNote(cmd *cobra.Command, s *settings) (string, error) {
	k, err := s.kube(cmd)
	if err != nil {
		return "", err
	}
	values, _, err := installedValues(cmd.Context(), k)
	if err != nil || !ownLicenseSecret(k, values) {
		return "", err
	}
	return licenseNoRenewal, nil
}
