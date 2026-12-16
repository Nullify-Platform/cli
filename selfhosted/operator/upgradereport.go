package operator

import (
	"context"
	"fmt"
	"time"

	"github.com/nullify-platform/cli/selfhosted/internal/redact"
)

// UpgradeFailureJob records a failed upgrade in the error reports of the
// release. When the release sends error reports to Nullify, the next usage
// report sends it with the class upgrade/<from>-><to>/<step>. When the
// release sends no error reports, the command records nothing.
//
//	/api selfhosted upgrade-failure --from <release> --to <release> --step <step> --message <text>
//
// The result is an UpgradeFailureResult.
var UpgradeFailureJob = JobContract{Args: []string{"selfhosted", "upgrade-failure"}}

// UpgradeFailureResult is the result of UpgradeFailureJob.
type UpgradeFailureResult struct {
	Recorded bool   `json:"recorded"`
	Class    string `json:"class,omitempty"`
}

// upgradeReportTimeout bounds the report of a failed upgrade, so that the
// report does not delay the rollback or the instructions after a failure.
const upgradeReportTimeout = 3 * time.Minute

// maxUpgradeReportMessage is the most bytes of the error that the report
// sends to the Job.
const maxUpgradeReportMessage = 1024

// reportUpgradeFailure records the failed step of an upgrade from release
// from to release to in the error reports of the release. A failure to
// record is only a warning: an api image of an earlier release can not have
// the command.
func reportUpgradeFailure(ctx context.Context, k *kube, from, to, step string, failed error) {
	ctx, cancel := context.WithTimeout(ctx, upgradeReportTimeout)
	defer cancel()

	message := truncate(redact.Text(failed.Error()), maxUpgradeReportMessage)
	flags := []string{"--from", from, "--to", to, "--step", step, "--message", message}
	var result UpgradeFailureResult
	if err := runAPIJob(ctx, k, UpgradeFailureJob, flags, nil, &result); err != nil {
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: warning: could not record the failed upgrade for the error reports: %v\n", err)
		return
	}
	if result.Recorded {
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: recorded the failed upgrade (%s); the next usage report sends it to Nullify\n", result.Class)
	}
}
