package operator

import (
	"fmt"
	"io"
	"strings"
)

// Check statuses.
const (
	statusPass = "PASS"
	statusWarn = "WARN"
	statusFail = "FAIL"
	// statusSkip marks a check that does not apply to the release.
	statusSkip = "SKIP"
	// statusNotChecked marks a check that applies and did not run: its
	// subject can be wrong.
	statusNotChecked = "NOT CHECKED"
	// statusPlanned marks a missing object that the running command makes
	// before it needs it, such as a Secret that setup creates.
	statusPlanned = "PLAN"
)

// remedy names the repair of a failed check that the CLI acts on.
type remedy int

const (
	// remedyNone is a problem that only a person can end.
	remedyNone remedy = iota
	// remedyPullSecret is new image pull Secrets.
	remedyPullSecret
	// remedySecretsInit is secrets init, which makes the missing Secrets and keys.
	remedySecretsInit
	// remedyRestoreKeys is a restore of lost encryption keys from a backup.
	remedyRestoreKeys
	// remedyObjectStoreUsers is another run of the bucket Job.
	remedyObjectStoreUsers
	// remedyPolicies is the admission policies of the release, written again.
	remedyPolicies
	// remedySandboxNetwork is a network that isolates the sandboxes.
	remedySandboxNetwork
)

// checkResult is one check of a report.
type checkResult struct {
	check  string
	status string
	detail string
	fix    string
	// remedy is the repair that ends the problem. fix is only text for people.
	remedy remedy
	// needsAction marks a warning that does not end without the operator.
	needsAction bool
}

// report prints one PASS, WARN, FAIL, SKIP, NOT CHECKED or PLAN line per check and counts
// failures. Every report keeps the results. A table report prints them at
// flush, with the detail and the fix of each check on their own lines.
type report struct {
	out   io.Writer
	table bool
	// progress gets one line per check as it finishes, so that a table
	// report shows that the checks run. The table holds the status. Nil
	// prints no progress.
	progress io.Writer
	// revise changes a result before the report counts and prints it. Nil
	// keeps every result.
	revise func(checkResult) checkResult
	// interrupted returns the error of the signal that stopped the checks. A check
	// that ends after it failed because of the signal, so its result is left out.
	// Nil never stops.
	interrupted func() error
	failed      int
	results     []checkResult
	// unpulled are the pullKeys of the image pulls that failed: a check with the
	// same image and login starts no Pod.
	unpulled []string
}

// progressTo returns the writer of the progress lines of a report that
// prints to out: errOut for text output, nil for JSON output.
func progressTo(out, errOut io.Writer) io.Writer {
	if _, ok := out.(*jsonSink); ok {
		return nil
	}
	return errOut
}

func (r *report) pass(check, detail string) {
	r.add(checkResult{check: check, status: statusPass, detail: detail})
}

func (r *report) warn(check, detail string) {
	r.add(checkResult{check: check, status: statusWarn, detail: detail})
}

func (r *report) fail(check, detail string) {
	r.add(checkResult{check: check, status: statusFail, detail: detail})
}

func (r *report) skip(check, detail string) {
	r.add(checkResult{check: check, status: statusSkip, detail: detail})
}

// notChecked records a check that did not run: why, and what the operator can
// do to run it or to check the subject in another way.
func (r *report) notChecked(check, why, fix string) {
	r.add(checkResult{check: check, status: statusNotChecked, detail: why, fix: fix})
}

// printNotChecked lists the checks that did not run apart from the other
// results, with what can still go wrong. It returns their number.
func (r *report) printNotChecked(operation string) int {
	var lines []string
	for _, result := range r.results {
		if result.status != statusNotChecked {
			continue
		}
		line := "  " + result.check + ": " + cell(result.detail)
		if result.fix != "" {
			line += "\n    what you can do: " + cell(result.fix)
		}
		lines = append(lines, line)
	}
	if len(lines) > 0 {
		_, _ = fmt.Fprintf(r.out, "\ndry run: NOT CHECKED. These checks did not run, so the %s can still fail on them:\n%s\n\n", operation, strings.Join(lines, "\n"))
	}
	return len(lines)
}

func (r *report) add(result checkResult) {
	if r.interrupted != nil && r.interrupted() != nil {
		return
	}
	if r.revise != nil {
		result = r.revise(result)
	}
	if result.status == statusFail {
		r.failed++
	}
	r.results = append(r.results, result)
	if r.progress != nil {
		_, _ = fmt.Fprintf(r.progress, "  checked %s\n", result.check)
	}
	if sink, ok := r.out.(*jsonSink); ok {
		sink.addCheck(result)
		return
	}
	if r.table {
		return
	}
	line := result.status + "  " + result.check
	if result.detail != "" {
		line += ": " + result.detail
	}
	if result.fix != "" {
		line += " (fix: " + result.fix + ")"
	}
	_, _ = fmt.Fprintln(r.out, line)
}

// flush prints the results of a table report.
func (r *report) flush() {
	if _, ok := r.out.(*jsonSink); ok || !r.table {
		return
	}
	for _, result := range r.results {
		_, _ = fmt.Fprintf(r.out, "%-11s  %s\n", result.status, cell(result.check))
		if result.detail != "" {
			_, _ = fmt.Fprintf(r.out, "             %s\n", cell(result.detail))
		}
		if result.fix != "" {
			_, _ = fmt.Fprintf(r.out, "             fix: %s\n", cell(result.fix))
		}
	}
}

// cell keeps a value on one line.
func cell(value string) string {
	return strings.Join(strings.Fields(value), " ")
}

// result returns ErrChecksFailed when any check failed.
func (r *report) result() error {
	if r.failed > 0 {
		return fmt.Errorf("%w: %d failed", ErrChecksFailed, r.failed)
	}
	return nil
}
