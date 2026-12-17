package operator

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
)

// Check statuses.
const (
	statusPass = "PASS"
	statusWarn = "WARN"
	statusFail = "FAIL"
	statusSkip = "SKIP"
)

// checkResult is one check of a report.
type checkResult struct {
	check  string
	status string
	detail string
	fix    string
	// needsAction marks a warning that does not end without the operator.
	needsAction bool
}

// report prints one PASS, WARN, FAIL or SKIP line per check and counts
// failures. Every report keeps the results. A table report prints them as
// one table with a fix column at flush.
type report struct {
	out   io.Writer
	table bool
	// progress gets one line per check as it finishes, so that a table
	// report shows that the checks run. The table holds the status. Nil
	// prints no progress.
	progress io.Writer
	failed   int
	results  []checkResult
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

func (r *report) add(result checkResult) {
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
	writer := tabwriter.NewWriter(r.out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(writer, "CHECK\tSTATUS\tDETAIL\tFIX")
	for _, result := range r.results {
		_, _ = fmt.Fprintf(writer, "%s\t%s\t%s\t%s\n", cell(result.check), result.status, cell(result.detail), cell(result.fix))
	}
	_ = writer.Flush()
}

// cell keeps a value on one table row.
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
