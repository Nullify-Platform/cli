package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode"
)

const (
	errorReportsCheck = "error reports"
	// errorReportsRecent is how long health shows a report that Nullify did not
	// take in full. An install without new errors sends no newer report.
	errorReportsRecent = 7 * 24 * time.Hour
)

// errorReportsSQL reads the newest error reports to Nullify, and since when each
// run had a report that was not acknowledged. One run of the usage-report Job
// can send more than one report, all with the same time. The table keeps only
// the newest rows.
const errorReportsSQL = `WITH run AS (
  SELECT sent_at, bool_and(acked) AS acked,
    coalesce((array_agg(last_error ORDER BY acked, id) FILTER (WHERE last_error <> ''))[1], '') AS error
  FROM billing_telemetry_sent WHERE kind = 'errors' GROUP BY sent_at)
SELECT json_build_object(
  'now', now(),
  'newest', (SELECT json_build_object('sentAt', sent_at, 'acked', acked, 'error', error) FROM run ORDER BY sent_at DESC LIMIT 1),
  'failingSince', (SELECT min(sent_at) FROM run WHERE sent_at > coalesce((SELECT max(sent_at) FROM run WHERE acked), '-infinity')))`

// errorReportState is what the database knows about the error reports to
// Nullify. Now is the time of the database server.
type errorReportState struct {
	Now          time.Time        `json:"now"`
	Newest       *sentErrorReport `json:"newest"`
	FailingSince *time.Time       `json:"failingSince"`
}

type sentErrorReport struct {
	SentAt time.Time `json:"sentAt"`
	Acked  bool      `json:"acked"`
	Error  string    `json:"error"`
}

// sendsErrorReports reports whether the release sends error reports to Nullify.
// An earlier chart has no such value, and its database no table for them.
func (v *chartValues) sendsErrorReports() bool {
	return v.facts.BillingMode != string(BillingModeOffline) && v.Billing.Telemetry.ErrorReports.Enabled
}

func readErrorReports(ctx context.Context, box *toolbox, values *chartValues) (errorReportState, error) {
	var out bytes.Buffer
	args := append([]string{"-XAtq", "-v", "ON_ERROR_STOP=1", "-c", errorReportsSQL}, databaseArgs(values, values.Advanced.PostgreSQL.Databases.App)...)
	if err := box.psql(ctx, nil, &out, args...); err != nil {
		return errorReportState{}, fmt.Errorf("read the error reports to Nullify: %w", err)
	}

	var state errorReportState
	if err := json.Unmarshal(out.Bytes(), &state); err != nil {
		return errorReportState{}, fmt.Errorf("decode the error reports to Nullify: %w", err)
	}
	return state, nil
}

// checkErrorReports warns when Nullify does not take the error reports of the
// release: the usage-report Job completes also then. It is never a failure,
// because the release works without them.
func checkErrorReports(ctx context.Context, box *toolbox, values *chartValues, r *report) {
	if !values.sendsErrorReports() {
		return
	}
	state, err := readErrorReports(ctx, box, values)
	if err != nil {
		r.add(checkResult{check: errorReportsCheck, status: statusWarn, detail: err.Error(), fix: "run nullify selfhosted health again; the postgres checks show a database that does not answer"})
		return
	}
	r.add(state.result())
}

func (s errorReportState) result() checkResult {
	if s.Newest == nil {
		return checkResult{check: errorReportsCheck, status: statusPass, detail: "no error report to Nullify in the kept history"}
	}
	sentAt, reason := s.Newest.SentAt.UTC().Format(time.RFC3339), printableLine(s.Newest.Error)
	if s.Newest.Acked && reason == "" || s.Now.Sub(s.Newest.SentAt) > errorReportsRecent {
		return checkResult{check: errorReportsCheck, status: statusPass, detail: "last sent to Nullify at " + sentAt}
	}

	const support = "nullify selfhosted support-bundle collects the log of the usage-report Job: send it to support@nullify.ai"
	if s.Newest.Acked {
		return checkResult{check: errorReportsCheck, status: statusWarn, detail: "Nullify did not take all of the report of " + sentAt + ": " + reason,
			fix: "the release works, and the refused lines are not sent again. If this stays, " + support}
	}
	since := s.Newest.SentAt
	if s.FailingSince != nil {
		since = *s.FailingSince
	}
	return checkResult{check: errorReportsCheck, status: statusWarn,
		detail: "Nullify did not acknowledge every error report, at least since " + since.UTC().Format(time.RFC3339) + ": " + firstNonEmpty(reason, "no reason recorded"),
		fix:    "the release works, and the next usage-report Job sends the lines again. If this stays, check the outbound access to Nullify; " + support}
}

// printableLine returns text on one line without control characters. The text
// can come from a proxy.
func printableLine(text string) string {
	return strings.Join(strings.FieldsFunc(text, func(c rune) bool { return unicode.IsSpace(c) || unicode.IsControl(c) }), " ")
}
