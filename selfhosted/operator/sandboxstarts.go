package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/nullify-platform/cli/selfhosted/internal/redact"
)

const sandboxStartsCheck = "sandbox starts"

// maxRefusedReason is the length of the reason of a refused start that a row shows.
const maxRefusedReason = 500

// sandboxStartsSQL reads the sandbox starts that the release refused after the
// last sandbox that started. A lockfile request starts no sandbox itself: its
// child job does. A release that does not record a refused start with this class
// has none.
const sandboxStartsSQL = `WITH started AS (
  SELECT max(coalesce(running_at, started_at)) AS at FROM sandbox_jobs WHERE backend_handle IS NOT NULL AND kind <> 'native_lockfile_request'),
refused AS (
  SELECT completed_at, failure_reason FROM sandbox_jobs
  WHERE failure_class = 'start_refused' AND completed_at > coalesce((SELECT at FROM started), '-infinity'))
SELECT json_build_object(
  'started', (SELECT at FROM started),
  'refused', count(*),
  'since', min(completed_at),
  'last', max(completed_at),
  'reason', coalesce((array_agg(failure_reason ORDER BY completed_at DESC))[1], '')) FROM refused`

// sandboxStartState is what the database knows about the starts of sandboxes.
// Refused counts the starts since the last sandbox that started, Started.
type sandboxStartState struct {
	Started *time.Time `json:"started"`
	Refused int        `json:"refused"`
	Since   *time.Time `json:"since"`
	Last    *time.Time `json:"last"`
	Reason  string     `json:"reason"`
}

func readSandboxStarts(ctx context.Context, box *toolbox, values *chartValues) (sandboxStartState, error) {
	var out bytes.Buffer
	args := append([]string{"-XAtq", "-v", "ON_ERROR_STOP=1", "-c", sandboxStartsSQL}, databaseArgs(values, values.Advanced.PostgreSQL.Databases.App)...)
	if err := box.psql(ctx, nil, &out, args...); err != nil {
		return sandboxStartState{}, fmt.Errorf("read the starts of the sandboxes: %w", err)
	}

	var state sandboxStartState
	if err := json.Unmarshal(out.Bytes(), &state); err != nil {
		return sandboxStartState{}, fmt.Errorf("decode the starts of the sandboxes: %w", err)
	}
	return state, nil
}

// checkSandboxStarts warns when the release refuses its sandboxes, because it
// cannot prove their isolation. It is not a failure: after a correction, the
// row stays until the next scan starts a sandbox.
func checkSandboxStarts(ctx context.Context, box *toolbox, values *chartValues, r *report) {
	state, err := readSandboxStarts(ctx, box, values)
	if err != nil {
		r.add(checkResult{check: sandboxStartsCheck, status: statusWarn, detail: err.Error(), fix: "run the command again; the postgres checks show a database that does not answer"})
		return
	}
	r.add(state.result())
}

func (s sandboxStartState) result() checkResult {
	switch {
	case s.Refused > 0 && s.Since != nil && s.Last != nil:
		return checkResult{check: sandboxStartsCheck, status: statusWarn,
			detail: fmt.Sprintf("the release refuses its sandboxes since %s (%d refused, the last at %s), so dependency scans do not finish: %s",
				s.Since.UTC().Format(time.RFC3339), s.Refused, s.Last.UTC().Format(time.RFC3339), firstNonEmpty(truncate(redact.Text(printableLine(s.Reason)), maxRefusedReason), "no reason recorded")),
			fix: "correct the cause that the reason names; nullify selfhosted doctor tests the runtime class and the network policies (" + sandboxIsolationCheck + ", " + cniCheck + "). Then start a scan: this row stays until a sandbox starts"}
	case s.Started != nil:
		return checkResult{check: sandboxStartsCheck, status: statusPass, detail: "the last sandbox started at " + s.Started.UTC().Format(time.RFC3339)}
	default:
		return checkResult{check: sandboxStartsCheck, status: statusPass, detail: "no refused sandbox is recorded"}
	}
}
