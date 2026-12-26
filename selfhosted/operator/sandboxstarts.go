package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/nullify-platform/cli/selfhosted/redact"
)

const sandboxStartsCheck = "sandbox starts"

// maxRefusedReason is the length of the reason of a refused start that a row shows.
const maxRefusedReason = 500

// sandboxStartsSQL reads, for each kind of sandbox, the last start and the starts
// that the release refused after it. A lockfile request starts no sandbox itself:
// its child job does. A release that does not record a refused start with this
// class has none.
const sandboxStartsSQL = `WITH kinds AS (
  SELECT kind FROM (VALUES ('sbom'), ('image_sbom'), ('native_lockfile')) known (kind)
  UNION SELECT kind FROM sandbox_jobs WHERE kind <> 'native_lockfile_request'),
started AS (
  SELECT kind, max(coalesce(running_at, started_at)) AS at FROM sandbox_jobs WHERE backend_handle IS NOT NULL GROUP BY kind),
starts AS (
  SELECT k.kind, s.at AS started, coalesce(s.at > now() - interval '7 days', false) AS recent,
    count(j.completed_at) AS refused, min(j.completed_at) AS since, max(j.completed_at) AS last,
    coalesce((array_agg(j.failure_reason ORDER BY j.completed_at DESC))[1], '') AS reason
  FROM kinds k LEFT JOIN started s ON s.kind = k.kind
  LEFT JOIN sandbox_jobs j ON j.kind = k.kind AND j.failure_class = 'start_refused' AND j.completed_at > coalesce(s.at, '-infinity')
  GROUP BY k.kind, s.at)
SELECT json_agg(starts ORDER BY kind) FROM starts`

// sandboxKinds are the names of the kinds of sandboxes for an operator.
var sandboxKinds = map[string]string{
	"sbom":            "dependency scan of a repository",
	"image_sbom":      "scan of a container image",
	"native_lockfile": "lockfile of a dependency fix",
}

// sandboxStarts is what the database knows about the starts of one kind of
// sandbox. Recent tells that the last one that started, at Started, did so in the
// last 7 days. Refused counts the starts that were refused after it.
type sandboxStarts struct {
	Kind    string     `json:"kind"`
	Started *time.Time `json:"started"`
	Recent  bool       `json:"recent"`
	Refused int        `json:"refused"`
	Since   time.Time  `json:"since"`
	Last    time.Time  `json:"last"`
	Reason  string     `json:"reason"`
}

func readSandboxStarts(ctx context.Context, box *toolbox, values *chartValues) ([]sandboxStarts, error) {
	var out bytes.Buffer
	args := append([]string{"-XAtq", "-v", "ON_ERROR_STOP=1", "-c", sandboxStartsSQL}, databaseArgs(values, values.Advanced.PostgreSQL.Databases.App)...)
	if err := box.psql(ctx, nil, &out, args...); err != nil {
		return nil, fmt.Errorf("read the starts of the sandboxes: %w", err)
	}

	var starts []sandboxStarts
	if err := json.Unmarshal(out.Bytes(), &starts); err != nil {
		return nil, fmt.Errorf("decode the starts of the sandboxes: %w", err)
	}
	return starts, nil
}

// checkSandboxStarts warns when the release refused the last start of any kind of
// sandbox, because it could not prove the isolation. It is not a failure: after a
// correction, the row stays until a sandbox of that kind starts.
func checkSandboxStarts(ctx context.Context, box *toolbox, values *chartValues, r *report) {
	if !values.runsSandboxes() {
		r.skip(sandboxStartsCheck, noSandboxes)
		return
	}
	starts, err := readSandboxStarts(ctx, box, values)
	if err != nil {
		r.add(checkResult{check: sandboxStartsCheck, status: statusWarn, detail: err.Error(), fix: "run the command again; the postgres checks show a database that does not answer"})
		return
	}
	r.add(sandboxStartsResult(starts))
}

func sandboxStartsResult(starts []sandboxStarts) checkResult {
	var refused, started, unknown []string
	for _, s := range starts {
		kind := firstNonEmpty(sandboxKinds[s.Kind], printableLine(s.Kind))
		switch {
		case s.Refused > 0:
			refused = append(refused, fmt.Sprintf("%s: refused since %s (%d times, the last at %s): %s", kind, s.Since.UTC().Format(time.RFC3339), s.Refused,
				s.Last.UTC().Format(time.RFC3339), firstNonEmpty(truncate(redact.Text(printableLine(s.Reason)), maxRefusedReason), "no reason recorded")))
		case s.Recent:
			started = append(started, kind+": started at "+s.Started.UTC().Format(time.RFC3339))
		default:
			unknown = append(unknown, kind+": unknown, no start in the last 7 days")
		}
	}

	result := checkResult{check: sandboxStartsCheck, status: statusPass, detail: strings.Join(slices.Concat(refused, started, unknown), "; ")}
	switch {
	case len(refused) > 0:
		result.status = statusWarn
		result.detail = "the release refuses sandboxes, so this work does not finish. " + result.detail
		result.fix = "correct the cause that the reason names; nullify selfhosted doctor tests the runtime class and the network policies (" + sandboxIsolationCheck + ", " + cniCheck + "). Then start that work again: this row stays until a sandbox of each named kind starts"
	case len(started) == 0:
		result.status = statusNotChecked
		result.fix = "start a dependency scan, then run the command again"
	}
	return result
}
