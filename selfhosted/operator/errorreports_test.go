package operator

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestErrorReportStateResult(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	recent, first, old := now.Add(-5*time.Minute), now.Add(-50*time.Minute), now.Add(-8*24*time.Hour)
	tests := []struct {
		name       string
		state      errorReportState
		wantStatus string
		wantDetail string
	}{
		{name: "nothing sent", state: errorReportState{Now: now}, wantStatus: statusPass, wantDetail: "no error report to Nullify in the kept history"},
		{name: "acknowledged", state: errorReportState{Now: now, Newest: &sentErrorReport{SentAt: recent, Acked: true}}, wantStatus: statusPass, wantDetail: "last sent to Nullify at 2026-12-23T11:55:00Z"},
		{name: "the whole report fails", state: errorReportState{Now: now, Newest: &sentErrorReport{SentAt: recent, Error: "nullify answered\n\x1bhttp 400"}, FailingSince: &first},
			wantStatus: statusWarn, wantDetail: "Nullify did not acknowledge every error report, at least since 2026-12-23T11:10:00Z: nullify answered http 400"},
		{name: "some lines refused", state: errorReportState{Now: now, Newest: &sentErrorReport{SentAt: recent, Acked: true, Error: "nullify refused 2 error lines; the first: too long"}},
			wantStatus: statusWarn, wantDetail: "Nullify did not take all of the report of 2026-12-23T11:55:00Z: nullify refused 2 error lines; the first: too long"},
		{name: "refused long ago", state: errorReportState{Now: now, Newest: &sentErrorReport{SentAt: old, Acked: true, Error: "nullify refused 1 error lines"}},
			wantStatus: statusPass, wantDetail: "last sent to Nullify at 2026-12-15T12:00:00Z"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.state.result()

			require.Equal(t, tt.wantStatus, got.status)
			require.Equal(t, tt.wantDetail, got.detail)
		})
	}
}

func TestCheckErrorReportsReadsTheDatabaseOnlyWhenTheReleaseSendsThem(t *testing.T) {
	const enabled = `"telemetry":{"errorReports":{"enabled":true}}`
	const failing = `{"now":"2026-12-23T12:00:00.5+00:00","newest":{"sentAt":"2026-12-23T11:55:00+00:00","acked":false,"error":"nullify answered http 400"},"failingSince":"2026-12-23T11:10:00+00:00"}`
	tests := []struct {
		name      string
		mode      string
		values    string
		answer    response
		wantOut   string
		wantCalls int
	}{
		{name: "a report that Nullify refuses", mode: "remote", values: `{"billing":{` + enabled + `}}`, answer: response{out: failing}, wantOut: "WARN  error reports: Nullify did not acknowledge every error report, at least since 2026-12-23T11:10:00Z: nullify answered http 400", wantCalls: 1},
		{name: "a database that does not answer", mode: "local", values: `{"billing":{` + enabled + `}}`, answer: response{exit: 1}, wantOut: "WARN  error reports: read the error reports to Nullify", wantCalls: 1},
		{name: "billing offline", mode: "offline", values: `{"billing":{` + enabled + `}}`},
		{name: "error reports off", mode: "remote", values: `{"billing":{"telemetry":{"errorReports":{"enabled":false}}}}`},
		{name: "a chart without error reports", mode: "remote", values: `{"billing":{}}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.answer.match = "kubectl*exec*psql*--dbname=appdb*"
			calls := fakeTools(t, []response{tt.answer})
			values := &chartValues{}
			require.NoError(t, json.Unmarshal([]byte(tt.values), values))
			values.facts.BillingMode, values.Advanced.PostgreSQL.Databases.App = tt.mode, "appdb"
			var out bytes.Buffer

			checkErrorReports(t.Context(), &toolbox{k: testKube(), pod: "box"}, values, &report{out: &out})

			require.Contains(t, out.String(), tt.wantOut)
			require.Equal(t, tt.wantCalls, strings.Count(strings.Join(loggedCalls(t, calls), "\n"), "billing_telemetry_sent"))
		})
	}
}
