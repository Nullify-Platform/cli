package pkgpolicy

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRuling(t *testing.T) {
	tests := []struct {
		status     Status
		wantRuling Ruling
		wantSource string
	}{
		{status: StatusAllowed, wantRuling: RulingAllow, wantSource: SourcePolicy},
		{status: StatusBlocked, wantRuling: RulingDeny, wantSource: SourcePolicy},
		{status: StatusNoPolicy, wantRuling: RulingWarn, wantSource: SourceNoPolicy},
		{status: StatusNotCovered, wantRuling: RulingWarn, wantSource: SourceNotCovered},
		{status: StatusUnverified, wantRuling: RulingUnknown, wantSource: SourceUnverified},
		{status: StatusUnchecked, wantRuling: RulingUnknown, wantSource: SourceUnavailable},
	}
	for _, tt := range tests {
		t.Run(tt.status.String(), func(t *testing.T) {
			v := Verdict{Status: tt.status}

			require.Equal(t, tt.wantRuling, v.Ruling())
			require.Equal(t, tt.wantSource, v.Source())
		})
	}
}

func TestReportRulingAndGates(t *testing.T) {
	report := func(statuses ...Status) Report {
		var r Report
		for _, s := range statuses {
			r.Verdicts = append(r.Verdicts, Verdict{Status: s})
		}
		return r
	}
	tests := []struct {
		name        string
		report      Report
		wantRuling  Ruling
		wantOutcome Outcome
		wantGates   map[Unavailable]Gate
	}{
		{name: "nothing to check", report: report(), wantRuling: RulingAllow, wantOutcome: OutcomeAllowed,
			wantGates: map[Unavailable]Gate{UnavailableWarn: GateAllow, UnavailableAsk: GateAllow, UnavailableDeny: GateAllow}},
		{name: "allowed", report: report(StatusAllowed), wantRuling: RulingAllow, wantOutcome: OutcomeAllowed,
			wantGates: map[Unavailable]Gate{UnavailableWarn: GateAllow, UnavailableAsk: GateAllow, UnavailableDeny: GateAllow}},
		{name: "not covered follows unavailable policy", report: report(StatusAllowed, StatusNotCovered), wantRuling: RulingWarn, wantOutcome: OutcomeAllowed,
			wantGates: map[Unavailable]Gate{UnavailableWarn: GateWarn, UnavailableAsk: GateAsk, UnavailableDeny: GateDeny}},
		{name: "no policy follows unavailable policy", report: report(StatusNoPolicy), wantRuling: RulingWarn, wantOutcome: OutcomeAllowed,
			wantGates: map[Unavailable]Gate{UnavailableWarn: GateWarn, UnavailableAsk: GateAsk, UnavailableDeny: GateDeny}},
		{name: "could not check", report: report(StatusAllowed, StatusUnchecked), wantRuling: RulingUnknown, wantOutcome: OutcomeUnchecked,
			wantGates: map[Unavailable]Gate{UnavailableWarn: GateWarn, UnavailableAsk: GateAsk, UnavailableDeny: GateDeny}},
		{name: "a git source", report: report(StatusAllowed, StatusUnverified), wantRuling: RulingUnknown, wantOutcome: OutcomeUnchecked,
			wantGates: map[Unavailable]Gate{UnavailableWarn: GateAsk, UnavailableAsk: GateAsk, UnavailableDeny: GateDeny}},
		{name: "blocked wins", report: report(StatusUnverified, StatusBlocked, StatusNoPolicy), wantRuling: RulingDeny, wantOutcome: OutcomeBlocked,
			wantGates: map[Unavailable]Gate{UnavailableWarn: GateDeny, UnavailableAsk: GateDeny, UnavailableDeny: GateDeny}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gates := map[Unavailable]Gate{}
			for _, u := range []Unavailable{UnavailableWarn, UnavailableAsk, UnavailableDeny} {
				gates[u] = tt.report.HookGate(u)
			}

			require.Equal(t, tt.wantRuling, tt.report.Ruling())
			require.Equal(t, tt.wantOutcome, tt.report.Outcome())
			require.Equal(t, tt.wantGates, gates)
		})
	}
}

func TestReportJSON(t *testing.T) {
	rep := Report{NoPolicyNote: false, Verdicts: []Verdict{
		{Package: Package{Ecosystem: EcosystemNPM, Name: "event-stream", Spec: "3.3.6", Version: "3.3.6"}, Status: StatusBlocked,
			Action: "block", Rule: "malware", Reason: "Known malicious release.", Requestable: true,
			OpenRequest: &OpenRequest{RequestID: "r1", State: "pending", URL: "https://app.nullify.ai/pkgfirewall/requests/r1"}},
		{Package: Package{Ecosystem: EcosystemNPM, Name: "lodash", Version: "4.17.21"}, Status: StatusAllowed, Action: "allow",
			Resolved: "latest on the public registry"},
		{Package: Package{Ecosystem: EcosystemNPM, Name: "github:evil/x", Problem: problemNotRegistry}, Status: StatusUnverified,
			Problem: problemNotRegistry},
		{Package: Package{Ecosystem: EcosystemGo, Name: "golang.org/x/text", Spec: "v0.20.0", Version: "v0.20.0"}, Status: StatusNotCovered},
	}}
	var got bytes.Buffer

	require.NoError(t, rep.WriteJSON(&got))

	want, err := os.ReadFile(filepath.Join("testdata", "report.golden.json"))
	require.NoError(t, err)
	require.Equal(t, string(want), got.String())
}
