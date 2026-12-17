package operator

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestAlertStateResult(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	recent, old := now.Add(-5*time.Minute), now.Add(-21*time.Minute)
	ended := alertRecord{Rule: "api-errors", Severity: "critical", StartedAt: old, EndedAt: &recent}
	tests := []struct {
		name       string
		state      alertState
		wantStatus string
		wantDetail string
	}{
		{name: "nothing received", state: alertState{Now: now}, wantStatus: statusWarn, wantDetail: "has sent no alert status yet"},
		{name: "silent", state: alertState{Now: now, LastReceivedAt: &old}, wantStatus: statusWarn, wantDetail: "since 2026-12-17T11:39:00Z"},
		{name: "ended alert", state: alertState{Now: now, LastReceivedAt: &recent, Alerts: []alertRecord{ended}}, wantStatus: statusPass, wantDetail: "no alert fires"},
		{name: "firing", state: alertState{Now: now, LastReceivedAt: &recent, Alerts: []alertRecord{{Rule: "disk-full", Severity: "warning", StartedAt: old}, ended}},
			wantStatus: statusWarn, wantDetail: "1 firing: disk-full (warning, since 2026-12-17T11:39:00Z)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.state.result()

			require.Equal(t, tt.wantStatus, got.status)
			require.Contains(t, got.detail, tt.wantDetail)
		})
	}
}

func TestReadAlerts(t *testing.T) {
	calls := fakeTools(t, []response{{match: "kubectl*exec*psql*",
		out: `{"now":"2026-12-17T12:00:00.5+00:00","lastReceivedAt":"2026-12-17T11:58:00+00:00","alerts":[{"rule":"disk-full","severity":"warning","startedAt":"2026-12-17T11:00:00+00:00","endedAt":null}]}`}})
	values := &chartValues{}
	values.Advanced.PostgreSQL.Databases.App = "appdb"
	box := &toolbox{k: testKube(), pod: "box"}

	state, err := readAlerts(t.Context(), box, values)

	require.NoError(t, err)
	require.Equal(t, statusWarn, state.result().status)
	require.Equal(t, "disk-full", state.Alerts[0].Rule)
	require.Contains(t, strings.Join(loggedCalls(t, calls), "\n"), "--dbname=appdb")
}

func TestAlertStatusKeyIsOptional(t *testing.T) {
	values := &chartValues{}
	values.Observability.Mode = "bundled"
	plans := secretPlans(values, "acme", "nullify")
	plan := plans[len(plans)-1]
	existing := map[string][]byte{"admin-user": []byte("admin"), "admin-password": []byte("secret")}

	added, err := plan.missing(existing)

	require.NoError(t, err)
	require.Empty(t, plan.problems(existing))
	require.Regexp(t, "^[A-Za-z0-9]{48}$", string(added[alertStatusKey]))
}

func TestAlertsWithoutReceiversAreASetupHint(t *testing.T) {
	now := time.Date(2026, 12, 17, 8, 0, 0, 0, time.UTC)
	unset := alertRecord{Rule: receiversUnsetRule, Severity: "warning", StartedAt: now.Add(-time.Hour)}
	state := alertState{Now: now, LastReceivedAt: &now, Alerts: []alertRecord{unset}}

	require.Equal(t, statusPass, state.result().status)
	require.True(t, state.receiversUnset())

	state.Alerts[0].EndedAt = &now
	require.False(t, state.receiversUnset())
}
