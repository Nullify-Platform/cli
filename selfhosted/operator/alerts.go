package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	alertsCheck = "alerts"
	// alertsSilentAfter is how long Grafana can send nothing. Its watchdog rule
	// sends every five minutes.
	alertsSilentAfter = 20 * time.Minute
	alertStatusKey    = "alert-status-token"
	// receiversUnsetRule fires while the values name no receiver for alerts.
	receiversUnsetRule = "nfy-alert-routing-unset"
)

// alertsSQL reads the last delivery of Grafana, and the rule, severity and
// times of each alert. The heartbeat rule always fires and is no alert.
const alertsSQL = `SELECT json_build_object(
  'now', now(),
  'lastReceivedAt', (SELECT max(last_received_at) FROM selfhosted_alert),
  'alerts', (SELECT coalesce(json_agg(json_build_object('rule', rule_id, 'severity', severity, 'startedAt', started_at, 'endedAt', ended_at)
    ORDER BY ended_at DESC NULLS FIRST, started_at DESC), '[]'::json) FROM selfhosted_alert WHERE severity <> 'heartbeat'))`

// alertState is what the database knows about the alerts of the bundled
// Grafana. Now is the time of the database server.
type alertState struct {
	Now            time.Time     `json:"now"`
	LastReceivedAt *time.Time    `json:"lastReceivedAt"`
	Alerts         []alertRecord `json:"alerts"`
}

type alertRecord struct {
	Rule      string     `json:"rule"`
	Severity  string     `json:"severity"`
	StartedAt time.Time  `json:"startedAt"`
	EndedAt   *time.Time `json:"endedAt"`
}

func readAlerts(ctx context.Context, box *toolbox, values *chartValues) (alertState, error) {
	var out bytes.Buffer
	args := append([]string{"-XAtq", "-v", "ON_ERROR_STOP=1", "-c", alertsSQL}, databaseArgs(values, values.Advanced.PostgreSQL.Databases.App)...)
	if err := box.psql(ctx, nil, &out, args...); err != nil {
		return alertState{}, fmt.Errorf("read the alerts: %w", err)
	}

	var state alertState
	if err := json.Unmarshal(out.Bytes(), &state); err != nil {
		return alertState{}, fmt.Errorf("decode the alerts: %w", err)
	}
	return state, nil
}

// checkAlerts reports the alerts that fire, and a Grafana that does not reach
// the API. An alert is a warning here: the other checks decide whether the
// release serves.
func checkAlerts(ctx context.Context, box *toolbox, values *chartValues, r *report) {
	if !values.facts.AlertsTable {
		return
	}
	state, err := readAlerts(ctx, box, values)
	if err != nil {
		r.add(checkResult{check: alertsCheck, status: statusWarn, detail: err.Error(), fix: "run nullify selfhosted health again; the postgres checks show a database that does not answer"})
		return
	}
	r.add(state.result())
	if state.receiversUnset() {
		r.add(checkResult{check: "alert receivers", status: statusWarn, detail: "no receiver is set, so alerts show only in Grafana and in the settings of Nullify",
			fix: "set an email, Slack, PagerDuty or webhook receiver in observability.alerting.receivers"})
	}
}

// receiversUnset reports whether the rule fires that says that the values name
// no receiver. It is a setup hint and no fault of the install.
func (s alertState) receiversUnset() bool {
	return slices.ContainsFunc(s.Alerts, func(alert alertRecord) bool { return alert.Rule == receiversUnsetRule && alert.EndedAt == nil })
}

func (s alertState) result() checkResult {
	if s.LastReceivedAt == nil || s.Now.Sub(*s.LastReceivedAt) > alertsSilentAfter {
		detail := "Grafana has sent no alert status yet"
		if s.LastReceivedAt != nil {
			detail = "Grafana has sent no alert status since " + s.LastReceivedAt.UTC().Format(time.RFC3339)
		}
		return checkResult{check: alertsCheck, status: statusWarn, detail: detail + ": alerts that fire now are not shown here",
			fix: "after an install or upgrade wait 10 minutes; then read nullify selfhosted logs grafana, and check that the Grafana Secret has the key " +
				alertStatusKey + ": nullify selfhosted secrets init --apply adds it to the Secret that the CLI made, and for advanced.observability.bundled.grafana.adminSecret add 48 letters and digits yourself"}
	}

	var firing []string
	for _, alert := range s.Alerts {
		if alert.EndedAt == nil && alert.Rule != receiversUnsetRule {
			firing = append(firing, fmt.Sprintf("%s (%s, since %s)", alert.Rule, alert.Severity, alert.StartedAt.UTC().Format(time.RFC3339)))
		}
	}
	if len(firing) == 0 {
		return checkResult{check: alertsCheck, status: statusPass, detail: "no alert fires"}
	}
	return checkResult{check: alertsCheck, status: statusWarn, detail: fmt.Sprintf("%d firing: %s", len(firing), strings.Join(firing, ", ")),
		fix: "open the rule in Grafana: its description has the steps"}
}

// alerts adds the rule, severity and times of each alert of the last 30 days.
func (b *bundle) alerts(ctx context.Context) {
	const path = "alerts.json"
	values, err := installedRelease(ctx, b.k)
	if err != nil {
		b.fail(path, err)
		return
	}
	if !values.facts.AlertsTable {
		return
	}

	box, err := startToolboxMode(ctx, b.k, values, toolboxOperator)
	if err != nil {
		b.fail(path, err)
		return
	}
	defer box.stop(ctx)
	state, err := readAlerts(ctx, box, values)
	if err != nil {
		b.fail(path, err)
		return
	}

	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		b.fail(path, err)
		return
	}
	b.read = true
	b.add(path, redactSupportBundleOutput(data))
}
