package operator

import (
	"io"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAlertReceiverAnswer(t *testing.T) {
	for answer, want := range map[string][]string{
		"slack:alerts":                  {"slackWebhookSecret", "alerts"},
		"pagerduty:ops.pager":           {"pagerdutySecret", "ops.pager"},
		"webhook:relay":                 {"webhookSecret", "relay"},
		"":                              nil,
		"alerts":                        nil,
		"slack:":                        nil,
		"email:ops@acme.example":        nil,
		"slack:https://hooks.slack.com": nil,
	} {
		option, secret, ok := (&answers{alertReceiver: answer}).alertReceiverSecret()
		require.Equal(t, want != nil, ok, answer)
		if ok {
			require.Equal(t, want, []string{option, secret}, answer)
		}
	}
}

func TestCheckAlertReceivers(t *testing.T) {
	none := map[string]alertReceiver{"critical": {}, "warning": {}}
	slack := map[string]alertReceiver{"critical": {SlackWebhookSecret: "alerts"}}
	tests := []struct {
		name         string
		mode         string
		receivers    map[string]alertReceiver
		closed       bool
		allowedCIDRs []string
		want         []string
	}{
		{name: "a chart without receivers", mode: "bundled"},
		{name: "your own observability", mode: "otlp", receivers: none},
		{name: "no receiver", mode: "bundled", receivers: none, want: []string{statusWarn}},
		{name: "a receiver", mode: "bundled", receivers: slack, want: []string{statusPass}},
		{name: "an email receiver for warnings", mode: "bundled", receivers: map[string]alertReceiver{"warning": {Email: []string{"ops@acme.example"}}}, want: []string{statusPass}},
		{name: "a receiver behind closed egress", mode: "bundled", receivers: slack, closed: true, want: []string{statusWarn}},
		{name: "closed egress with a CIDR", mode: "bundled", receivers: slack, closed: true, allowedCIDRs: []string{"10.0.0.0/24"}, want: []string{statusPass}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			open := !tt.closed
			values := &chartValues{}
			values.Observability.Mode = tt.mode
			values.Observability.Alerting.Enabled, values.Observability.Alerting.Receivers = true, tt.receivers
			np := &values.Advanced.NetworkPolicy
			np.Enabled, np.AllowExternalEgress, np.AllowedEgressCIDRs = true, &open, tt.allowedCIDRs

			r := &report{out: io.Discard}
			checkAlertReceivers(values, r)

			var got []string
			for _, result := range r.results {
				got = append(got, result.status)
			}
			require.Equal(t, tt.want, got)
		})
	}
}
