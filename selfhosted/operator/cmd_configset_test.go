package operator

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestConfigSetTakesTheAnswerOfTheChart previews a change: only the chart decides
// which values work together.
func TestConfigSetTakesTheAnswerOfTheChart(t *testing.T) {
	const (
		values = `{"domain":"nullify.example.com","admin":{"subject":"00000000-0000-0000-0000-000000000009"},"identity":{"mode":"oidc"},"platform":"onprem","webhooks":"direct",` +
			`"postgresql":{"mode":"external","external":{"host":"db.example.com"}},"objectStore":{"mode":"external"},"observability":{"mode":"off"},"advanced":{"install":{"testInstall":true}}`
		noKey    = `,"ai":{"enabled":true,"providers":[{"type":"fireworks","auth":{"apiKeySecret":{"name":"nullify-ai","key":"fireworks-api-key"}}}]}}`
		manifest = "kind: ConfigMap\nmetadata: {name: nullify-operator}\ndata: {facts.json: '{\"publicURL\":{\"ui\":\"https://nullify.example.com\"}}'}\n"
		refusal  = "advanced.pipelineworker.terminationGracePeriodSeconds must be at least 990"
	)
	refused := []response{{match: "helm*--dry-run=client*", exit: 1, stderr: "Error: UPGRADE FAILED: execution error at (nullify/templates/validate.yaml:1:1): " + refusal}}
	for _, tt := range []struct {
		name     string
		values   string
		first    []response
		wantErr  error
		wantText string
	}{
		{name: "admin.subject is the only administrator", values: values + "}", wantText: "<nil>"},
		{name: "the chart refuses the values", values: values + "}", first: refused, wantErr: ErrChartRefuses, wantText: refusal},
		{name: "the refusal of the chart comes before a missing AI key", values: values + noKey, first: refused, wantErr: ErrChartRefuses, wantText: refusal},
		{name: "a missing AI key", values: values + noKey, wantErr: ErrInvalidOption, wantText: "--fireworks-api-key"},
		{name: "helm cannot run", values: values + "}", first: []response{{match: "helm*--dry-run=client*", exit: 1, stderr: "Error: no space left on device"}}, wantErr: ErrCommand, wantText: "no space left on device"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			fakeToolsWithInput(t, append(append(tt.first, response{match: "helm*get manifest*", out: manifest}), healthyRelease(t, tt.values)...))

			_, _, err := runSelfhosted(t, Options{}, "--kube-context", "prod", "config", "set", "features.dast=true", "--chart", "/chart")

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, fmt.Sprint(err), tt.wantText)
		})
	}
}
