package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSummarizeFindingsResponse(t *testing.T) {
	tests := []struct {
		name     string
		body     string
		expected string
	}{
		{
			name:     "scanner envelope with findings",
			body:     `{"findings":[{"id":"f1"},{"id":"f2"}],"numItems":2,"nextToken":""}`,
			expected: "findings present",
		},
		{
			name:     "scanner envelope with one finding",
			body:     `{"findings":[{"id":"f1"}],"numItems":1,"nextToken":""}`,
			expected: "findings present",
		},
		{
			name:     "bughunt envelope omits numItems",
			body:     `{"findings":[{"id":"f1"},{"id":"f2"},{"id":"f3"}]}`,
			expected: "findings present",
		},
		{
			name:     "empty scanner envelope",
			body:     `{"findings":[],"numItems":0,"nextToken":""}`,
			expected: "no findings",
		},
		{
			name:     "empty object",
			body:     `{}`,
			expected: "unreadable response",
		},
		{
			name:     "invalid json",
			body:     `nope`,
			expected: "unreadable response",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := summarizeFindingsResponse(tt.body)
			require.Equal(t, tt.expected, result)
		})
	}
}

func TestStatusOverviewCountsPushedFindingsOnly(t *testing.T) {
	var target, sent string
	c := testAPIClient(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		target, sent = r.URL.String(), string(body)
		_, _ = io.WriteString(w, `{"overviewType":{}}`)
	})

	got, err := fetchStatusOverview(context.Background(), http.DefaultClient, c.BaseURL, "?githubOwnerId=42")

	require.NoError(t, err)
	require.JSONEq(t, `{"overviewType":{}}`, got)
	require.Equal(t, "/admin/metrics/overview?githubOwnerId=42", target)
	require.JSONEq(t, `{"query":{"isPushWorkflow":true}}`, sent)
}

func TestAllScannerEndpoints(t *testing.T) {
	endpoints := allScannerEndpoints()
	require.Len(t, endpoints, 7)

	names := make([]string, len(endpoints))
	for i, ep := range endpoints {
		names[i] = ep.name
	}
	require.Contains(t, names, "sast")
	require.Contains(t, names, "pentest")
	require.Contains(t, names, "bughunt")
}

func TestFilterEndpointsByType(t *testing.T) {
	endpoints := allScannerEndpoints()

	filtered := filterEndpointsByType(endpoints, "sast")
	require.Len(t, filtered, 1)
	require.Equal(t, "sast", filtered[0].name)

	noMatch := filterEndpointsByType(endpoints, "nonexistent")
	require.Nil(t, noMatch)
}

func TestPrintStatusTable(t *testing.T) {
	tests := []struct {
		name     string
		overview string
		scanners []scannerStatusOutput
		want     string
	}{
		{
			name: "types by total, repositories by name and scanners",
			overview: `{"overviewType":{"api":{"value":""},"code":{"value":"Code","urgent":2,"important":1,"thisMonth":5},` +
				`"dependency":{"value":"Dependencies","urgent":1,"negligible":7,"thisMonth":9}},` +
				`"overviewRepos":[{"value":"payments-api\u001b[2J","urgent":3,"thisMonth":4}],` +
				`"triagedFindings":{"thisMonth":12},"triageableFindings":{"thisMonth":14},"falsePositives":{"thisMonth":2},` +
				`"openPastSLAFindings":{"thisMonth":1},"openWithSLAFindings":{"thisMonth":6},"autofixMerged":{"thisMonth":3},` +
				`"appName":[{"value":"01KXH83DVSSCRA1PF9NCJ99K9A","urgent":64}]}`,
			scanners: []scannerStatusOutput{{Name: "sast", Summary: "findings present"}, {Name: "cspm", Error: "API error 403"}},
			want: "Findings this month by type\n" +
				"TYPE          URGENT  IMPORTANT  NEGLIGIBLE  UNPRIORITISED  TOTAL\n" +
				"Dependencies  1       0          7           0              9\n" +
				"Code          2       1          0           0              5\n" +
				"\n" +
				"Triaged: 12 of 14 findings\n" +
				"False positives: 2\n" +
				"Open past SLA: 1 of 6 findings with an SLA\n" +
				"Autofix pull requests merged: 3\n" +
				"\n" +
				"Repositories with the most urgent findings\n" +
				"REPOSITORY    URGENT  IMPORTANT  NEGLIGIBLE  UNPRIORITISED  TOTAL\n" +
				"payments-api  3       0          0           0              4\n" +
				"\n" +
				"Scanners\n" +
				"SCANNER  STATUS\n" +
				"sast     findings present\n" +
				"cspm     error: API error 403\n",
		},
		{
			name:     "an empty overview",
			overview: `{}`,
			want: "Findings this month by type\nNo findings\n\nTriaged: 0 of 0 findings\nFalse positives: 0\n" +
				"Open past SLA: 0 of 0 findings with an SLA\nAutofix pull requests merged: 0\n\n" +
				"Repositories with the most urgent findings\nNo findings\n\nScanners\nSCANNER  STATUS\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var overview any
			require.NoError(t, json.Unmarshal([]byte(tt.overview), &overview))
			var buf bytes.Buffer

			err := printStatusTable(&buf, securityStatusOutput{Overview: overview, Scanners: tt.scanners})

			require.ErrorIs(t, err, nil)
			require.Equal(t, tt.want, buf.String())
		})
	}
}
