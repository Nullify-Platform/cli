package lsp

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

const sqlFinding = `{"id":"01SQL","type":"Code","title":"tainted-sql","aiTitle":"SQL injection in [login]","severity":"HIGH",
"priorityLabel":"MEDIUM","effectivePriority":"URGENT","filePath":".\\src\\app.py","startLine":3,"endLine":4,"line":9,"cwe":"CWE-89",
"summary":"User input reaches <b>the query</b>.","triageEnd":"2026-01-02T00:00:00Z","commitHash":"0123456789abcdef0123456789abcdef01234567"}`

func TestReadFinding(t *testing.T) {
	sql := Finding{
		Type: "sast", ID: "01SQL", Title: "SQL injection in [login]", Priority: "URGENT", Severity: "high", Path: "src/app.py", StartLine: 3, EndLine: 4,
		label: "Code", cwe: "CWE-89", summary: "User input reaches <b>the query</b>.", commit: "0123456789abcdef0123456789abcdef01234567", triaged: true,
	}
	tests := []struct {
		name, row string
		want      Finding
		wantOK    bool
	}{
		{"complete", sqlFinding, sql, true},
		{
			"little known", `{"id":"p1","type":"Dependencies","packageFilePath":"/web/package.json","line":-4,"package":"left-pad","severity":"odd","cwe":"none","commit":"main"}`,
			Finding{Type: "sca_dependencies", ID: "p1", Title: "Untitled finding", Priority: "UNKNOWN", Severity: "unknown", Path: "web/package.json", label: "Dependency", packageName: "left-pad"}, true,
		},
		{
			"outside the repository", `{"id":"p2","type":"Code","title":"a\u202eb","filePath":"../../etc/passwd","startLine":5}`,
			Finding{Type: "sast", ID: "p2", Title: "ab", Priority: "UNKNOWN", Severity: "unknown", StartLine: 5, EndLine: 5, label: "Code"}, true,
		},
		{"allowlisted", `{"id":"a","type":"Code","isAllowlisted":true}`, Finding{}, false},
		{"false positive", `{"id":"a","type":"Code","isFalsePositive":true}`, Finding{}, false},
		{"resolved", `{"id":"a","type":"Code","isResolved":true}`, Finding{}, false},
		{"archived", `{"id":"a","type":"Code","isArchived":true}`, Finding{}, false},
		{"unknown type", `{"id":"a","type":"Weather"}`, Finding{}, false},
		{"unusable id", `{"id":"a/../b","type":"Code"}`, Finding{}, false},
		{"wrong shape", `[1]`, Finding{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := readFinding(json.RawMessage(tt.row))
			require.Equal(t, tt.wantOK, ok)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestFindingText(t *testing.T) {
	complete, _ := readFinding(json.RawMessage(sqlFinding))
	complete.URL = "https://app.nullify.ai/findings?id=01SQL"
	tests := []struct {
		name            string
		finding         Finding
		level           int
		message         string
		markdown, plain string
	}{
		{
			"triaged", complete, levelError, "Urgent, high severity: SQL injection in [login] (CWE-89)",
			"**Nullify: SQL injection in \\[login\\]**\n\nPriority\\: Urgent  \nSeverity\\: High  \nType\\: Code, CWE\\-89\n\n" +
				"User input reaches \\<b\\>the query\\</b\\>\\.\n\n[Open in Nullify](https://app.nullify.ai/findings?id=01SQL)",
			"Nullify: SQL injection in [login]\n\nPriority: Urgent\nSeverity: High\nType: Code, CWE-89\n\nUser input reaches <b>the query</b>.\n\n" +
				"https://app.nullify.ai/findings?id=01SQL",
		},
		{
			"not triaged", Finding{Title: "Old package", Priority: "UNKNOWN", Severity: "low", label: "Dependency", packageName: "left-pad"}, levelInformation,
			"Not triaged, low severity: Old package",
			"**Nullify: Old package**\n\nPriority\\: Not triaged  \nSeverity\\: Low  \nType\\: Dependency, package left\\-pad\n\nNullify has not finished triaging this finding.",
			"Nullify: Old package\n\nPriority: Not triaged\nSeverity: Low\nType: Dependency, package left-pad\n\nNullify has not finished triaging this finding.",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.level, tt.finding.level())
			require.Equal(t, tt.message, tt.finding.message())
			require.Equal(t, tt.markdown, tt.finding.hover(true))
			require.Equal(t, tt.plain, tt.finding.hover(false))
		})
	}
}

func TestReport(t *testing.T) {
	finding, _ := readFinding(json.RawMessage(sqlFinding))
	const facts = "- Priority\\: Urgent\n- Severity\\: High\n- Type\\: Code, CWE\\-89\n- File\\: src/app\\.py\\:3\n\n"
	tests := []struct {
		name, data, markdown, short string
	}{
		{
			"triage of a finding",
			`{"finding":{"triage":{"title":"Login runs user input","descriptionSummary":"The name goes into the query.","exploitability":{"label":"VERY_HIGH","title":"Public","confidence":"HIGH","unknowns":["rate limits"]},"impact":7,"investigationConfidence":"MEDIUM","investigationUnknowns":["the staging host"],"agentThoughts":"internal"}}}`,
			"# Login runs user input\n\n" + facts + "## What Nullify found\n\nThe name goes into the query\\.\n\n## Exploitability\n\nVery high\\: Public\n\nConfidence\\: high\\.\n\n- Not known\\: rate limits\n\n" +
				"## How sure Nullify is\n\nInvestigation confidence\\: medium\\.\n\n- Not checked\\: the staging host\n",
			"Login runs user input\n\nThe name goes into the query.",
		},
		{
			"no triage yet", `{"triageStatus":"running"}`,
			"# SQL injection in \\[login\\]\n\n" + facts + "## Summary\n\nUser input reaches \\<b\\>the query\\</b\\>\\.\n",
			"SQL injection in [login]\n\nUser input reaches <b>the query</b>.",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := buildReport(finding, json.RawMessage(tt.data))
			require.Equal(t, tt.markdown, got.markdown(""))
			require.Equal(t, tt.short, got.short(""))
		})
	}
}
