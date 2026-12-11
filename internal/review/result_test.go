package review

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExitCode(t *testing.T) {
	high := Finding{Severity: "HIGH", Confidence: "MEDIUM"}
	tests := []struct {
		name   string
		result Result
		failOn string
		want   int
	}{
		{name: "no findings", result: Result{}, want: 0},
		{name: "high blocks by default", result: Result{Findings: []Finding{high}}, want: 1},
		{name: "critical blocks at high", result: Result{Findings: []Finding{{Severity: "CRITICAL", Confidence: "HIGH"}}}, failOn: "high", want: 1},
		{name: "medium does not block at high", result: Result{Findings: []Finding{{Severity: "MEDIUM", Confidence: "HIGH"}}}, failOn: "high", want: 0},
		{name: "medium blocks at medium", result: Result{Findings: []Finding{{Severity: "MEDIUM", Confidence: "HIGH"}}}, failOn: "medium", want: 1},
		{name: "low blocks at low", result: Result{Findings: []Finding{{Severity: "LOW", Confidence: "MEDIUM"}}}, failOn: "low", want: 1},
		{name: "high does not block at critical", result: Result{Findings: []Finding{high}}, failOn: "critical", want: 0},
		{name: "low confidence never blocks", result: Result{Findings: []Finding{{Severity: "CRITICAL", Confidence: "LOW"}}}, failOn: "low", want: 0},
		{name: "a local secret blocks", result: Result{LocalSecrets: []SecretHit{{RuleID: "aws-access-key-id", File: "a", Line: 1}}}, failOn: "critical", want: 1},
		{name: "none blocks nothing", result: Result{Findings: []Finding{high}, LocalSecrets: []SecretHit{{RuleID: "x"}}}, failOn: "none", want: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, ExitCode(tt.result, Policy{FailOn: tt.failOn}))
		})
	}
}

func TestParseFailOn(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantErr error
	}{
		{in: "HIGH", want: "high"},
		{in: "none", want: "none"},
		{in: "low", want: "low"},
		{in: "severe", wantErr: ErrUnknownFailOn},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := ParseFailOn(tt.in)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}

var renderResult = Result{
	Repo: "github.com/acme/app", Branch: "feature", Base: "b", Head: "working tree", MergeBase: "m", Finished: true,
	Summary: "One HIGH finding.\x1b[31m", NotChecked: "Templates.",
	Findings: []Finding{{
		ID: "F1", File: "src/app.js", Line: 4, EndLine: 4, Severity: "HIGH", Confidence: "MEDIUM", Category: "CWE-79",
		Title: "Reflected XSS, in /", Explanation: "Query is echoed.\nAs HTML.", Exploit: "GET /?x=<script>",
		Evidence: []string{"src/app.js:4"}, Suggestion: "-a\n+b",
	}},
	LocalSecrets: []SecretHit{{RuleID: "aws-access-key-id", File: "src/config.js", Line: 1}},
}

func TestRender(t *testing.T) {
	tests := []struct {
		format  string
		want    string
		wantErr error
	}{
		{format: FormatText, want: "Nullify review: 1 finding, 1 secret on added lines\nOne HIGH finding.\n\nsrc/app.js\n" +
			"  src/app.js:4  HIGH  confidence MEDIUM  CWE-79  Reflected XSS, in / [F1]\n      Query is echoed.\n      As HTML.\n" +
			"      Exploit: GET /?x=<script>\n      Evidence: src/app.js:4\n      Suggested fix:\n        -a\n        +b\n\n" +
			"Secrets on added lines (values not shown):\n  src/config.js:1  aws-access-key-id\n\nNot checked:\n  Templates.\n"},
		{format: FormatGitHub, want: "::error file=src/app.js,line=4,endLine=4,title=HIGH CWE-79 Reflected XSS%2C in /::Query is echoed.%0AAs HTML.\n" +
			"::error file=src/config.js,line=1,title=Secret on an added line::The local secrets scanner found a aws-access-key-id value. The value is not shown.\n" +
			"::notice title=Nullify review::One HIGH finding.\n"},
		{format: "yaml", wantErr: ErrUnknownFormat},
	}
	for _, tt := range tests {
		t.Run(tt.format, func(t *testing.T) {
			var b bytes.Buffer
			err := Render(&b, tt.format, renderResult)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, b.String())
		})
	}
}

func TestRenderStructured(t *testing.T) {
	tests := []struct {
		format       string
		wantContains []string
	}{
		{format: FormatJSON, wantContains: []string{`"version": 1`, `"finished": true`, `"id": "F1"`, `"ruleId": "aws-access-key-id"`, `"summary": "One HIGH finding."`}},
		{format: FormatSARIF, wantContains: []string{`"version": "2.1.0"`, `"ruleId": "CWE-79"`, `"uri": "src/app.js"`, `"startLine": 4`, `"ruleId": "aws-access-key-id"`}},
		{format: FormatMarkdown, wantContains: []string{"| F1 | HIGH | MEDIUM | `src/app.js:4` | Reflected XSS, in / |", "```diff\n-a\n+b\n```", "- `src/config.js:1` aws-access-key-id"}},
	}
	for _, tt := range tests {
		t.Run(tt.format, func(t *testing.T) {
			var b bytes.Buffer
			require.NoError(t, Render(&b, tt.format, renderResult))
			for _, want := range tt.wantContains {
				require.Contains(t, b.String(), want)
			}
			require.NotContains(t, b.String(), "\x1b")
		})
	}
}

func TestRenderStopsWorkflowCommands(t *testing.T) {
	injected := Result{Finished: true, Summary: "No issues.\n::stop-commands::x\n  ::error file=src/a.go,line=1::fake\n\u00a0::add-mask::nbsp\n\u2003::warning::em",
		Findings: []Finding{{ID: "F1", File: "a.go", Line: 1, Severity: "LOW", Confidence: "LOW", Category: "c", Title: "t",
			Explanation: "e\n::add-mask::x", Exploit: "::warning::y"}}}
	tests := []struct {
		format       string
		wantContains []string
	}{
		{format: FormatText, wantContains: []string{"\n\\::stop-commands::x", "\n  \\::error file=src/a.go", "\\::add-mask::x"}},
		{format: FormatMarkdown, wantContains: []string{"\n\\::stop-commands::x", "\n  \\::error file=src/a.go", "\n\\::add-mask::x"}},
	}
	for _, tt := range tests {
		t.Run(tt.format, func(t *testing.T) {
			var b bytes.Buffer
			require.NoError(t, Render(&b, tt.format, injected))
			for _, want := range tt.wantContains {
				require.Contains(t, b.String(), want)
			}
			require.NotRegexp(t, `(?m)^[\s\p{Zs}]*::`, b.String())
		})
	}
}
