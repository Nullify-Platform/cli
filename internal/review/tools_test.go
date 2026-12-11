package review

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/stretchr/testify/require"
)

// reviewFixture changes line 4 of src/app.js and adds src/db.js, which is not tracked yet.
var reviewFixture = repoFixture{worktree: map[string]string{
	"src/app.js": "const express = require('express');\nconst app = express();\n\napp.get('/', (req, res) => res.send(req.query.x));\n\nmodule.exports = app;\n",
	"src/db.js":  "const q = 'select * from users where id = ' + id;\n",
}}

const lowConfidenceCheck = "a HIGH finding at LOW confidence does not block. Say in explanation what you could not verify, or verify it and submit again."

const noSuggestionCheck = "a HIGH finding needs a suggested fix as a unified diff."

func validFinding() findingInput {
	return findingInput{
		File: "src/app.js", Line: 4, Severity: "MEDIUM", Confidence: "HIGH", Category: "CWE-79",
		Title: "Reflected XSS", Explanation: "The query value is sent back as HTML.", Exploit: "GET /?x=<script> reaches res.send.",
		Evidence: []string{"src/app.js:4"}, Suggestion: "-res.send(req.query.x)\n+res.send(escape(req.query.x))",
	}
}

func withFinding(change func(*findingInput)) findingInput {
	in := validFinding()
	change(&in)
	return in
}

func TestValidateFinding(t *testing.T) {
	tests := []struct {
		name       string
		input      findingInput
		wantErr    error
		wantChecks []string
	}{
		{name: "valid", input: validFinding()},
		{name: "evidence in an unchanged file next to a changed line",
			input: withFinding(func(in *findingInput) { in.Evidence = []string{"README.md:1", "src/app.js:3-4"} })},
		{name: "a new file", input: withFinding(func(in *findingInput) {
			in.File, in.Line, in.Evidence = "src/db.js", 1, []string{"src/db.js:1"}
		})},
		{name: "high at low confidence is accepted with a check",
			input:      withFinding(func(in *findingInput) { in.Severity, in.Confidence = "HIGH", "LOW" }),
			wantChecks: []string{lowConfidenceCheck}},
		{name: "high without a suggestion is accepted with a check",
			input:      withFinding(func(in *findingInput) { in.Severity, in.Suggestion = "HIGH", "" }),
			wantChecks: []string{noSuggestionCheck}},
		{name: "a file outside the change",
			input:   withFinding(func(in *findingInput) { in.File, in.Line, in.Evidence = "README.md", 1, []string{"README.md:1"} }),
			wantErr: ErrNotInChange},
		{name: "no evidence on a changed line",
			input:   withFinding(func(in *findingInput) { in.Evidence = []string{"src/app.js:1"} }),
			wantErr: ErrNoChangedEvidence},
		{name: "evidence past the end of the file",
			input:   withFinding(func(in *findingInput) { in.Evidence = []string{"src/app.js:4", "src/app.js:99"} }),
			wantErr: ErrEvidencePastEnd},
		{name: "evidence in a file that does not exist",
			input:   withFinding(func(in *findingInput) { in.Evidence = []string{"src/app.js:4", "src/gone.js:1"} }),
			wantErr: ErrEvidencePastEnd},
		{name: "missing confidence",
			input:   withFinding(func(in *findingInput) { in.Confidence = "" }),
			wantErr: ErrMissingField},
		{name: "missing evidence",
			input:   withFinding(func(in *findingInput) { in.Evidence = nil }),
			wantErr: ErrMissingField},
		{name: "unknown severity",
			input:   withFinding(func(in *findingInput) { in.Severity = "SEVERE" }),
			wantErr: ErrInvalidField},
		{name: "evidence without a line",
			input:   withFinding(func(in *findingInput) { in.Evidence = []string{"src/app.js"} }),
			wantErr: ErrInvalidField},
		{name: "title over 120 characters",
			input:   withFinding(func(in *findingInput) { in.Title = strings.Repeat("t", 121) }),
			wantErr: ErrInvalidField},
		{name: "end line before line",
			input:   withFinding(func(in *findingInput) { in.EndLine = 2 }),
			wantErr: ErrInvalidField},
	}
	s := resolveFixture(t, reviewFixture, ScopeOptions{})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := NewCollector(s, Message{})

			f, err := c.validate(context.Background(), tt.input)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantChecks, f.Checks)
		})
	}
}

func call(tool, input string) chat.LocalToolCallFrame {
	return chat.LocalToolCallFrame{RequestID: "r1", CallID: "c-" + tool, ToolName: tool, Input: json.RawMessage(input)}
}

func TestCollector(t *testing.T) {
	finding := `{"file":"src/app.js","line":4,"severity":"HIGH","confidence":"MEDIUM","category":"CWE-79","title":"Reflected XSS",` +
		`"explanation":"x","exploit":"y","evidence":["src/app.js:4"],"suggestion":"z"}`
	replaced := strings.Replace(finding, `"title":"Reflected XSS"`, `"title":"Reflected XSS in /"`, 1)
	finish := `{"summary":"One HIGH finding.","not_checked":"Templates were not read."}`
	tests := []struct {
		name         string
		calls        []chat.LocalToolCallFrame
		wantOutputs  []string
		wantFindings []string
		wantErr      error
	}{
		{
			name:         "findings without finish are incomplete",
			calls:        []chat.LocalToolCallFrame{call(ToolFinding, finding)},
			wantOutputs:  []string{"accepted as finding F1."},
			wantFindings: []string{"F1 Reflected XSS"},
			wantErr:      ErrReviewIncomplete,
		},
		{
			name:         "a resubmitted finding replaces the earlier one",
			calls:        []chat.LocalToolCallFrame{call(ToolFinding, finding), call(ToolFinding, replaced), call(ToolFinish, finish)},
			wantOutputs:  []string{"accepted as finding F1.", "accepted as finding F1.", "accepted: the review is finished with 1 findings. Now reply in a few lines, verdict first."},
			wantFindings: []string{"F1 Reflected XSS in /"},
		},
		{
			name:        "finish without not_checked is refused",
			calls:       []chat.LocalToolCallFrame{call(ToolFinish, `{"summary":"Clean."}`)},
			wantOutputs: []string{"refused: missing field: not_checked. Say what you could not verify and why; unverified is not clean"},
			wantErr:     ErrReviewIncomplete,
		},
		{
			name:        "an unknown field is refused",
			calls:       []chat.LocalToolCallFrame{call(ToolFinding, strings.Replace(finding, `"line":4`, `"line":4,"cvss":9`, 1))},
			wantOutputs: []string{`refused: invalid field: json: unknown field "cvss"`},
			wantErr:     ErrReviewIncomplete,
		},
		{
			name:        "a clean review",
			calls:       []chat.LocalToolCallFrame{call(ToolFinish, finish)},
			wantOutputs: []string{"accepted: the review is finished with 0 findings. Now reply in a few lines, verdict first."},
		},
	}
	s := resolveFixture(t, reviewFixture, ScopeOptions{})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := NewCollector(s, Message{})

			var outputs []string
			for _, f := range tt.calls {
				outputs = append(outputs, c.Handle(context.Background(), f).Output)
			}
			r, err := c.Result()

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantOutputs, outputs)
			var got []string
			for _, f := range r.Findings {
				got = append(got, f.ID+" "+f.Title)
			}
			require.Equal(t, tt.wantFindings, got)
		})
	}
}

func TestDiffTool(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		wantOutcome string
		wantPrefix  string
	}{
		{name: "a changed file", input: `{"path":"src/app.js"}`, wantOutcome: chat.OutcomeOK, wantPrefix: "diff --git a/src/app.js b/src/app.js\n"},
		{name: "a new file with a withheld secret", input: `{"path":"src/key.js"}`, wantOutcome: chat.OutcomeOK,
			wantPrefix: "diff --git a/src/key.js b/src/key.js\nnew file, not tracked by git yet\n--- /dev/null\n+++ b/src/key.js\n@@ -0,0 +1,1 @@\n+k = '[secret withheld: aws-access-key-id]'\n"},
		{name: "a sensitive file", input: `{"path":".env"}`, wantOutcome: chat.OutcomeOK, wantPrefix: "The diff of .env is not sent: sensitive name."},
		{name: "a file outside the change", input: `{"path":"README.md"}`, wantOutcome: chat.OutcomeError, wantPrefix: "refused: the file is not part of this change"},
		{name: "a page past the end", input: `{"path":"src/app.js","page":2}`, wantOutcome: chat.OutcomeError, wantPrefix: "refused: invalid field: page 2 is past the last page, 1"},
	}
	fixture := reviewFixture
	fixture.worktree = map[string]string{"src/app.js": reviewFixture.worktree["src/app.js"], "src/key.js": "k = '" + plantedKey + "'\n", ".env": "K=" + envKey + "\n"}
	s := resolveFixture(t, fixture, ScopeOptions{})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := NewCollector(s, Message{})

			got := c.Handle(context.Background(), call(ToolDiff, tt.input))

			require.Equal(t, tt.wantOutcome, got.Outcome)
			require.True(t, strings.HasPrefix(got.Output, tt.wantPrefix), got.Output)
			require.NotContains(t, got.Output, plantedKey)
			require.NotContains(t, got.Output, envKey)
		})
	}
}

func TestDeclarationsFitServerLimits(t *testing.T) {
	for _, d := range NewCollector(Scope{}, Message{}).Declarations() {
		require.Regexp(t, `^[a-z][a-z0-9_]{0,39}$`, d.Name)
		require.LessOrEqual(t, len(d.InputSchema), 8<<10, d.Name)
		require.True(t, json.Valid(d.InputSchema), d.Name)
	}
}
