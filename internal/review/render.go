package review

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/output"
)

// Output formats of Render.
const (
	FormatText     = "text"
	FormatJSON     = "json"
	FormatSARIF    = "sarif"
	FormatMarkdown = "markdown"
	FormatGitHub   = "github"
)

// Formats are the output formats of Render.
var Formats = []string{FormatText, FormatJSON, FormatSARIF, FormatMarkdown, FormatGitHub}

// jsonVersion is the version of the JSON output. It changes only when a field changes meaning or goes away.
const jsonVersion = 1

// Render writes r in format: text, json, sarif, markdown or github. Text from the agent is cleaned of terminal
// control characters.
func Render(w io.Writer, format string, r Result) error {
	r = cleanResult(r)
	switch format {
	case FormatText:
		return renderText(w, r)
	case FormatJSON:
		return renderJSON(w, r)
	case FormatSARIF:
		return renderSARIF(w, r)
	case FormatMarkdown:
		return renderMarkdown(w, r)
	case FormatGitHub:
		return renderGitHub(w, r)
	default:
		return fmt.Errorf("%w %q: use %s", ErrUnknownFormat, format, strings.Join(Formats, ", "))
	}
}

// cleanResult removes terminal control characters from every text of r and orders the findings by file and line.
func cleanResult(r Result) Result {
	out := r
	out.Summary, out.NotChecked = chat.SafeText(r.Summary), chat.SafeText(r.NotChecked)
	out.Findings = make([]Finding, len(r.Findings))
	for i, f := range r.Findings {
		f.File, f.Title, f.Category = chat.SafeLine(f.File), chat.SafeLine(f.Title), chat.SafeLine(f.Category)
		f.Explanation, f.Exploit, f.Suggestion = chat.SafeText(f.Explanation), chat.SafeText(f.Exploit), chat.SafeText(f.Suggestion)
		f.Evidence = safeLines(f.Evidence)
		f.RelatedFindingIDs = safeLines(f.RelatedFindingIDs)
		f.Checks = safeLines(f.Checks)
		out.Findings[i] = f
	}
	sort.SliceStable(out.Findings, func(i, j int) bool {
		if out.Findings[i].File != out.Findings[j].File {
			return out.Findings[i].File < out.Findings[j].File
		}
		return out.Findings[i].Line < out.Findings[j].Line
	})
	out.LocalSecrets = make([]SecretHit, len(r.LocalSecrets))
	for i, h := range r.LocalSecrets {
		out.LocalSecrets[i] = SecretHit{RuleID: chat.SafeLine(h.RuleID), File: chat.SafeLine(h.File), Line: h.Line}
	}
	return out
}

func renderText(w io.Writer, r Result) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Nullify review: %s, %s on added lines\n", countText(len(r.Findings), "finding", "findings"),
		countText(len(r.LocalSecrets), "secret", "secrets"))
	if r.Summary != "" {
		b.WriteString(indent(r.Summary, "") + "\n")
	}

	file := ""
	for _, f := range r.Findings {
		if f.File != file {
			file = f.File
			fmt.Fprintf(&b, "\n%s\n", file)
		}
		fmt.Fprintf(&b, "  %s:%d  %s  confidence %s  %s  %s [%s]\n", f.File, f.Line, f.Severity, f.Confidence, f.Category, f.Title, f.ID)
		b.WriteString(indent(f.Explanation, "      ") + "\n")
		if f.Exploit != "" {
			b.WriteString("      Exploit: " + strings.TrimSpace(indent(f.Exploit, "      ")) + "\n")
		}
		fmt.Fprintf(&b, "      Evidence: %s\n", strings.Join(f.Evidence, ", "))
		if f.Suggestion != "" {
			b.WriteString("      Suggested fix:\n" + indent(f.Suggestion, "        ") + "\n")
		}
		for _, check := range f.Checks {
			b.WriteString("      Check: " + check + "\n")
		}
	}

	if len(r.LocalSecrets) > 0 {
		b.WriteString("\nSecrets on added lines (values not shown):\n")
		for _, h := range r.LocalSecrets {
			fmt.Fprintf(&b, "  %s:%d  %s\n", h.File, h.Line, h.RuleID)
		}
	}
	if r.NotChecked != "" {
		b.WriteString("\nNot checked:\n" + indent(r.NotChecked, "  ") + "\n")
	}
	_, err := io.WriteString(w, noWorkflowCommands(b.String()))
	return err
}

type jsonResult struct {
	Version      int         `json:"version"`
	Finished     bool        `json:"finished"`
	Repository   string      `json:"repository"`
	Branch       string      `json:"branch"`
	Base         string      `json:"base"`
	Head         string      `json:"head"`
	MergeBase    string      `json:"mergeBase"`
	Summary      string      `json:"summary"`
	NotChecked   string      `json:"notChecked"`
	Findings     []Finding   `json:"findings"`
	LocalSecrets []SecretHit `json:"localSecrets"`
}

func renderJSON(w io.Writer, r Result) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(jsonResult{
		Version: jsonVersion, Finished: r.Finished, Repository: r.Repo, Branch: r.Branch, Base: r.Base, Head: r.Head,
		MergeBase: r.MergeBase, Summary: r.Summary, NotChecked: r.NotChecked, Findings: r.Findings, LocalSecrets: r.LocalSecrets,
	})
}

type sarifFinding struct {
	RuleID      string `json:"ruleId"`
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	Description string `json:"description"`
	FilePath    string `json:"filePath"`
	StartLine   int    `json:"startLine"`
}

func renderSARIF(w io.Writer, r Result) error {
	findings := make([]sarifFinding, 0, len(r.Findings)+len(r.LocalSecrets))
	for _, f := range r.Findings {
		findings = append(findings, sarifFinding{RuleID: f.Category, Severity: strings.ToLower(f.Severity), Title: f.Title,
			Description: f.Explanation, FilePath: f.File, StartLine: f.Line})
	}
	for _, h := range r.LocalSecrets {
		findings = append(findings, sarifFinding{RuleID: h.RuleID, Severity: "high", Title: "Secret on an added line",
			Description: "The local secrets scanner found a " + h.RuleID + " value. The value is not shown.", FilePath: h.File, StartLine: h.Line})
	}
	data, err := json.Marshal(struct {
		Findings []sarifFinding `json:"findings"`
	}{findings})
	if err != nil {
		return err
	}
	sarif, err := output.SARIFBytes(data)
	if err != nil {
		return err
	}
	_, err = w.Write(append(sarif, '\n'))
	return err
}

func renderMarkdown(w io.Writer, r Result) error {
	var b strings.Builder
	b.WriteString("### Nullify security review\n\n")
	fmt.Fprintf(&b, "%s, %s on added lines.\n\n", countText(len(r.Findings), "finding", "findings"), countText(len(r.LocalSecrets), "secret", "secrets"))
	if r.Summary != "" {
		b.WriteString(r.Summary + "\n\n")
	}
	if len(r.Findings) > 0 {
		b.WriteString("| | Severity | Confidence | Location | Finding |\n|---|---|---|---|---|\n")
		for _, f := range r.Findings {
			fmt.Fprintf(&b, "| %s | %s | %s | `%s:%d` | %s |\n", f.ID, f.Severity, f.Confidence, cell(f.File), f.Line, cell(f.Title))
		}
		b.WriteString("\n")
		for _, f := range r.Findings {
			fmt.Fprintf(&b, "<details><summary>%s %s: %s</summary>\n\n%s\n\n**Exploit:** %s\n\n**Evidence:** %s\n", f.ID, f.Severity,
				htmlText(f.Title), f.Explanation, f.Exploit, strings.Join(f.Evidence, ", "))
			if f.Suggestion != "" {
				fence := strings.Repeat("`", max(3, longestBacktickRun(f.Suggestion)+1))
				fmt.Fprintf(&b, "\n**Suggested fix:**\n\n%sdiff\n%s\n%s\n", fence, strings.TrimRight(f.Suggestion, "\n"), fence)
			}
			b.WriteString("\n</details>\n\n")
		}
	}
	if len(r.LocalSecrets) > 0 {
		b.WriteString("**Secrets on added lines** (values not shown):\n\n")
		for _, h := range r.LocalSecrets {
			fmt.Fprintf(&b, "- `%s:%d` %s\n", cell(h.File), h.Line, h.RuleID)
		}
		b.WriteString("\n")
	}
	if r.NotChecked != "" {
		b.WriteString("**Not checked:** " + r.NotChecked + "\n")
	}
	_, err := io.WriteString(w, noWorkflowCommands(b.String()))
	return err
}

func renderGitHub(w io.Writer, r Result) error {
	var b strings.Builder
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "::%s file=%s,line=%d,endLine=%d,title=%s::%s\n", githubLevel(f.Severity), githubProperty(f.File), f.Line,
			f.EndLine, githubProperty(f.Severity+" "+f.Category+" "+f.Title), githubData(f.Explanation))
	}
	for _, h := range r.LocalSecrets {
		fmt.Fprintf(&b, "::error file=%s,line=%d,title=%s::%s\n", githubProperty(h.File), h.Line,
			githubProperty("Secret on an added line"), githubData("The local secrets scanner found a "+h.RuleID+" value. The value is not shown."))
	}
	if r.Summary != "" {
		fmt.Fprintf(&b, "::notice title=%s::%s\n", githubProperty("Nullify review"), githubData(r.Summary))
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func githubLevel(severity string) string {
	switch severity {
	case "CRITICAL", "HIGH":
		return "error"
	case "MEDIUM":
		return "warning"
	default:
		return "notice"
	}
}

// noWorkflowCommands puts a backslash before each line that starts with "::" after white space, so that agent text in the
// text and markdown formats cannot run a GitHub Actions workflow command when CI writes it to the job log.
func noWorkflowCommands(s string) string {
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		rest := strings.TrimLeftFunc(line, unicode.IsSpace)
		if strings.HasPrefix(rest, "::") {
			lines[i] = line[:len(line)-len(rest)] + `\` + rest
		}
	}
	return strings.Join(lines, "\n")
}

// githubData escapes the message of a workflow command.
func githubData(s string) string {
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace(s)
}

// githubProperty escapes a property value of a workflow command.
func githubProperty(s string) string {
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A", ":", "%3A", ",", "%2C").Replace(s)
}

// cell makes text safe for one markdown table cell.
func cell(s string) string {
	return strings.NewReplacer("|", `\|`, "`", "'", "\n", " ").Replace(s)
}

func htmlText(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

func longestBacktickRun(s string) int {
	longest, run := 0, 0
	for _, r := range s {
		if r == '`' {
			run++
			longest = max(longest, run)
		} else {
			run = 0
		}
	}
	return longest
}

func countText(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func indent(text, prefix string) string {
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	for i, l := range lines {
		lines[i] = prefix + l
	}
	return strings.Join(lines, "\n")
}
