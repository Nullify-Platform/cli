package lsp

import (
	"cmp"
	"encoding/json"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/nullify-platform/cli/internal/chat"
)

const (
	source     = "Nullify"
	codePrefix = "nullify:"
	maxTitle   = 200
	maxSummary = 1200
)

// Severity levels of an LSP diagnostic.
const (
	levelError = iota + 1
	levelWarning
	levelInformation
	levelHint
)

var (
	idPattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	cwePattern    = regexp.MustCompile(`^CWE-\d{1,5}$`)
	commitPattern = regexp.MustCompile(`^[0-9a-f]{40}(?:[0-9a-f]{24})?$`)
)

type findingType struct{ slug, label string }

// findingTypes maps the type of a listed finding to the type that the commands take and a label.
var findingTypes = map[string]findingType{
	"Code":                 {"sast", "Code"},
	"Dependencies":         {"sca_dependencies", "Dependency"},
	"Containers":           {"sca_containers", "Container"},
	"SecretsCredentials":   {"secrets", "Secret"},
	"SecretsSensitiveData": {"secrets_sensitive_data", "Sensitive data"},
	"Pentest":              {"pentest", "Pentest"},
	"BugHunt":              {"bughunt", "Bug hunt"},
	"Cloud":                {"cspm", "Cloud"},
	"SupplyChain":          {"scpm", "Supply chain"},
}

var (
	priorities = []string{"URGENT", "IMPORTANT", "MEDIUM", "INFORMATIONAL", "LOW", "NEGLIGIBLE", "FALSE_POSITIVE", "UNKNOWN"}
	severities = []string{"critical", "high", "medium", "low", "unknown"}
)

// Finding is an open finding of the repository, with only the fields that a user sees. Lines count from 1, and 0 means
// that the finding has no line.
type Finding struct {
	Type      string `json:"type"`
	ID        string `json:"id"`
	Title     string `json:"title"`
	Priority  string `json:"priority"`
	Severity  string `json:"severity"`
	Path      string `json:"path"`
	StartLine int    `json:"startLine"`
	EndLine   int    `json:"endLine"`
	URL       string `json:"url"`

	label, cwe, summary, packageName, commit string
	triaged                                  bool
}

// readFinding reads a row of the findings list. ok is false for a row that is closed, unreadable or of a type that the
// commands cannot act on.
func readFinding(row json.RawMessage) (Finding, bool) {
	var r struct {
		ID, Type, Title, AITitle, Severity, PriorityLabel, EffectivePriority string
		FilePath, Path, PackageFilePath, Cwe, Summary, Package               string
		Commit, CommitHash, TriageEnd                                        string
		StartLine, EndLine, Line                                             int
		IsAllowlisted, IsFalsePositive, IsResolved, IsArchived, FailedTriage bool
	}
	if err := json.Unmarshal(row, &r); err != nil {
		return Finding{}, false
	}
	kind, known := findingTypes[r.Type]
	if !known || !idPattern.MatchString(r.ID) || r.IsAllowlisted || r.IsFalsePositive || r.IsResolved || r.IsArchived {
		return Finding{}, false
	}

	f := Finding{
		Type: kind.slug, ID: r.ID, label: kind.label,
		Title:       cmp.Or(oneLine(cmp.Or(r.AITitle, r.Title), maxTitle), "Untitled finding"),
		Priority:    oneOf(priorities, strings.ToUpper(cmp.Or(r.EffectivePriority, r.PriorityLabel))),
		Severity:    oneOf(severities, strings.ToLower(r.Severity)),
		Path:        repoPath(cmp.Or(r.FilePath, r.PackageFilePath, r.Path)),
		StartLine:   max(r.StartLine, 0),
		summary:     truncate(strings.TrimSpace(chat.SafeText(r.Summary)), maxSummary),
		packageName: oneLine(r.Package, maxTitle),
		triaged:     !r.FailedTriage && r.TriageEnd != "",
	}
	if f.StartLine == 0 {
		f.StartLine = max(r.Line, 0)
	}
	f.EndLine = f.StartLine
	if f.StartLine > 0 {
		f.EndLine = max(r.EndLine, f.StartLine)
	}
	if cwePattern.MatchString(r.Cwe) {
		f.cwe = r.Cwe
	}
	if commit := strings.ToLower(cmp.Or(r.CommitHash, r.Commit)); commitPattern.MatchString(commit) {
		f.commit = commit
	}
	return f, true
}

// oneOf returns value when values has it, and otherwise the last of values, which is the unknown one.
func oneOf(values []string, value string) string {
	if slices.Contains(values, value) {
		return value
	}
	return values[len(values)-1]
}

// repoPath returns a stored path relative to the repository with "/" separators, or "" when it leaves the repository.
func repoPath(p string) string {
	p = strings.TrimLeft(strings.ReplaceAll(chat.SafeLine(p), `\`, "/"), "/")
	if p == "" {
		return ""
	}
	p = path.Clean(p)
	if p == "." || p == ".." || strings.HasPrefix(p, "../") {
		return ""
	}
	return p
}

func compareFindings(a, b Finding) int {
	return cmp.Or(
		slices.Index(priorities, a.Priority)-slices.Index(priorities, b.Priority),
		slices.Index(severities, a.Severity)-slices.Index(severities, b.Severity),
		strings.Compare(a.Path, b.Path),
		a.StartLine-b.StartLine,
		strings.Compare(a.ID, b.ID),
	)
}

func severityLevel(severity string) int {
	switch severity {
	case "critical", "high":
		return levelError
	case "low":
		return levelInformation
	}
	return levelWarning
}

func (f Finding) level() int {
	switch f.Priority {
	case "URGENT", "IMPORTANT":
		return levelError
	case "MEDIUM":
		return levelWarning
	case "INFORMATIONAL", "LOW":
		return levelInformation
	case "NEGLIGIBLE", "FALSE_POSITIVE":
		return levelHint
	}
	return severityLevel(f.Severity)
}

func (f Finding) priorityWord() string {
	if f.Priority == "UNKNOWN" {
		return "Not triaged"
	}
	return capitalize(strings.ReplaceAll(strings.ToLower(f.Priority), "_", " "))
}

func capitalize(s string) string {
	first, size := utf8.DecodeRuneInString(s)
	if size == 0 {
		return ""
	}
	return string(unicode.ToUpper(first)) + s[size:]
}

// message is the text of the diagnostic.
func (f Finding) message() string {
	text := f.priorityWord() + ", " + f.Severity + " severity: " + f.Title
	if f.cwe != "" {
		text += " (" + f.cwe + ")"
	}
	return text
}

// facts are the lines that a hover and a report show first.
func (f Finding) facts() []string {
	kind := f.label
	if f.cwe != "" {
		kind += ", " + f.cwe
	}
	if f.packageName != "" {
		kind += ", package " + f.packageName
	}
	return []string{"Priority: " + f.priorityWord(), "Severity: " + capitalize(f.Severity), "Type: " + kind}
}

// hover returns the hover text, as Markdown or as plain text.
func (f Finding) hover(markdown bool) string {
	escape := func(s string) string { return s }
	title, lineEnd := "Nullify: "+f.Title, "\n"
	if markdown {
		escape, lineEnd = escapeMarkdown, "  \n"
		title = "**Nullify: " + escapeMarkdown(f.Title) + "**"
	}

	facts := f.facts()
	for i := range facts {
		facts[i] = escape(facts[i])
	}
	parts := []string{title, strings.Join(facts, lineEnd)}
	switch {
	case f.summary != "":
		parts = append(parts, escape(f.summary))
	case !f.triaged:
		parts = append(parts, "Nullify has not finished triaging this finding.")
	}
	switch {
	case f.URL != "" && markdown:
		parts = append(parts, "[Open in Nullify]("+f.URL+")")
	case f.URL != "":
		parts = append(parts, f.URL)
	}
	return strings.Join(parts, "\n\n")
}
