package review

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/scanfile"
)

// Review tool names as the client declares them. The server shows them to the model with a local_ prefix.
const (
	ToolDiff    = "diff"
	ToolFinding = "review_finding"
	ToolFinish  = "review_finish"
)

// Bounds of the review tools.
const (
	maxTitleRunes  = 120
	maxFieldBytes  = 16 << 10
	maxDiffPage    = 24 << 10
	maxFindings    = 100
	maxEvidence    = 30
	maxRelatedIDs  = 20
	maxReviewInput = 64 << 10
)

// Severities and confidences, from the highest.
var (
	severities  = []string{"CRITICAL", "HIGH", "MEDIUM", "LOW"}
	confidences = []string{"HIGH", "MEDIUM", "LOW"}
)

const diffDescription = `Shows the diff of one changed file between the merge base and the head of the change under review, in pages.

- path is the file's path relative to the repository root, as the list of changed files gives it.
- page is 1-based. The output ends with a note when more pages follow.
- Secret values in the diff are withheld. Files with sensitive names, such as .env, and binary files have no diff here.`

const findingDescription = `Reports one security finding of the change under review. Call it once for each finding.

- Report only risk that this change introduces. file must be a changed file, and at least one evidence entry must be a line that this change adds, or the place of a removal.
- line and end_line are lines of file on the head side of the change.
- severity: CRITICAL, HIGH, MEDIUM or LOW. confidence: HIGH, MEDIUM or LOW. Say in explanation what you could not verify.
- exploit: input, path and sink, in a few lines.
- evidence: "path:line" or "path:line-line" entries that you read.
- suggestion: a fix as a unified diff. Give one for HIGH and CRITICAL findings.
- The tool answers "accepted", "accepted, but check: ..." or "refused: ...". After a refusal or a check, investigate and submit the finding again. A finding with the same file, line and category replaces the earlier one.`

const finishDescription = `Finishes the review. Call it exactly once, after the last finding, even when you found nothing.

- summary: the verdict first, then what the change does for security, in a few sentences.
- not_checked: what you could not verify and why. Never leave out a part you did not check.
After this call, reply to the user in a few lines, verdict first.`

const diffSchema = `{"type":"object","properties":{` +
	`"path":{"type":"string","description":"Changed file, relative to the repository root."},` +
	`"page":{"type":"integer","description":"Page, 1-based. Default 1."}},` +
	`"required":["path"],"additionalProperties":false}`

const findingSchema = `{"type":"object","properties":{` +
	`"file":{"type":"string","description":"Changed file, relative to the repository root."},` +
	`"line":{"type":"integer","description":"First line of the finding on the head side."},` +
	`"end_line":{"type":"integer","description":"Last line. Default: line."},` +
	`"severity":{"type":"string","enum":["CRITICAL","HIGH","MEDIUM","LOW"]},` +
	`"confidence":{"type":"string","enum":["HIGH","MEDIUM","LOW"]},` +
	`"category":{"type":"string","description":"CWE id or class, such as CWE-89."},` +
	`"title":{"type":"string","description":"At most 120 characters."},` +
	`"explanation":{"type":"string","description":"What is wrong, why it is reachable, and what you could not verify."},` +
	`"exploit":{"type":"string","description":"Input, path and sink."},` +
	`"evidence":{"type":"array","items":{"type":"string"},"description":"path:line or path:line-line entries."},` +
	`"suggestion":{"type":"string","description":"A fix as a unified diff."},` +
	`"related_finding_ids":{"type":"array","items":{"type":"string"},"description":"Ids of related Nullify findings."}},` +
	`"required":["file","line","severity","confidence","category","title","explanation","exploit","evidence"],"additionalProperties":false}`

const finishSchema = `{"type":"object","properties":{` +
	`"summary":{"type":"string","description":"Verdict first, then a few sentences."},` +
	`"not_checked":{"type":"string","description":"What you could not verify and why."}},` +
	`"required":["summary","not_checked"],"additionalProperties":false}`

// Finding is one accepted review finding.
type Finding struct {
	ID                string   `json:"id"`
	File              string   `json:"file"`
	Line              int      `json:"line"`
	EndLine           int      `json:"endLine"`
	Severity          string   `json:"severity"`
	Confidence        string   `json:"confidence"`
	Category          string   `json:"category"`
	Title             string   `json:"title"`
	Explanation       string   `json:"explanation"`
	Exploit           string   `json:"exploit"`
	Evidence          []string `json:"evidence"`
	Suggestion        string   `json:"suggestion,omitempty"`
	RelatedFindingIDs []string `json:"relatedFindingIds,omitempty"`
	// Checks are the "accepted, but check" notes the finding was accepted with.
	Checks []string `json:"checks,omitempty"`
}

// findingInput is the input of review_finding.
type findingInput struct {
	File              string   `json:"file"`
	Line              int      `json:"line"`
	EndLine           int      `json:"end_line"`
	Severity          string   `json:"severity"`
	Confidence        string   `json:"confidence"`
	Category          string   `json:"category"`
	Title             string   `json:"title"`
	Explanation       string   `json:"explanation"`
	Exploit           string   `json:"exploit"`
	Evidence          []string `json:"evidence"`
	Suggestion        string   `json:"suggestion"`
	RelatedFindingIDs []string `json:"related_finding_ids"`
}

type finishInput struct {
	Summary    *string `json:"summary"`
	NotChecked *string `json:"not_checked"`
}

type diffInput struct {
	Path string `json:"path"`
	Page int    `json:"page"`
}

// Collector validates and keeps the findings of one review turn. It also serves the diff tool. It is safe for use
// by several goroutines.
type Collector struct {
	scope   Scope
	message Message

	mu         sync.Mutex
	findings   []Finding
	finished   bool
	summary    string
	notChecked string
	next       int
}

// NewCollector returns a collector for the change s, reviewed with message m.
func NewCollector(s Scope, m Message) *Collector {
	return &Collector{scope: s, message: m}
}

// Declarations returns the review local tools: diff, review_finding and review_finish.
func (c *Collector) Declarations() []chat.LocalToolDeclaration {
	return []chat.LocalToolDeclaration{
		{Name: ToolDiff, Description: diffDescription, InputSchema: json.RawMessage(diffSchema)},
		{Name: ToolFinding, Description: findingDescription, InputSchema: json.RawMessage(findingSchema)},
		{Name: ToolFinish, Description: finishDescription, InputSchema: json.RawMessage(finishSchema)},
	}
}

// Handles reports whether tool is a review tool.
func (c *Collector) Handles(tool string) bool {
	return tool == ToolDiff || tool == ToolFinding || tool == ToolFinish
}

// Handle runs one review tool call. A refused finding is an OutcomeError whose output says why, so the agent can
// submit it again.
func (c *Collector) Handle(ctx context.Context, call chat.LocalToolCallFrame) chat.LocalToolOutcome {
	if len(call.Input) > maxReviewInput {
		return refused(fmt.Errorf("%w: the input is over %d bytes", ErrInvalidField, maxReviewInput))
	}
	switch call.ToolName {
	case ToolDiff:
		return c.handleDiff(call.Input)
	case ToolFinding:
		return c.handleFinding(ctx, call.Input)
	case ToolFinish:
		return c.handleFinish(call.Input)
	default:
		return chat.LocalToolOutcome{Outcome: chat.OutcomeError, Output: fmt.Sprintf("%q is not a review tool.", call.ToolName), Summary: "Unknown review tool"}
	}
}

func (c *Collector) handleDiff(raw json.RawMessage) chat.LocalToolOutcome {
	var in diffInput
	if err := decodeStrict(raw, &in); err != nil {
		return refused(err)
	}
	if in.Page == 0 {
		in.Page = 1
	}

	file, ok := c.changedFile(in.Path)
	switch {
	case !ok:
		return refused(fmt.Errorf("%w: %s. Use a path from the list of changed files", ErrNotInChange, chat.SafeLine(in.Path)))
	case file.Withheld == WithheldSensitive || file.Withheld == WithheldBinary || file.Withheld == WithheldTooLarge || file.Withheld == WithheldUnreadable:
		return chat.LocalToolOutcome{Outcome: chat.OutcomeOK, Output: fmt.Sprintf("The diff of %s is not sent: %s.", chat.SafeLine(in.Path), file.Withheld),
			Summary: "Diff(" + chat.SafeLine(in.Path) + "): not sent", Ran: true}
	case in.Page < 1:
		return refused(fmt.Errorf("%w: page must be 1 or more", ErrInvalidField))
	}

	patch, _ := scanfile.Redact(c.scope.patches[in.Path])
	pages := pageLines(patch, maxDiffPage)
	if in.Page > len(pages) {
		return refused(fmt.Errorf("%w: page %d is past the last page, %d", ErrInvalidField, in.Page, len(pages)))
	}
	out := pages[in.Page-1]
	if in.Page < len(pages) {
		out += fmt.Sprintf("[Page %d of %d. Call local_diff with page %d for more.]\n", in.Page, len(pages), in.Page+1)
	}
	return chat.LocalToolOutcome{Outcome: chat.OutcomeOK, Output: strings.ToValidUTF8(out, "?"),
		Summary: fmt.Sprintf("Diff(%s) page %d of %d", chat.SafeLine(in.Path), in.Page, len(pages)), Ran: true}
}

// pageLines splits text into pages of at most limit bytes, at line ends where it can.
func pageLines(text string, limit int) []string {
	if text == "" {
		return []string{"(no content changes)\n"}
	}
	var pages []string
	for text != "" {
		page := cutLines(text, limit)
		pages = append(pages, page)
		text = text[len(page):]
	}
	return pages
}

func (c *Collector) handleFinding(ctx context.Context, raw json.RawMessage) chat.LocalToolOutcome {
	var in findingInput
	if err := decodeStrict(raw, &in); err != nil {
		return refused(err)
	}
	f, err := c.validate(ctx, in)
	if err != nil {
		return refused(err)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	idx := slices.IndexFunc(c.findings, func(old Finding) bool {
		return old.File == f.File && old.Line == f.Line && strings.EqualFold(old.Category, f.Category)
	})
	switch {
	case idx >= 0:
		f.ID = c.findings[idx].ID
		c.findings[idx] = f
	case len(c.findings) >= maxFindings:
		return refused(fmt.Errorf("%w: a review keeps at most %d findings; report the most important ones", ErrInvalidField, maxFindings))
	default:
		c.next++
		f.ID = "F" + strconv.Itoa(c.next)
		c.findings = append(c.findings, f)
	}

	output := "accepted as finding " + f.ID + "."
	if len(f.Checks) > 0 {
		output = "accepted as finding " + f.ID + ", but check: " + strings.Join(f.Checks, " ")
	}
	return chat.LocalToolOutcome{Outcome: chat.OutcomeOK, Output: output,
		Summary: fmt.Sprintf("Finding %s: %s %s at %s:%d", f.ID, f.Severity, chat.SafeLine(f.Title), chat.SafeLine(f.File), f.Line), Ran: true}
}

// validate checks a finding. It refuses an incomplete finding or one that is not about this change, and never
// changes what the agent wrote. The returned finding carries "accepted, but check" notes in Checks.
func (c *Collector) validate(ctx context.Context, in findingInput) (Finding, error) {
	var missing []string
	for _, field := range []struct {
		name  string
		empty bool
	}{
		{"file", in.File == ""}, {"line", in.Line == 0}, {"severity", in.Severity == ""},
		{"confidence", in.Confidence == ""}, {"category", strings.TrimSpace(in.Category) == ""},
		{"title", strings.TrimSpace(in.Title) == ""}, {"explanation", strings.TrimSpace(in.Explanation) == ""},
		{"exploit", strings.TrimSpace(in.Exploit) == ""}, {"evidence", len(in.Evidence) == 0},
	} {
		if field.empty {
			missing = append(missing, field.name)
		}
	}
	if len(missing) > 0 {
		return Finding{}, fmt.Errorf("%w: %s", ErrMissingField, strings.Join(missing, ", "))
	}

	f := Finding{
		File: in.File, Line: in.Line, EndLine: in.EndLine, Severity: strings.ToUpper(in.Severity),
		Confidence: strings.ToUpper(in.Confidence), Category: in.Category, Title: in.Title, Explanation: in.Explanation,
		Exploit: in.Exploit, Evidence: in.Evidence, Suggestion: in.Suggestion, RelatedFindingIDs: in.RelatedFindingIDs,
	}
	if f.EndLine == 0 {
		f.EndLine = f.Line
	}
	if err := checkFields(f); err != nil {
		return Finding{}, err
	}
	if _, ok := c.changedFile(f.File); !ok {
		return Finding{}, fmt.Errorf("%w: %s. Report only risk that this change introduces, in a changed file", ErrNotInChange, chat.SafeLine(f.File))
	}

	onChange := false
	for _, e := range f.Evidence {
		file, from, to, err := parseEvidence(e)
		if err != nil {
			return Finding{}, err
		}
		lines, err := c.lineCount(ctx, file)
		if err != nil {
			return Finding{}, err
		}
		if to > lines {
			return Finding{}, fmt.Errorf("%w: %s has %d lines at the head of the change, so %q is past its end", ErrEvidencePastEnd, chat.SafeLine(file), lines, chat.SafeLine(e))
		}
		for line := from; line <= to && !onChange; line++ {
			onChange = c.scope.changed[file][line]
		}
	}
	if !onChange {
		return Finding{}, fmt.Errorf("%w: at least one evidence entry must be a line that this change adds, or the place of a removal. Report only risk that this change introduces", ErrNoChangedEvidence)
	}

	if (f.Severity == "CRITICAL" || f.Severity == "HIGH") && f.Confidence == "LOW" {
		f.Checks = append(f.Checks, "a "+f.Severity+" finding at LOW confidence does not block. Say in explanation what you could not verify, or verify it and submit again.")
	}
	if (f.Severity == "CRITICAL" || f.Severity == "HIGH") && strings.TrimSpace(f.Suggestion) == "" {
		f.Checks = append(f.Checks, "a "+f.Severity+" finding needs a suggested fix as a unified diff.")
	}
	return f, nil
}

// checkFields checks the values and sizes of the fields of f.
func checkFields(f Finding) error {
	switch {
	case !slices.Contains(severities, f.Severity):
		return fmt.Errorf("%w: severity must be CRITICAL, HIGH, MEDIUM or LOW", ErrInvalidField)
	case !slices.Contains(confidences, f.Confidence):
		return fmt.Errorf("%w: confidence must be HIGH, MEDIUM or LOW", ErrInvalidField)
	case f.Line < 1 || f.EndLine < f.Line:
		return fmt.Errorf("%w: line must be 1 or more, and end_line must not be before line", ErrInvalidField)
	case utf8.RuneCountInString(f.Title) > maxTitleRunes:
		return fmt.Errorf("%w: title must be at most %d characters", ErrInvalidField, maxTitleRunes)
	case len(f.Evidence) > maxEvidence || len(f.RelatedFindingIDs) > maxRelatedIDs:
		return fmt.Errorf("%w: give at most %d evidence entries and %d related finding ids", ErrInvalidField, maxEvidence, maxRelatedIDs)
	}
	for _, text := range []string{f.Category, f.Explanation, f.Exploit, f.Suggestion} {
		if len(text) > maxFieldBytes {
			return fmt.Errorf("%w: each text field must be at most %d bytes", ErrInvalidField, maxFieldBytes)
		}
	}
	return nil
}

// parseEvidence reads "path:line" or "path:line-line".
func parseEvidence(e string) (file string, from, to int, err error) {
	i := strings.LastIndexByte(e, ':')
	if i <= 0 {
		return "", 0, 0, fmt.Errorf("%w: evidence %q must be path:line or path:line-line", ErrInvalidField, chat.SafeLine(e))
	}
	file = e[:i]
	first, last, isRange := strings.Cut(e[i+1:], "-")
	from, errFrom := strconv.Atoi(first)
	to = from
	var errTo error
	if isRange {
		to, errTo = strconv.Atoi(last)
	}
	if errFrom != nil || errTo != nil || from < 1 || to < from {
		return "", 0, 0, fmt.Errorf("%w: evidence %q must be path:line or path:line-line", ErrInvalidField, chat.SafeLine(e))
	}
	return file, from, to, nil
}

// lineCount returns the number of lines of the file at p on the head side of the change, or 0 when it is not there.
func (c *Collector) lineCount(ctx context.Context, p string) (int, error) {
	data, err := c.scope.readHead(ctx, p)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return 0, nil
	case err != nil:
		return 0, fmt.Errorf("%w: could not read %s: %s", ErrEvidencePastEnd, chat.SafeLine(p), chat.SafeLine(err.Error()))
	}
	n := bytes.Count(data, []byte("\n"))
	if len(data) > 0 && data[len(data)-1] != '\n' {
		n++
	}
	return n, nil
}

func (c *Collector) changedFile(p string) (ChangedFile, bool) {
	for _, f := range c.scope.Files {
		if f.Path == p {
			return f, true
		}
	}
	return ChangedFile{}, false
}

func (c *Collector) handleFinish(raw json.RawMessage) chat.LocalToolOutcome {
	var in finishInput
	if err := decodeStrict(raw, &in); err != nil {
		return refused(err)
	}
	var missing []string
	if in.Summary == nil || strings.TrimSpace(*in.Summary) == "" {
		missing = append(missing, "summary")
	}
	if in.NotChecked == nil || strings.TrimSpace(*in.NotChecked) == "" {
		missing = append(missing, "not_checked")
	}
	if len(missing) > 0 {
		return refused(fmt.Errorf("%w: %s. Say what you could not verify and why; unverified is not clean", ErrMissingField, strings.Join(missing, ", ")))
	}
	if len(*in.Summary) > maxFieldBytes || len(*in.NotChecked) > maxFieldBytes {
		return refused(fmt.Errorf("%w: summary and not_checked must each be at most %d bytes", ErrInvalidField, maxFieldBytes))
	}

	c.mu.Lock()
	c.finished, c.summary, c.notChecked = true, *in.Summary, *in.NotChecked
	n := len(c.findings)
	c.mu.Unlock()
	return chat.LocalToolOutcome{Outcome: chat.OutcomeOK, Output: fmt.Sprintf("accepted: the review is finished with %d findings. Now reply in a few lines, verdict first.", n),
		Summary: "Review finished", Ran: true}
}

// Result returns the review result, or ErrReviewIncomplete with the findings so far when review_finish was not
// called.
func (c *Collector) Result() (Result, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r := Result{
		Repo: c.scope.Repo, Branch: c.scope.Branch, Base: c.scope.Base, Head: c.scope.HeadLabel(), MergeBase: c.scope.MergeBase,
		Findings: slices.Clone(c.findings), LocalSecrets: slices.Clone(c.message.LocalSecrets),
		Summary: c.summary, NotChecked: c.notChecked, Finished: c.finished,
	}
	if !c.finished {
		return r, ErrReviewIncomplete
	}
	return r, nil
}

func refused(err error) chat.LocalToolOutcome {
	return chat.LocalToolOutcome{Outcome: chat.OutcomeError, Output: "refused: " + err.Error(), Summary: "Refused: " + chat.SafeLine(err.Error()), Ran: true}
}

// decodeStrict decodes a JSON object into v and refuses unknown fields.
func decodeStrict(raw json.RawMessage, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: %s", ErrInvalidField, chat.SafeLine(err.Error()))
	}
	return nil
}
