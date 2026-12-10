package seccmd

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/output"
)

const (
	triageUsage = "/triage <finding id>"
	// maxReportItems bounds each list of the triage report, such as the investigation steps.
	maxReportItems = 8
	// maxSummaryBytes bounds the summary of the triage report.
	maxSummaryBytes = 2000
)

// triageReport holds the parts of a triage response that /triage shows.
type triageReport struct {
	TriageStatus string `json:"triageStatus"`
	Finding      struct {
		IsFalsePositive *bool `json:"isFalsePositive"`
		Triage          *struct {
			Title                   string     `json:"title"`
			Priority                string     `json:"priority"`
			DescriptionSummary      string     `json:"descriptionSummary"`
			Description             string     `json:"description"`
			Severity                assessment `json:"severity"`
			Exploitability          assessment `json:"exploitability"`
			Impact                  assessment `json:"impact"`
			InvestigationConfidence string     `json:"investigationConfidence"`
			InvestigationUnknowns   []string   `json:"investigationUnknowns"`
		} `json:"triage"`
		InvestigationSteps []struct {
			Title string `json:"title"`
		} `json:"investigationSteps"`
	} `json:"finding"`
}

type assessment struct {
	Label      string `json:"label"`
	Confidence string `json:"confidence"`
}

func (a assessment) String() string {
	switch {
	case a.Label == "":
		return "not assessed"
	case a.Confidence == "":
		return output.Cell(a.Label, 20)
	}
	return fmt.Sprintf("%s (%s confidence)", output.Cell(a.Label, 20), strings.ToLower(output.Cell(a.Confidence, 20)))
}

// Triage shows the triage report of a finding: the verdict, the priority, the confidence, the summary, what was
// checked and what was not. It finds the type of the finding from its ID.
func (s *Service) Triage(ctx context.Context, line string) (Result, error) {
	id, rest, err := findingID(line, triageUsage)
	if err != nil {
		return Result{}, err
	}
	if rest != "" {
		return Result{}, fmt.Errorf("%w: %s", ErrUsage, triageUsage)
	}

	c, err := s.deps.Client(ctx)
	if err != nil {
		return Result{}, err
	}
	f, err := locate(ctx, c, id)
	if err != nil {
		return Result{}, err
	}
	data, err := f.kind.Triage(ctx, c, id, nil)
	if err != nil {
		return Result{}, fmt.Errorf("read the triage report of %s: %w", f.name(), err)
	}

	var report triageReport
	if err := json.Unmarshal(data, &report); err != nil {
		return Result{}, fmt.Errorf("%w: triage report: %w", ErrUnreadableResponse, err)
	}
	return Result{Text: formatTriage(f.finding, report)}, nil
}

func formatTriage(f finding, r triageReport) string {
	var b strings.Builder
	t := r.Finding.Triage
	if t == nil {
		fmt.Fprintf(&b, "%s has no triage report yet.", f.name())
		if r.TriageStatus != "" {
			fmt.Fprintf(&b, " Triage status: %s.", output.Cell(r.TriageStatus, 40))
		}
		return b.String()
	}

	title := t.Title
	if title == "" {
		title = f.title()
	}
	fmt.Fprintln(&b, output.Cell(title, 200))
	fmt.Fprintf(&b, "%s  %s  %s\n", output.Cell(f.ID, 26), output.Cell(f.Type, 30), output.Cell(f.location(), 100))

	verdict := "real issue"
	if r.Finding.IsFalsePositive != nil && *r.Finding.IsFalsePositive {
		verdict = "false positive"
	}
	if r.Finding.IsFalsePositive == nil {
		verdict = "no verdict recorded"
	}
	priority := t.Priority
	if priority == "" {
		priority = f.priority()
	}
	fmt.Fprintf(&b, "Verdict: %s. Priority: %s.\n", verdict, output.Cell(priority, 20))
	fmt.Fprintf(&b, "Severity: %s. Exploitability: %s. Impact: %s.\n", t.Severity, t.Exploitability, t.Impact)
	if t.InvestigationConfidence != "" {
		fmt.Fprintf(&b, "Investigation confidence: %s.\n", strings.ToLower(output.Cell(t.InvestigationConfidence, 20)))
	}
	if r.TriageStatus != "" {
		fmt.Fprintf(&b, "Triage status: %s.\n", output.Cell(r.TriageStatus, 40))
	}

	summary := t.DescriptionSummary
	if summary == "" {
		summary = t.Description
	}
	if summary != "" {
		fmt.Fprintf(&b, "\nSummary\n%s\n", boundText(chat.SafeText(output.RedactSignedURLs(summary)), maxSummaryBytes))
	}

	writeList(&b, "What was checked", stepTitles(r))
	writeList(&b, "What was not checked", t.InvestigationUnknowns)
	return strings.TrimRight(b.String(), "\n")
}

func stepTitles(r triageReport) []string {
	titles := make([]string, 0, len(r.Finding.InvestigationSteps))
	for _, s := range r.Finding.InvestigationSteps {
		titles = append(titles, s.Title)
	}
	return titles
}

// writeList writes a heading and up to maxReportItems items, one line each, and how many more there are.
func writeList(b *strings.Builder, heading string, items []string) {
	if len(items) == 0 {
		return
	}
	fmt.Fprintf(b, "\n%s\n", heading)
	for _, item := range items[:min(len(items), maxReportItems)] {
		fmt.Fprintf(b, "- %s\n", output.Cell(item, 200))
	}
	if more := len(items) - maxReportItems; more > 0 {
		fmt.Fprintf(b, "- and %d more\n", more)
	}
}

// boundText cuts s to at most n bytes on a line or character boundary and says that it was cut.
func boundText(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return strings.TrimSpace(s[:n]) + " [cut; the full report is in the Nullify dashboard]"
}
