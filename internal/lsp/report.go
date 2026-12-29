package lsp

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/chat"
)

const (
	maxReportText  = 8000
	maxReportItems = 20
	maxShortReport = 500
)

// report is the triage report of a finding, with only the parts that are written for a reader.
type report struct {
	title    string
	facts    []string
	sections []reportSection
}

type reportSection struct {
	heading    string
	paragraphs []string
	items      []string
}

type assessment struct {
	Label, Title, Description, Confidence string
	Unknowns                              []string
}

type triage struct {
	Title, DescriptionSummary, Description      string
	Exploitability, Impact, Severity, FixEffort json.RawMessage
	InvestigationConfidence, DismissalEvidence  string
	InvestigationUnknowns                       []string
}

// buildReport reads the triage answer. The types put the triage in different places.
func buildReport(f Finding, data json.RawMessage) report {
	out := report{title: f.Title}
	if f.ID != "" {
		out.facts = f.facts()
		if f.Path != "" {
			at := f.Path
			if f.StartLine > 0 {
				at = fmt.Sprintf("%s:%d", at, f.StartLine)
			}
			out.facts = append(out.facts, "File: "+at)
		}
	}

	var answer struct {
		Finding struct {
			Triage *triage `json:"triage"`
		} `json:"finding"`
		Triage     *triage `json:"triage"`
		Assessment *triage `json:"assessment"`
	}
	// A part with another shape is left out, and the rest is shown.
	_ = json.Unmarshal(data, &answer)
	t := cmp.Or(answer.Finding.Triage, answer.Triage, answer.Assessment)
	if t == nil {
		out.title = cmp.Or(out.title, "Finding")
		out.add("Summary", []string{f.summary}, nil)
		return out
	}

	out.title = cmp.Or(oneLine(t.Title, maxTitle), out.title, "Finding")
	out.add("What Nullify found", []string{t.DescriptionSummary, t.Description}, nil)
	for _, part := range []struct {
		heading string
		raw     json.RawMessage
	}{{"Exploitability", t.Exploitability}, {"Impact", t.Impact}, {"Severity", t.Severity}, {"Fix effort", t.FixEffort}} {
		var a assessment
		if json.Unmarshal(part.raw, &a) != nil {
			continue
		}
		label := capitalize(strings.ToLower(strings.ReplaceAll(a.Label, "_", " ")))
		head := strings.Join(slices.DeleteFunc([]string{label, a.Title}, func(s string) bool { return s == "" }), ": ")
		out.add(part.heading, []string{head, a.Description, sentence("Confidence: ", a.Confidence)}, prefixed("Not known: ", a.Unknowns))
	}
	out.add("How sure Nullify is", []string{sentence("Investigation confidence: ", t.InvestigationConfidence)}, prefixed("Not checked: ", t.InvestigationUnknowns))
	out.add("Why it may not apply", []string{t.DismissalEvidence}, nil)
	return out
}

func sentence(prefix, value string) string {
	if value == "" {
		return ""
	}
	return prefix + strings.ToLower(value) + "."
}

func prefixed(prefix string, values []string) []string {
	var out []string
	for _, v := range values[:min(len(values), maxReportItems)] {
		if v = oneLine(v, 400); v != "" {
			out = append(out, prefix+v)
		}
	}
	return out
}

func (r *report) add(heading string, paragraphs, items []string) {
	section := reportSection{heading: heading, items: items}
	for _, p := range paragraphs {
		if p = truncate(strings.TrimSpace(chat.SafeText(p)), maxReportText); p != "" {
			section.paragraphs = append(section.paragraphs, p)
		}
	}
	if len(section.paragraphs)+len(section.items) > 0 {
		r.sections = append(r.sections, section)
	}
}

func (r report) markdown(link string) string {
	parts := []string{"# " + escapeMarkdown(r.title)}
	list := func(items []string) {
		lines := make([]string, len(items))
		for i, item := range items {
			lines[i] = "- " + escapeMarkdown(item)
		}
		if len(lines) > 0 {
			parts = append(parts, strings.Join(lines, "\n"))
		}
	}
	list(r.facts)
	for _, section := range r.sections {
		parts = append(parts, "## "+section.heading)
		for _, p := range section.paragraphs {
			parts = append(parts, escapeMarkdown(p))
		}
		list(section.items)
	}
	if len(r.sections) == 0 {
		parts = append(parts, noReport)
	}
	if link != "" {
		parts = append(parts, "[Open in Nullify]("+link+")")
	}
	return strings.Join(parts, "\n\n") + "\n"
}

const noReport = "Nullify has no triage report for this finding yet."

// short is the report for an editor that can show only a message.
func (r report) short(link string) string {
	text := noReport
	if len(r.sections) > 0 && len(r.sections[0].paragraphs) > 0 {
		text = truncate(r.sections[0].paragraphs[0], maxShortReport)
	}
	return strings.TrimSpace(r.title + "\n\n" + text + "\n\n" + link)
}
