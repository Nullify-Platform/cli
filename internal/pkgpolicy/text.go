package pkgpolicy

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/chat"
)

// noPolicyText is shown once per session when the organisation has no package policy.
const noPolicyText = "No package policy for this organisation, so packages are not checked."

// Label returns the package as the user sees it, for example "npm lodash 4.17.21".
func (v Verdict) Label() string {
	p := v.Package
	if p.Ecosystem == "" {
		return chat.SafeLine(p.Name)
	}
	return chat.SafeLine(p.String())
}

// Line returns one line that says the result for the package.
func (v Verdict) Line() string {
	label := v.Label()
	if v.Resolved != "" {
		label += " (" + chat.SafeLine(v.Resolved) + ")"
	}
	switch v.Status {
	case StatusAllowed:
		if v.Reason != "" {
			return label + ": allowed by your package policy. " + chat.SafeLine(v.Reason)
		}
		return label + ": allowed by your package policy"
	case StatusNotCovered:
		return label + ": not covered by your package policy"
	case StatusNoPolicy:
		return label + ": not checked, no package policy for this organisation"
	case StatusUnchecked:
		return label + ": could not check, " + chat.SafeLine(v.Problem)
	case StatusUnverified:
		return label + ": cannot be verified, " + chat.SafeLine(v.Problem)
	}
	return label + ": " + v.blockText()
}

func (v Verdict) blockText() string {
	verb := "blocked"
	if v.Action == "hide" {
		verb = "held back"
	}
	text := verb + " by your package policy"
	switch {
	case v.Rule != "" && v.Reason != "":
		text += " (rule " + v.Rule + ": " + strings.TrimSuffix(v.Reason, ".") + ")"
	case v.Rule != "":
		text += " (rule " + v.Rule + ")"
	case v.Reason != "":
		text += " (" + strings.TrimSuffix(v.Reason, ".") + ")"
	}
	if deadline := v.CooldownDeadline(); deadline != "" {
		text += ". Check again at " + deadline
	}
	return text
}

// CooldownDeadline returns the UTC deadline if the explanation does not already include it.
func (v Verdict) CooldownDeadline() string {
	if v.RetryAfter == nil {
		return ""
	}
	at := v.RetryAfter.UTC()
	deadline := at.Format("2006-01-02 15:04:05 UTC")
	if strings.Contains(v.Reason, deadline) || strings.Contains(v.Reason, at.Format(time.RFC3339)) {
		return ""
	}
	return deadline
}

// exceptionText says how to get an exception for a blocked package.
func (v Verdict) exceptionText() string {
	switch {
	case v.Rule == "malware":
		return "Malware blocks cannot be overridden. Remove this version or update the dependency that requires it."
	case v.OpenRequest != nil && v.OpenRequest.URL != "":
		return fmt.Sprintf("Your exception request is %s: %s", v.OpenRequest.State, v.OpenRequest.URL)
	case v.OpenRequest != nil:
		return fmt.Sprintf("Your exception request is %s.", v.OpenRequest.State)
	case v.Requestable:
		return fmt.Sprintf("Request an exception with '%s' or in the Nullify dashboard.", ExceptionRequestHint(v.Package))
	}
	return "This rule does not take exception requests."
}

// Summary returns one line for an approval panel, or "" for an empty report.
func (r Report) Summary() string {
	var parts []string
	if r.NoPolicyNote {
		parts = append(parts, noPolicyText)
	}
	for _, v := range r.Verdicts {
		if v.Status == StatusNoPolicy {
			continue
		}
		parts = append(parts, v.Line()+".")
	}
	if len(parts) == 0 {
		return ""
	}
	return "Package policy: " + strings.Join(parts, " ")
}

// Text returns the report as lines for a terminal.
func (r Report) Text() string {
	var b strings.Builder
	if r.NoPolicyNote {
		b.WriteString(noPolicyText + "\n")
	}
	for _, v := range r.Verdicts {
		b.WriteString(v.Line() + "\n")
		if v.Status == StatusBlocked {
			b.WriteString("  " + v.exceptionText() + "\n")
		}
	}
	return b.String()
}

// notedPackages and notedReasons bound the names and the reasons in UncheckedNote.
const (
	notedPackages = 3
	notedReasons  = 2
)

// UncheckedNote returns one line about the packages that the policy did not check, or "" when it checked them all.
// An allowed version whose release time is not known counts as checked.
func (r Report) UncheckedNote() string {
	var names, reasons []string
	for _, v := range r.Verdicts {
		answered := v.Rule == "cooldown_unknown" && v.Action == "allow"
		if answered || v.Ruling() != RulingUnknown && v.Status != StatusNotCovered {
			continue
		}
		names = append(names, v.Label())
		reason := "your package policy does not cover it"
		if v.Problem != "" {
			reason = strings.TrimSuffix(chat.SafeLine(v.Problem), ".")
		}
		if !slices.Contains(reasons, reason) {
			reasons = append(reasons, reason)
		}
	}
	if len(names) == 0 {
		return ""
	}

	list := strings.Join(names[:min(len(names), notedPackages)], ", ")
	if more := len(names) - notedPackages; more > 0 {
		list += fmt.Sprintf(" and %d more", more)
	}
	return "Nullify did not check " + list + ": " + strings.Join(reasons[:min(len(reasons), notedReasons)], "; ") + ". The command continues."
}

// Denial tells the model why the policy stopped the change and which actions it can suggest.
func (r Report) Denial() string {
	var b strings.Builder
	b.WriteString("The organisation's package policy blocks this change, so it did not run.")
	for _, v := range r.Verdicts {
		switch {
		case v.Status == StatusBlocked:
			b.WriteString("\n- " + v.Label() + ": " + v.blockText() + ". " + v.exceptionText())
		case v.Ruling() != RulingAllow && r.DenyUnchecked:
			b.WriteString("\n- " + v.Line() + ". Your organisation does not allow a package that cannot be checked.")
		}
	}
	b.WriteString("\nDo not try to install it another way. Tell the user why the change stopped. Suggest an alternative that passes the policy check.")
	return b.String()
}

// String returns the status as a word for JSON output.
func (s Status) String() string {
	switch s {
	case StatusAllowed:
		return "allowed"
	case StatusNotCovered:
		return "not_covered"
	case StatusNoPolicy:
		return "no_policy"
	case StatusUnchecked:
		return "unchecked"
	case StatusUnverified:
		return "unverified"
	}
	return "blocked"
}

// String returns the outcome as a word for JSON output.
func (o Outcome) String() string {
	switch o {
	case OutcomeAllowed:
		return "allowed"
	case OutcomeUnchecked:
		return "unchecked"
	}
	return "blocked"
}
