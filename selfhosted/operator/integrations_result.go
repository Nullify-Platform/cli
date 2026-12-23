package operator

import (
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// IntegrationsResult is the data of integrations setup, integrations create
// and sso create with --apply. It holds no secret value.
type IntegrationsResult struct {
	// Done is what the command created, reused, updated or connected.
	Done []IntegrationDone `json:"done"`
	// Checks are the answers of the vendors and of the public webhook host.
	Checks []Check `json:"checks"`
	// Remaining are the steps that only a person can do. It is empty when
	// nothing is left to do.
	Remaining []IntegrationStep `json:"remaining"`
	// Unfinished are the names of the integrations that the release does not
	// have, or that need the same command again.
	Unfinished []string `json:"unfinished"`
	// Next is the one command to run, after the steps of Remaining. It is
	// empty when the command finished every integration.
	Next string `json:"next,omitempty"`
	// Notes are facts for later, such as the date when a secret expires.
	Notes []string `json:"notes,omitempty"`
}

// IntegrationDone is one thing that the command did.
type IntegrationDone struct {
	Integration string `json:"integration"`
	// Action is created, reused, updated or connected.
	Action string `json:"action"`
	Detail string `json:"detail"`
}

// IntegrationStep is one step for a person.
type IntegrationStep struct {
	Integration string `json:"integration"`
	// Do are the instructions, in order.
	Do []string `json:"do"`
	// Register are the settings to give the app at the vendor.
	Register []string `json:"register,omitempty"`
	// Page is the page where the person acts.
	Page string `json:"page,omitempty"`
	// Flags are the flags of Next that take the answers of the person.
	Flags string `json:"flags,omitempty"`
	// Blocking is true when the release does not have the integration, or
	// its new keys, before the step is done.
	Blocking bool `json:"blocking"`
}

// did prints what the command did at the vendor, and keeps it for the result.
func (o *integrationOptions) did(w io.Writer, verb, format string, args ...any) {
	detail := verb + " " + fmt.Sprintf(format, args...)
	o.done = append(o.done, IntegrationDone{Integration: o.app, Action: strings.ToLower(verb), Detail: detail})
	_, _ = fmt.Fprintln(w, detail)
}

var stepURL = regexp.MustCompile(`https://[^\s"',;()]+`)

// personStep is a step with one instruction. Its page is the first address
// of the instruction.
func personStep(integration, text string) IntegrationStep {
	first, size := utf8.DecodeRuneInString(text)
	return IntegrationStep{Integration: integration, Do: []string{string(unicode.ToUpper(first)) + text[size:]}, Page: strings.TrimRight(stepURL.FindString(text), ".:")}
}

// step is the step of a command that a person must continue.
func (e *personNeeded) step(integration string) IntegrationStep {
	step := personStep(integration, e.text)
	if len(e.do) > 0 {
		step.Do, step.Register, step.Page = e.do, e.register, e.page
	}
	step.Flags, step.Blocking = e.flags, true
	return step
}

// nextSteps are the steps that stay for a person after the release has the
// integration. A rotation does not connect the integration again.
func (item *integrationItem) nextSteps() []IntegrationStep {
	texts := slices.Clone(item.o.next)
	if !item.rotated {
		texts = append(texts, item.plan.next...)
	} else if !item.o.replaced {
		texts = append(texts, "delete the earlier secret of the app at "+firstNonEmpty(item.spec.rotatePage, item.spec.title)+" when the page still lists it: the release uses the new one.")
	}
	var steps []IntegrationStep
	for _, text := range texts {
		steps = append(steps, personStep(item.spec.name, text))
	}
	return steps
}

// result is the result of a run: checks are the rows of the vendors.
func (run *integrationRun) result(cmd *cobra.Command, items []*integrationItem, checks []checkResult) IntegrationsResult {
	result := IntegrationsResult{Done: []IntegrationDone{}, Checks: []Check{}, Remaining: []IntegrationStep{}, Unfinished: []string{}}
	for _, check := range checks {
		result.Checks = append(result.Checks, Check{Check: check.check, Status: check.status, Detail: check.detail, Fix: check.fix})
	}
	var finished, unfinished []*integrationItem
	for _, item := range items {
		result.Done = append(result.Done, item.o.done...)
		if item.o.rotation != "" {
			result.Notes = append(result.Notes, item.o.rotation)
		}
		if item.connected {
			result.Remaining = append(result.Remaining, item.nextSteps()...)
		}
		if item.connected && !item.again {
			finished = append(finished, item)
		} else {
			unfinished = append(unfinished, item)
			result.Unfinished = append(result.Unfinished, item.spec.name)
		}
	}
	for _, item := range unfinished {
		if item.person != nil {
			result.Remaining = append(result.Remaining, item.person.step(item.spec.name))
		}
	}
	switch {
	case len(unfinished) > 0:
		result.Next = run.nextCommand(cmd, finished, unfinished)
	case slices.ContainsFunc(checks, func(check checkResult) bool { return check.status == statusFail }):
		leave := map[string]bool{"yes": true}
		cmd.LocalFlags().VisitAll(func(f *pflag.Flag) { leave[f.Name] = true })
		result.Next = strings.Join(append([]string{"nullify selfhosted integrations check"}, givenFlags(cmd, leave)...), " ")
	}
	return result
}

// nextCommand is the command that finishes the unfinished integrations: the
// flags of this run without those of the finished ones, and the flags that a
// person gives. A secret flag has only a file: or env: reference.
func (run *integrationRun) nextCommand(cmd *cobra.Command, finished, unfinished []*integrationItem) string {
	words := []string{"nullify", strings.TrimPrefix(cmd.CommandPath(), "nullify ")}
	// Working keys stay when only the steps after the upgrade must run again.
	waits := slices.ContainsFunc(unfinished, func(item *integrationItem) bool { return !item.connected })
	leave := map[string]bool{"rotate": !waits}
	for _, item := range finished {
		own := pflag.NewFlagSet(item.spec.name, pflag.ContinueOnError)
		item.spec.addFlags(own, &integrationOptions{}, run.prefixed)
		own.VisitAll(func(f *pflag.Flag) { leave[f.Name] = true })
	}
	var added []string
	for _, item := range unfinished {
		if run.prefixed {
			words = append(words, item.spec.name)
		}
		if item.person == nil {
			continue
		}
		leave[strings.TrimPrefix(item.person.without, "--")] = true
		for _, word := range strings.Fields(item.person.flags) {
			if name, ok := strings.CutPrefix(word, "--"); ok {
				leave[name] = true
			}
		}
		if item.person.flags != "" {
			added = append(added, item.person.flags)
		}
	}
	words = append(words, givenFlags(cmd, leave)...)
	if run.webhookHost != "" && !cmd.Flags().Changed("webhook-host") {
		words = append(words, "--webhook-host="+shellWord(run.webhookHost))
	}
	return strings.Join(append(words, added...), " ")
}

// givenFlags are the flags that this run has, without those of leave, as
// words of a shell command. For the flags of every command it hides what
// commandLine hides. The flags of the integrations stay whole: a secret one has
// only a reference, and an installation link needs its signature.
func givenFlags(cmd *cobra.Command, leave map[string]bool) []string {
	var words []string
	inherited := cmd.InheritedFlags()
	cmd.Flags().Visit(func(f *pflag.Flag) {
		values := []string{f.Value.String()}
		if list, ok := f.Value.(pflag.SliceValue); ok {
			values = list.GetSlice()
		}
		for _, value := range values {
			switch {
			case leave[f.Name]:
			case value == "true" && f.Value.Type() == "bool":
				words = append(words, "--"+f.Name)
			case f.Value.Type() == "bool" || inherited.Lookup(f.Name) == nil:
				words = append(words, "--"+f.Name+"="+shellWord(value))
			case slices.Contains(printedFlags, f.Name):
				words = append(words, "--"+f.Name+"="+shellWord(withoutURLSecrets(value)))
			default:
				words = append(words, "--"+f.Name+"="+shellWord(hiddenValue))
			}
		}
	})
	return words
}

// print prints the result, with what is left for a person at the end. failed
// is true when the command ends with an error.
func (result IntegrationsResult) print(w io.Writer, failed bool) {
	if len(result.Done) > 0 {
		_, _ = fmt.Fprintln(w, "\nDone:")
		for _, done := range result.Done {
			_, _ = fmt.Fprintf(w, "  %s: %s\n", done.Integration, done.Detail)
		}
	}
	if len(result.Checks) > 0 {
		_, _ = fmt.Fprintln(w, "\nChecks:")
		for _, check := range result.Checks {
			line := fmt.Sprintf("  %s  %s: %s", check.Status, check.Check, check.Detail)
			if check.Fix != "" {
				line += " (fix: " + check.Fix + ")"
			}
			_, _ = fmt.Fprintln(w, line)
		}
	}
	if len(result.Notes) > 0 {
		_, _ = fmt.Fprintln(w, "\nNotes:")
		for _, note := range result.Notes {
			_, _ = fmt.Fprintf(w, "  %s\n", note)
		}
	}
	if len(result.Remaining) == 0 && result.Next == "" && !failed {
		_, _ = fmt.Fprintln(w, "\nNothing left to do.")
	}
	if len(result.Remaining) > 0 {
		_, _ = fmt.Fprintln(w, "\nStill to do by a person:")
	}
	for i, step := range result.Remaining {
		_, _ = fmt.Fprintf(w, "  %d. %s: %s\n", i+1, step.Integration, strings.Join(step.Do, "\n     "))
		for _, line := range step.Register {
			_, _ = fmt.Fprintf(w, "     - %s\n", line)
		}
		if step.Page != "" && !strings.Contains(strings.Join(step.Do, " "), step.Page) {
			_, _ = fmt.Fprintf(w, "     Page: %s\n", step.Page)
		}
	}
	if len(result.Unfinished) > 0 {
		_, _ = fmt.Fprintf(w, "\nNot finished: %s\n", strings.Join(result.Unfinished, ", "))
	}
	if result.Next != "" {
		_, _ = fmt.Fprintf(w, "\nRun next:\n  %s\n", result.Next)
	}
}
