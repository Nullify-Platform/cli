package daemon

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/agentwire"
)

// claudeDialog is a question of Claude Code with a list of answers, as its
// terminal shows it.
type claudeDialog struct {
	question string
	options  []string
	selected int
}

// key names the question. It does not change when another answer is selected.
func (d claudeDialog) key() string { return strings.Join(d.options, "\n") }

// asksConsent reports whether Claude asks to run with no approvals on this
// machine.
func (d claudeDialog) asksConsent() bool {
	return strings.Contains(strings.Join(strings.Fields(d.question), " "), "Bypass Permissions mode") && d.accepts() >= 0
}

// accepts returns the answer that accepts the question about no approvals, or -1.
func (d claudeDialog) accepts() int {
	return slices.IndexFunc(d.options, func(option string) bool { return strings.HasPrefix(option, "Yes") })
}

// claudeOptionLabel matches the number and the mark of the current value in
// front of an answer.
var claudeOptionLabel = regexp.MustCompile(`^(?:\d+\. *)?(?:[✔✓] *)?(.*?)(?: *[✔✓])?$`)

// dialog reads the question that the screen shows, if it shows one. An answer
// starts in the column of the selected answer, and the text under an answer
// starts further to the right.
func (c *claudeScreen) dialog() (claudeDialog, bool) {
	lines := strings.Split(strings.ReplaceAll(c.text(), "│", " "), "\n")
	column := func(line string) int {
		return slices.IndexFunc([]rune(line), func(r rune) bool { return !unicode.IsSpace(r) })
	}
	marked := -1
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), claudeBoxPrompt) {
			marked = i
		}
	}
	if marked < 0 {
		return claudeDialog{}, false
	}
	lines[marked] = strings.Replace(lines[marked], claudeBoxPrompt, " ", 1)
	at := column(lines[marked])
	first, last := marked, marked
	for first > 0 && column(lines[first-1]) >= at {
		first--
	}
	for last+1 < len(lines) && column(lines[last+1]) >= at {
		last++
	}

	d := claudeDialog{selected: -1}
	for i, line := range lines[first : last+1] {
		if column(line) != at {
			continue
		}
		if first+i == marked {
			d.selected = len(d.options)
		}
		d.options = append(d.options, claudeOptionLabel.FindStringSubmatch(strings.TrimSpace(line))[1])
	}
	numbered := claudeNumbers.MatchString(strings.Join(lines[first:last+1], "\n"))
	keys := strings.Join(strings.Fields(strings.Join(lines[last+1:], "")), "")
	if at < 0 || len(d.options) < 2 || !numbered && !claudeAsks.MatchString(keys) {
		return claudeDialog{}, false
	}

	var question []string
	for i := first - 1; i >= 0 && !strings.HasPrefix(strings.TrimSpace(lines[i]), claudeBoxEdge); i-- {
		if text := strings.TrimSpace(lines[i]); text != "" {
			question = append(question, text)
		}
	}
	slices.Reverse(question)
	d.question = strings.Join(question, "\n")
	return d, true
}

const (
	claudeDialogTitle  = "Claude Code asks before it starts"
	claudeConsentTitle = "Let Claude Code run without approvals on this machine?"
	// claudeConsentID starts the id of a request that only the owner of the
	// machine answers.
	claudeConsentID = "claude_consent"
	// claudeSelects is how long Claude has to show the answer that a key
	// selected.
	claudeSelects = 3 * time.Second
	claudeLooks   = 50 * time.Millisecond

	claudeKeyUp   = "\x1b[A"
	claudeKeyDown = "\x1b[B"
)

var errClaudeDialogGone = fmt.Errorf("%w: Claude Code does not show this question any more", ErrInvalidAction)

// dialogRequest is the request that gives d to a person. owner is the person
// who may accept that Claude runs with no approvals, or "" when it is not known.
func dialogRequest(id string, d claudeDialog, owner string) agentwire.Request {
	req := agentwire.Request{
		RequestID: id, Kind: agentwire.RequestQuestion, Title: claudeDialogTitle, Question: d.question,
		AnswerType: agentwire.AnswerSingleChoice,
	}
	for i, option := range d.options {
		req.Options = append(req.Options, agentwire.RequestOption{ID: fmt.Sprintf("option_%d", i+1), Label: option})
	}
	if !d.asksConsent() {
		return req
	}
	host, _ := os.Hostname()
	req.Title = claudeConsentTitle
	req.Question = withNote(d.question, "The answer of the owner of "+host+" counts for each later session on that machine. "+
		"After a refusal Claude Code asks before it acts there. `nullify daemon approvals` changes the answer.")
	if owner != "" {
		req.Owner = &agentwire.RequestOwner{UserID: owner}
	}
	return req
}

// answerDialog selects the answer of a client to d in the terminal of Claude.
// It presses Enter only when the screen shows that this answer is selected.
func (o *claudeObserver) answerDialog(ctx context.Context, d claudeDialog, v agentlink.AnswerValue) error {
	want := -1
	for i := range d.options {
		if v.OptionID == fmt.Sprintf("option_%d", i+1) {
			want = i
		}
	}
	if want < 0 {
		return fmt.Errorf("%w: Claude Code does not offer %q", ErrInvalidAction, v.OptionID)
	}
	selected := func() (int, bool) {
		o.mu.Lock()
		defer o.mu.Unlock()
		now, ok := o.shown.dialog()
		return now.selected, ok && now.key() == d.key() && !o.done
	}
	at, ok := selected()
	if !ok {
		return errClaudeDialogGone
	}

	key := claudeKeyDown
	if want < at {
		key = claudeKeyUp
	}
	for range max(want-at, at-want) {
		if err := o.write([]byte(key)); err != nil {
			return err
		}
	}
	for end := time.Now().Add(claudeSelects); at != want; {
		if time.Now().After(end) {
			return fmt.Errorf("%w: Claude Code did not select this answer; answer it in the terminal of the session", ErrInvalidAction)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(claudeLooks):
		}
		if at, ok = selected(); !ok {
			return errClaudeDialogGone
		}
	}
	return o.write([]byte("\r"))
}
