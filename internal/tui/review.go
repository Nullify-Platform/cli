package tui

import (
	"context"
	"errors"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/oklog/ulid/v2"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/ci"
	"github.com/nullify-platform/cli/internal/review"
	"github.com/nullify-platform/cli/internal/tui/transcript"
)

// Reviewer prepares a security review of the local change in a folder. NewReviewer returns the one that the CLI uses.
type Reviewer interface {
	// Prepare resolves the change in dir against base, an empty base meaning the default base, and builds the review
	// message. It returns review.ErrNoChanges when there is nothing to review, before any call to Nullify.
	Prepare(ctx context.Context, dir, base string) (ReviewTurn, error)
}

// ReviewTurn is a prepared review: the message and the review tools of its turn.
type ReviewTurn struct {
	Text  string
	Tools ReviewTools
}

// ReviewTools runs the review tools of one review turn and gives its result as text.
type ReviewTools interface {
	Declarations() []chat.LocalToolDeclaration
	Handles(tool string) bool
	Handle(ctx context.Context, call chat.LocalToolCallFrame) chat.LocalToolOutcome
	// Report returns the findings as text, or review.ErrReviewIncomplete when the turn ended without review_finish.
	Report() (string, error)
}

// NewReviewer returns a Reviewer that reviews the change from the merge base with the local git provider, with the
// Nullify context from src. serverMode is set when the server accepts review turns.
func NewReviewer(src review.ContextSource, serverMode bool) Reviewer {
	return localReviewer{src: src, serverMode: serverMode}
}

type localReviewer struct {
	src        review.ContextSource
	serverMode bool
}

func (r localReviewer) Prepare(ctx context.Context, dir, base string) (ReviewTurn, error) {
	options, err := reviewOptions(base)
	if err != nil {
		return ReviewTurn{}, err
	}
	scope, err := review.Resolve(ctx, dir, options, ci.NewLocal())
	if err != nil {
		return ReviewTurn{}, err
	}
	message, err := review.Build(ctx, scope, r.src, r.serverMode)
	if err != nil {
		return ReviewTurn{}, err
	}
	return ReviewTurn{Text: message.Text, Tools: collectorTools{review.NewCollector(scope, message)}}, nil
}

func reviewOptions(line string) (review.ScopeOptions, error) {
	var opts review.ScopeOptions
	fields := strings.Fields(line)
	for len(fields) > 0 {
		value := fields[0]
		fields = fields[1:]
		switch {
		case value == "--staged" && opts.Base == "" && !opts.Staged:
			opts.Staged = true
		case value == "--base" && len(fields) > 0 && !strings.HasPrefix(fields[0], "-") && opts.Base == "" && !opts.Staged:
			opts.Base = fields[0]
			fields = fields[1:]
		case value == "--" && len(fields) > 0:
			opts.Paths = fields
			return opts, nil
		case !strings.HasPrefix(value, "-") && !opts.Staged && opts.Base == "":
			opts.Base = value
		default:
			return opts, errors.New("use /review [--staged | --base ref] [-- paths...]")
		}
	}
	return opts, nil
}

// collectorTools adds the text report to a review.Collector.
type collectorTools struct {
	*review.Collector
}

func (c collectorTools) Report() (string, error) {
	result, err := c.Result()
	if err != nil {
		return "", err
	}
	var b strings.Builder
	if err := review.Render(&b, "text", result); err != nil {
		return "", err
	}
	return b.String(), nil
}

// activeReview is the review turn that runs.
type activeReview struct {
	requestID string
	tools     ReviewTools
}

type reviewPreparedMsg struct {
	base string
	turn ReviewTurn
	err  error
}

// runReview prepares a review of the local change. The optional argument is the base ref.
func runReview(m model, args string) (model, tea.Cmd) {
	switch {
	case m.opts.Reviewer == nil:
		m.setHint("Reviews are not available in this chat.")
		return m, nil
	case !m.localOn:
		m.setHint("Reviews need local tools, which are off: " + m.offText())
		return m, nil
	case m.state.Turn != nil || m.review != nil:
		m.setHint("Wait for this reply to finish, or press esc to stop it.")
		return m, nil
	case m.conn == connDisconnected:
		m.setHint("Not connected. Type /reconnect to connect again.")
		return m, nil
	}

	reviewer, dir, base, parent := m.opts.Reviewer, m.opts.Cwd, strings.TrimSpace(args), m.baseCtx()
	m.setHint("Preparing the review of your changes…")
	return m, m.rt.track(func() tea.Msg {
		ctx, cancel := context.WithTimeout(parent, 2*actionTimeout)
		defer cancel()
		turn, err := reviewer.Prepare(ctx, dir, base)
		return reviewPreparedMsg{base: base, turn: turn, err: err}
	})
}

// reviewPrepared sends the review turn: the review message, the read-only local tools and the review tools. The review
// tool calls go to the review tools; reads run with the normal approvals.
func (m model) reviewPrepared(msg reviewPreparedMsg) (tea.Model, tea.Cmd) {
	m.hint = ""
	switch {
	case errors.Is(msg.err, review.ErrNoChanges):
		m.setHint("Nothing to review: there are no changes in this repository.")
		return m, nil
	case msg.err != nil:
		return m, m.println(m.render.Render(transcript.NoticeItem{Kind: transcript.NoticeError,
			Text: "Could not prepare the review: " + chat.SafeLine(msg.err.Error())}, m.mainWidth()))
	case m.state.Turn != nil || m.review != nil:
		m.setHint("Wait for this reply to finish, or press esc to stop it.")
		return m, nil
	}

	message := chat.Message{RequestID: ulid.Make().String(), Text: msg.turn.Text}
	if m.opts.ReviewMode {
		message.Mode = chat.ModeReview
	}
	display := "/review"
	if msg.base != "" {
		display += " " + msg.base
	}
	next, cmd := m.startTurn(display, message, true, msg.turn.Tools.Declarations())
	next.review = &activeReview{requestID: message.RequestID, tools: msg.turn.Tools}
	return next, cmd
}

// finishReview prints the result of the review turn that ended.
func (m model) finishReview() (model, tea.Cmd) {
	tools := m.review.tools
	m.review = nil

	report, err := tools.Report()
	switch {
	case errors.Is(err, review.ErrReviewIncomplete):
		return m, m.println(m.render.Render(transcript.NoticeItem{Kind: transcript.NoticeError,
			Text: "The review did not finish: Nullify did not send its summary, so the findings may be incomplete. Type /review to run it again."}, m.mainWidth()))
	case err != nil:
		return m, m.println(m.render.Render(transcript.NoticeItem{Kind: transcript.NoticeError,
			Text: "Could not show the review: " + chat.SafeLine(err.Error())}, m.mainWidth()))
	}
	return m, m.println(strings.TrimRight(chat.SafeText(report), "\n"))
}
