// Package review builds a security review of a local change for the Nullify chat and collects the findings that the
// chat agent submits through the review_finding and review_finish local tools.
//
// CONTRACT STUB: the coordinator froze these signatures before the lanes started. Lane B replaces every body.
package review

import (
	"context"
	"errors"
	"io"
	"net/http"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/ci"
)

// ErrNoChanges reports that the change has nothing to review after exclusions. The caller exits 0 before it
// connects to Nullify.
var ErrNoChanges = errors.New("no changes to review")

// ErrReviewIncomplete reports a review turn that ended without review_finish.
var ErrReviewIncomplete = errors.New("the review did not finish")

var errNotImplemented = errors.New("not implemented")

// ScopeOptions selects the change to review.
type ScopeOptions struct {
	// Base is the base ref. Empty means the CI base in CI, else merge-base(origin/HEAD, HEAD).
	Base string
	// Head is the head ref. Empty means the working tree, so uncommitted work is reviewed.
	Head string
	// Staged reviews the index instead of the working tree.
	Staged bool
	// Paths limits the review to these path globs. Empty means every changed path.
	Paths []string
}

// ChangedFile is one file of the change.
type ChangedFile struct {
	Path    string
	Status  string
	Added   int
	Removed int
	// Withheld is why the content is not sent, for example "sensitive name", "generated", "binary". Empty means sent.
	Withheld string
}

// Scope is the resolved change.
type Scope struct {
	Dir       string
	Repo      string
	Branch    string
	Base      string
	Head      string
	MergeBase string
	PR        int
	Files     []ChangedFile
}

// Resolve resolves the change in the git repository at dir. It returns ErrNoChanges when nothing is left to review.
func Resolve(ctx context.Context, dir string, opts ScopeOptions, provider ci.Provider) (Scope, error) {
	return Scope{}, errNotImplemented
}

// ContextSource gives the Nullify context of a change: existing findings on the touched files and changed
// dependencies. A nil ContextSource means no Nullify context (--no-context).
type ContextSource interface {
	Context(ctx context.Context, s Scope) (Context, error)
}

// Context is the Nullify context of a change.
type Context struct{}

// NewAPIContextSource returns a ContextSource that reads the Nullify API with httpClient at baseURL, with the
// organisation query on every request.
func NewAPIContextSource(httpClient *http.Client, baseURL string, query map[string]string) ContextSource {
	return nil
}

// SecretHit is one local secrets scanner hit on an added line. It never holds the secret value.
type SecretHit struct {
	RuleID string
	File   string
	Line   int
}

// Message is the review message and what the local scan found.
type Message struct {
	Text         string
	LocalSecrets []SecretHit
}

// Build builds the bounded review message. serverMode is set when the server advertises review mode, so the message
// carries no instruction header.
func Build(ctx context.Context, s Scope, src ContextSource, serverMode bool) (Message, error) {
	return Message{}, errNotImplemented
}

// Collector validates and keeps the findings of one review turn. It also serves the diff tool.
type Collector struct{}

// NewCollector returns a collector for the change s.
func NewCollector(s Scope, m Message) *Collector { return &Collector{} }

// Declarations returns the review local tools: diff, review_finding and review_finish.
func (c *Collector) Declarations() []chat.LocalToolDeclaration { return nil }

// Handles reports whether tool is a review tool.
func (c *Collector) Handles(tool string) bool { return false }

// Handle runs one review tool call.
func (c *Collector) Handle(ctx context.Context, call chat.LocalToolCallFrame) chat.LocalToolOutcome {
	return chat.LocalToolOutcome{}
}

// Result returns the review result, or ErrReviewIncomplete when review_finish was not called.
func (c *Collector) Result() (Result, error) { return Result{}, errNotImplemented }

// Result is a finished review.
type Result struct{}

// Policy decides which findings block.
type Policy struct {
	// FailOn is critical, high, medium, low or none.
	FailOn string
}

// ExitCode returns 0 when nothing blocks and 1 when a finding blocks.
func ExitCode(r Result, p Policy) int { return 0 }

// Render writes r in format: text, json, sarif, markdown or github.
func Render(w io.Writer, format string, r Result) error { return errNotImplemented }
