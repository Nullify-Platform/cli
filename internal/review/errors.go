package review

import "errors"

// ErrNoChanges reports that the change has nothing to review after exclusions. The caller exits 0 before it
// connects to Nullify.
var ErrNoChanges = errors.New("no changes to review")

// ErrReviewIncomplete reports a review turn that ended without review_finish.
var ErrReviewIncomplete = errors.New("the review did not finish")

// Errors of Resolve that the user fixes with other options or a fuller checkout.
var (
	ErrNotRepository = errors.New("this folder is not in a git repository")
	ErrUnknownRef    = errors.New("unknown git ref")
	ErrNoBase        = errors.New("no base branch found; pass --base <branch>")
	ErrNoMergeBase   = errors.New("the base and the head have no common commit; fetch more history (git fetch --unshallow) or pass --base")
	ErrInvalidScope  = errors.New("invalid review scope")
)

// Refusals of review_finding. The agent gets the reason as feedback and may submit the finding again.
var (
	ErrMissingField      = errors.New("missing field")
	ErrInvalidField      = errors.New("invalid field")
	ErrNotInChange       = errors.New("the file is not part of this change")
	ErrNoChangedEvidence = errors.New("no evidence on a changed line")
	ErrEvidencePastEnd   = errors.New("evidence past the end of the file")
)

// ErrUnknownFormat reports an output format that Render does not write.
var ErrUnknownFormat = errors.New("unknown output format")

// ErrUnknownFailOn reports a --fail-on value that is not critical, high, medium, low or none.
var ErrUnknownFailOn = errors.New("unknown --fail-on value")
