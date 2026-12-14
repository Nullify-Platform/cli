package seccmd

import "errors"

// Errors that the commands return.
var (
	errSearchUnavailable = errors.New("all search sources are unavailable")
	// ErrUsage means the arguments of a command are not valid. The message says the usage.
	ErrUsage = errors.New("usage")
	// ErrFindingNotFound means no finding type of the organisation has the finding ID.
	ErrFindingNotFound = errors.New("finding not found")
	// ErrOtherRepository means a fix is for another repository than the working directory.
	ErrOtherRepository = errors.New("the fix is for another repository")
	// ErrUncommittedChanges means a file that a fix changes has uncommitted changes.
	ErrUncommittedChanges = errors.New("uncommitted changes")
	// ErrPatchDoesNotApply means git cannot apply a fix to the working tree.
	ErrPatchDoesNotApply = errors.New("the fix does not apply to your working tree")
	// ErrUnsafePatch means a fix holds control or invisible characters, or a path outside the repository.
	ErrUnsafePatch = errors.New("the fix is not safe to apply")
	// ErrUnreadableDiff means the autofix diff from the server cannot be turned into a patch.
	ErrUnreadableDiff = errors.New("unreadable autofix diff")
	// ErrUnreadableResponse means a successful response does not have the expected shape.
	ErrUnreadableResponse = errors.New("unreadable response")
)
