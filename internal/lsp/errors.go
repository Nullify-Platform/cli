package lsp

import "errors"

var (
	// ErrNotSignedIn is what Config.Connect returns when the user has no Nullify login. The server then shows the local
	// results only.
	ErrNotSignedIn = errors.New("not signed in to Nullify")
	// ErrExitBeforeShutdown is returned by Run when the client sent exit without shutdown first.
	ErrExitBeforeShutdown = errors.New("the editor sent exit before shutdown")

	errBadFrame      = errors.New("the message has no valid Content-Length header")
	errFrameTooLarge = errors.New("the message is too large")
	errGit           = errors.New("git could not read the file")
	errLoad          = errors.New("the load stopped before it finished")
	errFix           = errors.New("the fix cannot be applied here")
)
