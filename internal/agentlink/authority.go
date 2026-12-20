package agentlink

import "github.com/nullify-platform/cli/internal/agentwire"

// Actions that the host checks before it acts for a remote user. Nullify
// checks them first; the host checks again so a server fault cannot drive a
// laptop for someone else.
const (
	actMessage     = agentwire.CommandMessage
	actPause       = agentwire.CommandPause
	actResume      = agentwire.CommandResume
	actCancel      = agentwire.CommandCancel
	actTakeover    = agentwire.CommandTakeover
	actRelease     = agentwire.CommandRelease
	actAnswer      = agentwire.CommandAnswer
	actStart       = "start"
	actStreamView  = "stream.view"
	actStreamInput = "stream.input"
)

// drives are the actions that control the agent or its terminal.
var drives = map[string]bool{
	actMessage:     true,
	actPause:       true,
	actResume:      true,
	actTakeover:    true,
	actRelease:     true,
	actStart:       true,
	actStreamInput: true,
}

// authorize returns "" when actor may do action on this host, else
// agentwire.AckUnauthorized. On a laptop only the device owner drives; a
// tenant admin may still view and cancel. On a server Nullify checks the
// operators, and the host needs a named actor. A laptop with no recorded
// owner refuses every drive.
func authorize(e Enrolment, action string, actor agentwire.Actor) string {
	if actor.UserID == "" {
		return agentwire.AckUnauthorized
	}
	if e.Kind == KindLaptop && drives[action] && (e.OwnerUserID == "" || actor.UserID != e.OwnerUserID) {
		return agentwire.AckUnauthorized
	}
	return ""
}
