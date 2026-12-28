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

// ownerOnly are the actions that only the laptop owner may perform on a laptop
// host: taking over, pausing, resuming, answering requests, starting sessions,
// or sending interactive stream input.
var ownerOnly = map[string]bool{
	actPause:       true,
	actResume:      true,
	actTakeover:    true,
	actRelease:     true,
	actAnswer:      true,
	actStart:       true,
	actStreamInput: true,
}

// authorize returns "" when actor may do action on this host, else
// AckUnauthorized. On a laptop:
//   - only the owner may pause, resume, take over, release, answer, start, or
//     send interactive stream input;
//   - authorized shared members forwarded by Nullify may send messages
//     (actMessage);
//   - authorized shared members may view streams (actStreamView) only when
//     cfg.MembersMayWatch is enabled;
//   - a tenant admin may cancel (actCancel);
//   - a laptop with no recorded owner refuses every action except cancel.
//
// On a server or sandbox Nullify checks operators/members, and the host needs
// a named actor.
func authorize(e Enrolment, cfg Config, action string, actor agentwire.Actor) string {
	if actor.UserID == "" {
		return AckUnauthorized
	}
	if e.Kind != KindLaptop {
		return ""
	}
	if action == actCancel {
		return ""
	}
	if e.OwnerUserID == "" {
		return AckUnauthorized
	}
	if actor.UserID == e.OwnerUserID {
		return ""
	}
	if ownerOnly[action] {
		return AckUnauthorized
	}
	if action == actStreamView && !cfg.MembersMayWatch {
		return AckUnauthorized
	}
	return ""
}
