// Wire types shared with the Nullify service. Do not edit; run make fetch-agentwire.

// Wire types shared with the Nullify service. Do not edit; run make fetch-agentwire.

// Package agentwire holds the wire types of the Nullify agent link: the
// messages a host (a CLI daemon on a laptop or server, or a sandbox relay)
// and Nullify send over the Nullify WebSocket, the ACP session updates the
// events carry, and the stream frames of the terminal and browser viewers.
//
// The package uses only the standard library. The public CLI repository keeps
// a verbatim copy in internal/agentwire (make fetch-agentwire), and both
// repositories test the same golden fixtures in testdata. The ACP types in
// acp.go are the ACP wire types that the CLI uses.
package agentwire

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Protocol is the agent link protocol a hello names.
const Protocol = "nullify-agentlink/1"

// Version is the envelope version this package writes and reads.
const Version = 1

// Envelope actions on the WebSocket.
const (
	ActionAgent  = "agent"
	ActionStream = "stream"
)

// Limits of the agent link. The WebSocket refuses messages over 128 KB, and
// a client sends a message of more than MaxFrameBytes only in fragments.
// Every message stays under MaxMessageBytes. A stream message is one frame of
// at most MaxFrameBytes, which hosts and browsers send and receive whole:
// MaxStreamDataBytes and MaxCDPFrameBytes keep its base64 data and its other
// fields under that size. A host keeps each cdp screencast frame within
// MaxCDPFrameBytes: it caps the viewport or lowers the JPEG quality. A
// host joins the pty output of each 100 ms into one data frame, so a pty
// stream sends at most MaxPTYFramesPerSec frames: each frame costs one
// message in, one message out per viewer and one call of the Nullify
// service. A host runs at most MaxStreamsPerSession streams of a session at
// once, of which one person has MaxStreamsPerPerson. It runs at most
// MaxShellsPerSession shells, of which one person has MaxShellsPerPerson. One
// person has MaxTabsPerPerson browser tabs of their own.
const (
	MaxMessageBytes        = 96 * 1024
	MaxFrameBytes          = 32 * 1024
	MaxBatchItems          = 64
	MaxUnackedItems        = 256
	MaxUnackedBytes        = 1 << 20
	MaxUpdateBytes         = 32 * 1024
	MaxStreamDataBytes     = 22 * 1024
	MaxStreamsPerSession   = 24
	MaxStreamsPerPerson    = 12
	MaxShellsPerPerson     = 8
	MaxShellsPerSession    = 16
	MaxTabsPerPerson       = 8
	MaxStreamBytesPerSec   = 256 * 1024
	MaxCDPFrameBytes       = MaxStreamDataBytes
	MaxCDPFramesPerSec     = 5
	MaxPTYFramesPerSec     = 10
	CDPJPEGQuality         = 60
	HeartbeatInterval      = 20 * time.Second
	StreamIdleTimeout      = 10 * time.Minute
	CommandExpiry          = 10 * time.Minute
	HostOnlineWindow       = 90 * time.Second
	LinkTokenLifetime      = 10 * time.Minute
	RevocationCheckMaxTime = 30 * time.Second
	// StreamGrantLifetime is how long a stream.joined grant lasts.
	StreamGrantLifetime = 60 * time.Second
	// StreamGrantRenewal is how often a viewer sends stream.join again while
	// it views a stream.
	StreamGrantRenewal = 30 * time.Second
	// StreamReorderWait is how long a receiver holds the frames after a
	// missing seq. Nullify can deliver frames out of order.
	StreamReorderWait = 250 * time.Millisecond
	// PresenceTTL is how long a viewer's ephemeral presence entry stays live
	// without a refresh.
	PresenceTTL = 60 * time.Second
)

// Host kinds. A sandbox is a sandbox that Nullify runs, and nullify is a run
// that Nullify hosts, such as a job.
const (
	HostSandbox = "sandbox"
	HostLaptop  = "laptop"
	HostServer  = "server"
	HostNullify = "nullify"
)

// HostKinds lists every host kind.
var HostKinds = []string{HostSandbox, HostLaptop, HostServer, HostNullify}

// Origin kinds: what started a session.
const (
	OriginOperatorChat  = "operator_chat"
	OriginAPI           = "api"
	OriginCLI           = "cli"
	OriginDesktop       = "desktop"
	OriginDaemon        = "daemon"
	OriginSlack         = "slack"
	OriginTeams         = "teams"
	OriginJob           = "job"
	OriginParentSession = "parent_session"
	OriginPlugin        = "plugin"
)

// OriginKinds lists every origin kind.
var OriginKinds = []string{OriginOperatorChat, OriginAPI, OriginCLI, OriginDesktop, OriginDaemon, OriginSlack, OriginTeams, OriginJob, OriginParentSession, OriginPlugin}

// Session statuses.
const (
	StatusQueued       = "queued"
	StatusProvisioning = "provisioning"
	StatusRunning      = "running"
	StatusPaused       = "paused"
	StatusCompleted    = "completed"
	StatusFailed       = "failed"
	StatusStopped      = "stopped"
	StatusTimedOut     = "timed_out"
)

// Statuses lists every session status.
var Statuses = []string{StatusQueued, StatusProvisioning, StatusRunning, StatusPaused, StatusCompleted, StatusFailed, StatusStopped, StatusTimedOut}

// TerminalStatuses lists the statuses a session does not leave.
var TerminalStatuses = []string{StatusCompleted, StatusFailed, StatusStopped, StatusTimedOut}

// IsTerminalStatus reports whether a session in status has ended.
func IsTerminalStatus(status string) bool {
	return slices.Contains(TerminalStatuses, status)
}

// Session modes.
const (
	ModeCoding   = "coding"
	ModeSecurity = "security"
)

// Modes lists every session mode.
var Modes = []string{ModeCoding, ModeSecurity}

// Token sources: who pays for a session's model calls.
const (
	TokenSourceNullify  = "nullify"
	TokenSourceCustomer = "customer"
)

// TokenSources lists every token source.
var TokenSources = []string{TokenSourceNullify, TokenSourceCustomer}

// Sandbox compute size tiers.
const (
	SandboxSizeSmall  = "small"
	SandboxSizeMedium = "medium"
	SandboxSizeLarge  = "large"
	SandboxSizeXLarge = "xlarge"
)

// SandboxSizes lists every sandbox compute size tier.
var SandboxSizes = []string{SandboxSizeSmall, SandboxSizeMedium, SandboxSizeLarge, SandboxSizeXLarge}

// IsSandboxSize reports whether size is a valid sandbox compute size tier.
func IsSandboxSize(size string) bool {
	return slices.Contains(SandboxSizes, size)
}

// Commands a person sends to a session.
const (
	CommandMessage  = "message"
	CommandAnswer   = "answer"
	CommandPause    = "pause"
	CommandResume   = "resume"
	CommandCancel   = "cancel"
	CommandTakeover = "takeover"
	CommandRelease  = "release"
	CommandResize   = "resize"
)

// Commands lists every command kind.
var Commands = []string{CommandMessage, CommandAnswer, CommandPause, CommandResume, CommandCancel, CommandTakeover, CommandRelease, CommandResize}

// Request kinds.
const (
	RequestPermission = "permission"
	RequestQuestion   = "question"
	RequestPlan       = "plan"
)

// RequestKinds lists every request kind.
var RequestKinds = []string{RequestPermission, RequestQuestion, RequestPlan}

// Answer types of a request. They are values of the action item answer_type.
const (
	AnswerApproveDeny  = "approve_deny"
	AnswerSingleChoice = "single_choice"
	AnswerMultiChoice  = "multi_choice"
	AnswerFreeText     = "free_text"
	AnswerYesNo        = "yes_no"
)

// AnswerTypes lists every answer type a request may use.
var AnswerTypes = []string{AnswerApproveDeny, AnswerSingleChoice, AnswerMultiChoice, AnswerFreeText, AnswerYesNo}

// Clients an answer can arrive from.
const (
	ViaWeb     = "web"
	ViaDesktop = "desktop"
	ViaMobile  = "mobile"
	ViaCLI     = "cli"
	ViaSlack   = "slack"
	ViaTeams   = "teams"
	ViaEmail   = "email"
	ViaHost    = "host"
)

// Vias lists every client an answer can arrive from.
var Vias = []string{ViaWeb, ViaDesktop, ViaMobile, ViaCLI, ViaSlack, ViaTeams, ViaEmail, ViaHost}

// Sync levels: how much of a session the host sends. In SyncMetadata the host
// sends no transcript text.
const (
	SyncMetadata = "metadata"
	SyncFull     = "full"
)

// SyncLevels lists every sync level.
var SyncLevels = []string{SyncMetadata, SyncFull}

// Reasons a host withdraws a request.
const (
	CancelAnsweredLocally = "answered_locally"
	CancelNotNeeded       = "not_needed"
)

// CancelReasons lists every reason a host withdraws a request.
var CancelReasons = []string{CancelAnsweredLocally, CancelNotNeeded}

// Event item types in an events batch.
const (
	EventSessionUpdate = "session.update"
	EventStatus        = "status"
	EventUsage         = "usage"
	EventError         = "error"
	EventDiffChanged   = "diff.changed"
)

// EventTypes lists every event item type that this version knows. Nullify
// stores other types too.
var EventTypes = []string{EventSessionUpdate, EventStatus, EventUsage, EventError, EventDiffChanged}

// maxEventTypeBytes is the longest event item type.
const maxEventTypeBytes = 64

// validEventType reports whether t can name an event item type: lower case
// letters and dots. Nullify stores a type that it does not know, so an event
// type of a newer host never holds up the events after it.
func validEventType(t string) bool {
	return t != "" && len(t) <= maxEventTypeBytes && strings.Trim(t, "abcdefghijklmnopqrstuvwxyz.") == ""
}

// Kinds of a request option: what choosing the option means. The first four
// are the ACP permission option kinds; OptionChoice is an answer that allows
// or rejects nothing.
const (
	OptionAllowOnce    = "allow_once"
	OptionAllowAlways  = "allow_always"
	OptionRejectOnce   = "reject_once"
	OptionRejectAlways = "reject_always"
	OptionChoice       = "choice"
)

// OptionKinds lists every request option kind.
var OptionKinds = []string{OptionAllowOnce, OptionAllowAlways, OptionRejectOnce, OptionRejectAlways, OptionChoice}

// Stream kinds of a viewer stream. A port stream is a view-only preview: a
// screencast of a host-side headless tab, not proxied HTTP. A pty stream is the
// terminal of the agent. A shell stream is a person's own shell in the working
// directory of the session: its target is a number from 1 to
// MaxShellsPerPerson. An fs stream carries an FSRequest in each input frame and
// an FSReply in each data frame. A cdp stream shows the tab of the agent, or the
// tab whose id is its target. A browser stream is a person's own tab in the
// browser of the session: its target is a number from 1 to MaxTabsPerPerson, and
// it carries what a cdp stream carries. A tabs stream lists the shells of the person
// who opened it and the tabs of the session's browser: a TabsState in each data
// frame and a TabsRequest in each input frame. StreamSpec holds the rules of
// each kind.
const (
	StreamPTY      = "pty"
	StreamPort     = "port"
	StreamCDP      = "cdp"
	StreamShell    = "shell"
	StreamFS       = "fs"
	StreamTabs     = "tabs"
	StreamBrowser  = "browser"
	StreamPresence = "presence"
)

// Error codes of an error message.
const (
	ErrorCodeTooLarge     = "too_large"
	ErrorCodeInvalid      = "invalid"
	ErrorCodeUnauthorized = "unauthorized"
	ErrorCodeExpired      = "expired"
	ErrorCodeInternal     = "internal"
	// ErrorCodeUnsupported refuses a message, or a value in it, that the
	// receiver does not know: the sender is newer. The sender does not send
	// it again.
	ErrorCodeUnsupported = "unsupported"
	// ErrorCodeUnsupportedVersion refuses a host whose protocol Nullify does
	// not speak. The host stops linking until its CLI is updated.
	ErrorCodeUnsupportedVersion = "unsupported_version"
	// ErrorCodeRevoked tells a host that Nullify refuses it for good: its
	// host is revoked, unknown or not enrolled, or its session ended. The
	// host stops linking.
	ErrorCodeRevoked = "revoked"
	// ErrorCodeNotFound names a session, request or stream that does not
	// exist for the sender.
	ErrorCodeNotFound = "not_found"
	// ErrorCodeConflict refuses an action that the current state does not
	// allow.
	ErrorCodeConflict = "conflict"
	// ErrorCodeTakenOver refuses a message or a release from a person who does
	// not control a taken-over session.
	ErrorCodeTakenOver = "taken_over"
	// ErrorCodeRateLimited refuses a frame over a stream rate cap, a join
	// over the join rate or a quota, and a hello or heartbeat over the cap
	// of live links of one host or of linked hosts of one tenant. A hello or
	// heartbeat that is refused also closes its link.
	ErrorCodeRateLimited = "rate_limited"
	// ErrorCodeTooManyViewers refuses a stream.join over a viewer cap: the
	// viewers of the stream, the viewer grants of the tenant, the open
	// streams of the tenant, the viewer connections of the person, or the
	// streams the person views. The message says which. The viewer can join
	// again when a view closes.
	ErrorCodeTooManyViewers = "too_many_viewers"
	// ErrorCodeHostGone tells a viewer that the host of the stream is
	// offline.
	ErrorCodeHostGone = "host_gone"
)

// ErrInvalidMessage is the error every validation failure wraps.
var ErrInvalidMessage = errors.New("agentwire: invalid message")

// ErrTooLarge is the error a message over a size limit wraps.
var ErrTooLarge = fmt.Errorf("%w: too large", ErrInvalidMessage)

// ErrUnsupported is the error a message wraps that is well formed but names
// a type or a value this version does not know.
var ErrUnsupported = fmt.Errorf("%w: not supported", ErrInvalidMessage)

// ErrUnknownType is the error a message of an unknown type wraps.
var ErrUnknownType = fmt.Errorf("%w: unknown type", ErrUnsupported)

// ErrUnsupportedVersion is the error a message of another protocol or
// envelope version wraps.
var ErrUnsupportedVersion = fmt.Errorf("%w: unsupported version", ErrInvalidMessage)

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrInvalidMessage}, args...)...)
}

func requireField(name, value string) error {
	if value == "" {
		return invalid("%s is required", name)
	}
	return nil
}

func requireOneOf(name, value string, allowed []string) error {
	if !slices.Contains(allowed, value) {
		return fmt.Errorf("%w: %s %q is not one of %v", ErrUnsupported, name, value, allowed)
	}
	return nil
}

const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// IsULID reports whether s is a canonical ULID: 26 Crockford base32
// characters whose first character is at most 7.
func IsULID(s string) bool {
	if len(s) != 26 || s[0] > '7' {
		return false
	}
	for i := range len(s) {
		if strings.IndexByte(crockford, s[i]) < 0 {
			return false
		}
	}
	return true
}
