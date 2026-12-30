// Wire types shared with the Nullify service. Do not edit; run make fetch-agentwire.

package agentwire

import (
	"slices"
	"strconv"
)

// InputRule says whose input frames a stream takes.
type InputRule string

const (
	// InputNone is a view-only stream.
	InputNone InputRule = "none"
	// InputController takes input from the person who took the session over,
	// and from each person who may drive the session while nobody did.
	InputController InputRule = "controller"
	// InputOpener takes input from the person who opened the stream, with no
	// take-over. Such a stream is always interactive.
	InputOpener InputRule = "opener"
	// InputDrivers takes requests from every viewer and marks the requests of
	// a person who may drive the session with Actor.MayWrite. Such a stream
	// is never interactive.
	InputDrivers InputRule = "drivers"
)

// StreamSpec is all that Nullify and a host need to know to carry one stream
// kind. A new kind is one row of streamSpecs, and on the host the source that
// serves it.
type StreamSpec struct {
	Kind string
	// SandboxOnly means that only a sandbox may offer the kind.
	SandboxOnly bool
	Input       InputRule
	// Messages means that each frame is one whole message in both
	// directions. Else a frame carries bytes that a sender may join and
	// split.
	Messages bool
	// Endable means that the person who opened the stream ends its source
	// with a close frame that has the reason StreamCloseEnded.
	Endable bool
	// FramesPerSec is the pace of the data frames of a host. Nullify refuses
	// the frames over MaxFramesPerSec, which leaves room for jitter.
	FramesPerSec    int
	MaxFramesPerSec int
	checkTarget     func(target string) error
}

var streamSpecs = []StreamSpec{
	{Kind: StreamPTY, Input: InputController, FramesPerSec: MaxPTYFramesPerSec, MaxFramesPerSec: MaxPTYFramesPerSec + 2, checkTarget: anyTarget},
	{Kind: StreamPort, Input: InputNone, Messages: true, FramesPerSec: MaxCDPFramesPerSec - 1, MaxFramesPerSec: MaxCDPFramesPerSec, checkTarget: checkPortTarget},
	{Kind: StreamCDP, Input: InputController, Messages: true, FramesPerSec: MaxCDPFramesPerSec - 1, MaxFramesPerSec: MaxCDPFramesPerSec, checkTarget: checkPageTarget},
	{Kind: StreamShell, Input: InputOpener, Endable: true, FramesPerSec: MaxPTYFramesPerSec, MaxFramesPerSec: MaxPTYFramesPerSec + 2, checkTarget: checkShellTarget},
	{Kind: StreamFS, SandboxOnly: true, Input: InputDrivers, Messages: true, FramesPerSec: MaxPTYFramesPerSec, MaxFramesPerSec: MaxPTYFramesPerSec + 2, checkTarget: checkNoTarget},
	{Kind: StreamBrowser, Input: InputOpener, Messages: true, Endable: true, FramesPerSec: MaxCDPFramesPerSec - 1, MaxFramesPerSec: MaxCDPFramesPerSec, checkTarget: checkTabTarget},
	{Kind: StreamTabs, Input: InputOpener, Messages: true, FramesPerSec: MaxTabsFramesPerSec, MaxFramesPerSec: MaxTabsFramesPerSec + 2, checkTarget: checkNoTarget},
}

// StreamKinds lists every stream kind.
var StreamKinds = streamKinds()

func streamKinds() []string {
	kinds := make([]string, 0, len(streamSpecs))
	for _, s := range streamSpecs {
		kinds = append(kinds, s.Kind)
	}
	return kinds
}

// SpecOf returns the spec of a stream kind. ok is false for a kind that this
// version does not know.
func SpecOf(kind string) (spec StreamSpec, ok bool) {
	i := slices.IndexFunc(streamSpecs, func(s StreamSpec) bool { return s.Kind == kind })
	if i < 0 {
		return StreamSpec{}, false
	}
	return streamSpecs[i], true
}

// MayInput reports whether userID may type into a stream that opener opened,
// in a session that controller took over. An empty controller is a session
// that nobody took over. For InputDrivers it reports whether userID may
// write. The caller checks first that userID may drive the session.
func (s StreamSpec) MayInput(userID, opener, controller string) bool {
	switch s.Input {
	case InputNone:
		return false
	case InputController:
		return userID != "" && (controller == "" || userID == controller)
	case InputOpener:
		return userID != "" && userID == opener
	case InputDrivers:
		return userID != ""
	}
	return false
}

// checkInteractive refuses an interactive flag that the input rule does not
// allow.
func (s StreamSpec) checkInteractive(interactive bool) error {
	switch {
	case interactive && (s.Input == InputNone || s.Input == InputDrivers):
		return invalid("a %s stream is not interactive", s.Kind)
	case !interactive && s.Input == InputOpener:
		return invalid("a %s stream is interactive", s.Kind)
	}
	return nil
}

// Capabilities lists what a host may offer for a session: each stream kind,
// and the commands that not every session takes. Every host takes the other
// commands.
var Capabilities = append(streamKinds(), CommandPause, CommandTakeover, CapabilityModel)

// CapabilityModel means that the session takes the Model of a message command.
const CapabilityModel = "model"

// OfferedCapabilities returns the capabilities in listed that a host of kind
// hostKind may offer, sorted and each once. It leaves out a capability that
// this version does not know.
func OfferedCapabilities(hostKind string, listed []string) []string {
	offered := slices.DeleteFunc(slices.Clone(Capabilities), func(c string) bool {
		spec, _ := SpecOf(c)
		return !slices.Contains(listed, c) || (spec.SandboxOnly && hostKind != HostSandbox)
	})
	slices.Sort(offered)
	return offered
}

func anyTarget(string) error { return nil }

func checkNoTarget(target string) error {
	if target != "" {
		return invalid("target %q: this stream has no target", target)
	}
	return nil
}

func checkPortTarget(target string) error {
	port, err := strconv.Atoi(target)
	if err != nil || port < 1 || port > 65535 {
		return invalid("port target %q must be a port from 1 to 65535", target)
	}
	return nil
}

func checkPageTarget(target string) error { return requireField("target", target) }

func checkShellTarget(target string) error {
	return checkNumberTarget(StreamShell, target, MaxShellsPerPerson)
}

func checkTabTarget(target string) error {
	return checkNumberTarget(StreamBrowser, target, MaxTabsPerPerson)
}

func checkNumberTarget(kind, target string, limit int) error {
	n, err := strconv.Atoi(target)
	if err != nil || n < 1 || n > limit || strconv.Itoa(n) != target {
		return invalid("%s target %q must be a number from 1 to %d", kind, target, limit)
	}
	return nil
}
