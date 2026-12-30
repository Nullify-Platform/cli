// Wire types shared with the Nullify service. Do not edit; run make fetch-agentwire.

package agentwire

import (
	"encoding/json"
	"fmt"
	"slices"
	"time"
)

// Limits of a tabs stream. A state is one stream frame of at most
// MaxStreamDataBytes: a host clips titles and addresses, and leaves out the
// last tabs of a browser that has more than fit.
const (
	MaxTabsFramesPerSec = 2
	MaxBrowserTabs      = 32
	MaxTabTitleBytes    = 128
	MaxTabURLBytes      = 384
	maxTabsIDBytes      = 64
)

// Operations of a TabsRequest. A shell opens with a shell stream, and a tab with
// a browser stream.
const (
	TabsShellClose   = "shell.close"
	TabsBrowserClose = "tab.close"
)

// TabsOps lists every operation of a tabs stream.
var TabsOps = []string{TabsShellClose, TabsBrowserClose}

// TabsRequest is the data of an input frame of a tabs stream. The next state
// carries the ID in its Reply. Target is the number of a shell or of a tab of the
// sender.
type TabsRequest struct {
	ID     string `json:"id"`
	Op     string `json:"op"`
	Target string `json:"target"`
}

// Validate checks the id, the operation and the field that it needs.
func (r TabsRequest) Validate() error {
	if err := requireField("id", r.ID); err != nil {
		return err
	}
	if len(r.ID) > maxTabsIDBytes {
		return invalid("an id has at most %d bytes", maxTabsIDBytes)
	}
	if !slices.Contains(TabsOps, r.Op) {
		return fmt.Errorf("%w: op %q is not one of %v", ErrUnsupported, r.Op, TabsOps)
	}
	if r.Op == TabsBrowserClose {
		return checkTabTarget(r.Target)
	}
	return checkShellTarget(r.Target)
}

// DecodeTabsRequest parses and validates the data of an input frame of a tabs
// stream.
func DecodeTabsRequest(raw []byte) (TabsRequest, error) {
	var r TabsRequest
	if err := json.Unmarshal(raw, &r); err != nil {
		return TabsRequest{}, invalid("tabs request is not JSON: %v", err)
	}
	if err := r.Validate(); err != nil {
		return TabsRequest{}, err
	}
	return r, nil
}

// TabsState is the data of a data frame of a tabs stream: the whole list. The
// host sends it when a viewer joins, when it changes and after each request.
type TabsState struct {
	// Shells are the running shells of the person who opened the stream.
	Shells  []ShellTab  `json:"shells"`
	Browser BrowserTabs `json:"browser"`
	Limits  TabsLimits  `json:"limits"`
	Reply   *TabsReply  `json:"reply,omitempty"`
}

// ShellTab is a running shell. Target opens it with a shell stream.
type ShellTab struct {
	Target    string    `json:"target"`
	Title     string    `json:"title"`
	StartedAt time.Time `json:"startedAt"`
}

// BrowserTabs is the browser of a session. Offered is false on a host with no
// browser. AgentTab is the tab that the agent uses.
type BrowserTabs struct {
	Offered  bool         `json:"offered"`
	Running  bool         `json:"running"`
	AgentTab string       `json:"agentTab,omitempty"`
	Tabs     []BrowserTab `json:"tabs"`
}

// BrowserTab is a tab. TargetID is the target of a cdp stream that stays on
// the tab. Target is set on a tab of the person who opened the stream: it is the
// target of the browser stream that shows it.
type BrowserTab struct {
	Target   string `json:"target,omitempty"`
	TargetID string `json:"targetId"`
	Title    string `json:"title"`
	URL      string `json:"url"`
}

// TabsLimits are the caps that the host applies to one person.
type TabsLimits struct {
	Shells int `json:"shells"`
	Tabs   int `json:"tabs"`
}

// TabsReply is the result of the request with ID. Error is a sentence, and empty
// when the request worked.
type TabsReply struct {
	ID    string `json:"id"`
	Error string `json:"error,omitempty"`
}
