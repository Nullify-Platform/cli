// Wire types shared with the Nullify service. Do not edit; run make fetch-agentwire.

package agentwire

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOpenAppliesTheRulesOfItsKind(t *testing.T) {
	tests := []struct {
		name        string
		open        Open
		interactive bool
		wantErr     error
	}{
		{name: "terminal of the agent", open: Open{Kind: StreamPTY, Target: "session"}, interactive: true},
		{name: "terminal to watch", open: Open{Kind: StreamPTY}},
		{name: "first shell", open: Open{Kind: StreamShell, Target: "1"}, interactive: true},
		{name: "last shell", open: Open{Kind: StreamShell, Target: "8"}, interactive: true},
		{name: "shell to watch", open: Open{Kind: StreamShell, Target: "1"}, wantErr: ErrInvalidMessage},
		{name: "shell over the cap", open: Open{Kind: StreamShell, Target: "9"}, interactive: true, wantErr: ErrInvalidMessage},
		{name: "shell 0", open: Open{Kind: StreamShell, Target: "0"}, interactive: true, wantErr: ErrInvalidMessage},
		{name: "shell with a padded number", open: Open{Kind: StreamShell, Target: "01"}, interactive: true, wantErr: ErrInvalidMessage},
		{name: "shell with no number", open: Open{Kind: StreamShell}, interactive: true, wantErr: ErrInvalidMessage},
		{name: "files", open: Open{Kind: StreamFS}},
		{name: "interactive files", open: Open{Kind: StreamFS}, interactive: true, wantErr: ErrInvalidMessage},
		{name: "files of another folder", open: Open{Kind: StreamFS, Target: "/etc"}, wantErr: ErrInvalidMessage},
		{name: "last tab of a person", open: Open{Kind: StreamBrowser, Target: "8"}, interactive: true},
		{name: "tab over the cap", open: Open{Kind: StreamBrowser, Target: "9"}, interactive: true, wantErr: ErrInvalidMessage},
		{name: "own tab to watch", open: Open{Kind: StreamBrowser, Target: "1"}, wantErr: ErrInvalidMessage},
		{name: "tab list", open: Open{Kind: StreamTabs}, interactive: true},
		{name: "tab list to watch", open: Open{Kind: StreamTabs}, wantErr: ErrInvalidMessage},
		{name: "tab list with a target", open: Open{Kind: StreamTabs, Target: "1"}, interactive: true, wantErr: ErrInvalidMessage},
		{name: "browser", open: Open{Kind: StreamCDP, Target: "page"}, interactive: true},
		{name: "browser without a page", open: Open{Kind: StreamCDP}, wantErr: ErrInvalidMessage},
		{name: "port", open: Open{Kind: StreamPort, Target: "3000"}},
		{name: "interactive port", open: Open{Kind: StreamPort, Target: "3000"}, interactive: true, wantErr: ErrInvalidMessage},
		{name: "kind of a later version", open: Open{Kind: "vnc"}, wantErr: ErrInvalidMessage},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			message := StreamOpen{SessionID: "s", StreamID: "st", Epoch: 1, ControlID: "st:1", Open: tt.open, Interactive: tt.interactive, Actor: Actor{UserID: "ann"}}
			require.ErrorIs(t, message.Validate(), tt.wantErr)
		})
	}
}

func TestOfferedCapabilities(t *testing.T) {
	all := []string{"takeover", "pty", "port", "pause", "cdp", "fs", "shell", "tabs", "browser", "model"}
	tests := []struct {
		name   string
		kind   string
		listed []string
		want   []string
	}{
		{name: "sandbox", kind: HostSandbox, listed: all, want: []string{"browser", "cdp", "fs", "model", "pause", "port", "pty", "shell", "tabs", "takeover"}},
		{name: "laptop may offer a shell but never files", kind: HostLaptop, listed: all, want: []string{"browser", "cdp", "model", "pause", "port", "pty", "shell", "tabs", "takeover"}},
		{name: "server may offer a shell but never files", kind: HostServer, listed: all, want: []string{"browser", "cdp", "model", "pause", "port", "pty", "shell", "tabs", "takeover"}},
		{name: "a session with no terminal", kind: HostLaptop, listed: []string{"port", "cdp"}, want: []string{"cdp", "port"}},
		{name: "a host that lists nothing", kind: HostSandbox, listed: nil, want: []string{}},
		{name: "a capability of a later version", kind: HostSandbox, listed: []string{"pty", "vnc"}, want: []string{"pty"}},
		{name: "a capability named twice", kind: HostSandbox, listed: []string{"pty", "pty"}, want: []string{"pty"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, OfferedCapabilities(tt.kind, tt.listed))
		})
	}
}

func TestInputFollowsTheRuleOfTheStream(t *testing.T) {
	tests := []struct {
		name       string
		kind       string
		user       string
		controller string
		want       bool
	}{
		{name: "controller types in the agent's terminal", kind: StreamPTY, user: "bob", controller: "bob", want: true},
		{name: "nobody took over", kind: StreamPTY, user: "ann", want: true},
		{name: "another person took over", kind: StreamPTY, user: "ann", controller: "bob"},
		{name: "opener's shell needs no take-over", kind: StreamShell, user: "ann", controller: "bob", want: true},
		{name: "controller in a shell of another person", kind: StreamShell, user: "bob", controller: "bob"},
		{name: "opener's tab needs no take-over", kind: StreamBrowser, user: "ann", controller: "bob", want: true},
		{name: "controller in a tab of another person", kind: StreamBrowser, user: "bob", controller: "bob"},
		{name: "opener's tab list needs no take-over", kind: StreamTabs, user: "ann", controller: "bob", want: true},
		{name: "opener writes files", kind: StreamFS, user: "ann", want: true},
		{name: "another driver writes files after a take-over", kind: StreamFS, user: "bob", controller: "ann", want: true},
		{name: "controller uses the browser", kind: StreamCDP, user: "bob", controller: "bob", want: true},
		{name: "port preview", kind: StreamPort, user: "ann", controller: "ann"},
		{name: "nobody", kind: StreamPTY},
		{name: "nobody writes files", kind: StreamFS},
		{name: "kind of a later version", kind: "vnc", user: "ann"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec, _ := SpecOf(tt.kind)
			require.Equal(t, tt.want, spec.MayInput(tt.user, "ann", tt.controller))
		})
	}
}
