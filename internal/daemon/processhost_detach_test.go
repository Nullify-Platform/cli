//go:build linux || darwin

package daemon

import "testing"

func TestProcessHostStopEndsDetachedCommands(t *testing.T) {
	tests := []struct {
		name string
		mode string
	}{
		{name: "a command that moved to its own session", mode: "detach"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			requireStopEnds(t, tc.mode)
		})
	}
}
