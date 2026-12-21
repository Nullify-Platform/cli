//go:build !windows

package daemon

import (
	"os"
	"slices"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

type sentSignal struct {
	pid int
	sig syscall.Signal
}

// TestStopAllSignalsOnlyWhatItMayStop runs stopAll on a fake process table
// with a fake signal, so it never signals a real process. A process that
// a signal stops leaves the table.
func TestStopAllSignalsOnlyWhatItMayStop(t *testing.T) {
	self := os.Getpid()
	tests := []struct {
		name       string
		groups     []int
		table      []int
		refused    []int
		wantSent   []sentSignal
		wantRounds int
	}{
		{name: "pid 1 and the host itself are never signalled", groups: []int{1}, table: []int{1, self},
			wantSent: []sentSignal{}, wantRounds: 1},
		{name: "a process that the host may not stop is signalled once and not waited for", groups: []int{200}, table: []int{1, self, 100, 101}, refused: []int{101},
			wantSent: []sentSignal{{-200, syscall.SIGKILL}, {100, syscall.SIGKILL}, {101, syscall.SIGKILL}}, wantRounds: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			table := slices.Clone(tt.table)
			sent := []sentSignal{}
			rounds := 0
			groups := map[int]bool{}
			for _, g := range tt.groups {
				groups[g] = true
			}
			s := &hostServer{groups: groups, tree: newTreeTracker(),
				descendants: func(pid int) ([]int, error) {
					require.Equal(t, self, pid)
					rounds++
					return slices.Clone(table), nil
				},
				signal: func(pid int, sig syscall.Signal) error {
					sent = append(sent, sentSignal{pid, sig})
					if slices.Contains(tt.refused, pid) {
						return syscall.EPERM
					}
					table = slices.DeleteFunc(table, func(p int) bool { return p == pid })
					return nil
				},
			}
			s.stopAll()
			require.Equal(t, tt.wantSent, sent)
			require.Equal(t, tt.wantRounds, rounds)
		})
	}
}
