package daemon

import (
	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/agentwire"
)

const shellsSupported = false

type shellKey struct{ userID, n string }

// shells does not run on Windows, which is never a sandbox.
type shells struct{}

func newShells([]string, string, []string) *shells { return &shells{} }

// PID is 0: there are no shells.
func (*shells) PID() int { return 0 }

// Open returns ErrUnsupportedPlatform.
func (*shells) Open(shellKey, func([]byte), func()) (agentlink.StreamSource, error) {
	return nil, ErrUnsupportedPlatform
}

// List returns no shells.
func (*shells) List(string) []agentwire.ShellTab { return []agentwire.ShellTab{} }

// End does nothing.
func (*shells) End(shellKey) {}

// Close does nothing.
func (*shells) Close() {}
