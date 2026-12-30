package sessions

import (
	"os"
	"testing"

	"github.com/nullify-platform/cli/internal/daemon"
)

// TestMain lets the test binary play `nullify daemon process-host`, which each
// session of a test daemon starts.
func TestMain(m *testing.M) {
	if len(os.Args) == 4 && os.Args[1] == "daemon" && os.Args[2] == "process-host" {
		_ = daemon.ServeProcessHost(os.Args[3], os.Stdin, os.Stdout)
		os.Exit(0)
	}
	os.Exit(m.Run())
}
