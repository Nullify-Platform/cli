package daemon

import (
	"os"
	"testing"
)

// TestMain lets the test binary play `nullify daemon process-host`, which each
// session starts.
func TestMain(m *testing.M) {
	if len(os.Args) == 4 && os.Args[1] == "daemon" && os.Args[2] == "process-host" {
		_ = ServeProcessHost(os.Args[3], os.Stdin, os.Stdout)
		os.Exit(0)
	}
	os.Exit(m.Run())
}
