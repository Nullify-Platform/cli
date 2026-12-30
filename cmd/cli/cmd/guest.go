package cmd

import (
	"os"

	"github.com/nullify-platform/cli/internal/guestcli"
)

func init() {
	rootCmd.AddCommand(guestcli.Commands()...)
}

// inGuest reports whether this process runs in a Nullify sandbox guest.
func inGuest() bool { return guestcli.Detected(os.Getenv) }
