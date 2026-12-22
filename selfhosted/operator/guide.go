package operator

import (
	_ "embed"
	"fmt"
	"io"

	"github.com/spf13/cobra"
)

//go:embed guide.md
var guideText string

// guideCommand prints how a tool or script operates an install.
func guideCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "guide",
		Short: "Print how an AI assistant or a script operates an install: previews, exit codes, confirmations, steps of a person",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return emit(cmd, map[string]string{"guide": guideText}, func(w io.Writer) error {
				_, err := fmt.Fprint(w, guideText)
				return err
			})
		},
	}
}
