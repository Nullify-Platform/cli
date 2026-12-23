package commands

import (
	"fmt"
	"strconv"

	"github.com/spf13/cobra"
)

// optionalBoolFlag reads a true/false option of a generated command. It returns
// nil when the option is omitted or empty, and an error for a value that
// strconv.ParseBool does not accept, so a typing error cannot invert a filter.
func optionalBoolFlag(cmd *cobra.Command, name string) (*bool, error) {
	value, err := cmd.Flags().GetString(name)
	if err != nil {
		return nil, err
	}
	if value == "" {
		return nil, nil
	}

	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return nil, fmt.Errorf("invalid value %q for --%s: use true or false", value, name)
	}

	return &parsed, nil
}
