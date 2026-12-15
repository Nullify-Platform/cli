package operator

import (
	"errors"
	"fmt"
	"io"

	"github.com/spf13/pflag"
)

// confirmReleaseFlag adds --confirm-release, the release name that confirms
// a change that cannot be undone without a prompt.
func confirmReleaseFlag(flags *pflag.FlagSet, value *string) {
	flags.StringVar(value, "confirm-release", "", "the release name, to confirm a change that cannot be undone without a prompt (--yes does not confirm it)")
}

// confirmDestructive asks for the release name before a change that cannot
// be undone. --confirm-release with the release name confirms it; --yes does
// not, so a script must name the release. Without the flag it reads the name
// from standard input.
func confirmDestructive(k *kube, in io.Reader, yes bool, given, what string) error {
	switch {
	case given != "" && given != k.release:
		return fmt.Errorf("%w: --confirm-release %q is not the release %q; nothing changed", ErrInvalidOption, given, k.release)
	case given == k.release:
		return nil
	case yes:
		return fmt.Errorf("%w. %s. Run the same command with --confirm-release %s; --yes does not confirm it. Nothing changed", ErrNotConfirmable, what, k.release)
	}
	_, _ = fmt.Fprintf(k.stderr, "%s. Type the release name (%s) to continue: ", what, k.release)
	if err := confirm(in, k.release); err != nil {
		if errors.Is(err, ErrNotConfirmed) {
			return fmt.Errorf("%w: the release name was not typed; nothing changed. --confirm-release %s confirms without a prompt", err, k.release)
		}
		return err
	}
	return nil
}
