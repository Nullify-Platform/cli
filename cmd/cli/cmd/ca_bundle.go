package cmd

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/nullify-platform/cli/internal/auth"
)

// enteredCABundle returns the absolute path of the CA bundle that --ca-bundle or NULLIFY_CA_BUNDLE names, and which
// of the two named it. The path is empty when neither did.
func enteredCABundle() (path, source string, err error) {
	path, source = caBundle, "--ca-bundle"
	if path == "" {
		path, source = os.Getenv("NULLIFY_CA_BUNDLE"), "NULLIFY_CA_BUNDLE"
	}
	if path == "" {
		return "", "", nil
	}

	abs, err := filepath.Abs(path)
	if err != nil {
		return "", "", fmt.Errorf("CA bundle %s from %s: %w", path, source, err)
	}
	return abs, source, nil
}

// configuredCABundle returns the absolute path of the CA bundle to trust: --ca-bundle, NULLIFY_CA_BUNDLE, the managed
// caBundle, then the bundle saved for the selected host. It returns "" when none is set, and an error that names the
// source when the file does not exist.
func configuredCABundle(ctx context.Context) (string, error) {
	path, source, err := enteredCABundle()
	if err != nil {
		return "", withExitCode(1, err)
	}
	if path == "" && managedSettings.Present() {
		path, source = managedSettings.CABundle, managedSettings.Origin("caBundle")
	}
	if path == "" {
		selected, err := resolveHostE(ctx)
		if err != nil {
			// A command that needs the host reports this error itself.
			return "", nil
		}
		path, err = auth.CABundleFor(selected)
		if err != nil {
			return "", fmt.Errorf("read the CA bundle saved for %s: %w", selected, err)
		}
		source = fmt.Sprintf("the sign-in to %s (give --ca-bundle with the new path to 'nullify auth login' to replace it)", selected)
	}
	if path == "" {
		return "", nil
	}

	if _, err := os.Stat(path); err != nil {
		return "", withExitCode(1, fmt.Errorf("CA bundle from %s: %w", source, err))
	}
	return path, nil
}

// rememberCABundle saves the CA bundle that this command names for target, so that editors, hooks and the daemon,
// which start without the flag and the environment of the shell, trust it too.
func rememberCABundle(target string) error {
	path, _, err := enteredCABundle()
	if err != nil || path == "" {
		return err
	}
	if err := auth.SaveCABundle(target, path); err != nil {
		return fmt.Errorf("CA bundle %s not saved for %s: %w", path, target, err)
	}
	return nil
}
