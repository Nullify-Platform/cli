// Package gitsafe gives the options that keep a git command from running a program that the configuration of a
// repository names, so that the CLI can read a repository that the user does not trust.
package gitsafe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// ErrUnsafeConfig is returned when the configuration of a repository names a filter that the options cannot turn off.
var ErrUnsafeConfig = errors.New("the git configuration of the repository names a filter that cannot be turned off")

// baseOptions turn off the programs that any repository configuration can name for the read-only commands of the CLI:
// the file system monitor, an external diff program and the signature check of git log. Diff commands also pass
// --no-ext-diff and --no-textconv.
var baseOptions = []string{
	"-c", "core.fsmonitor=false",
	"-c", "diff.external=",
	"-c", "log.showSignature=false",
	"-c", "core.quotePath=false",
}

// Env are the environment variables of a git command that the CLI runs: no prompt, no optional lock and no pager.
var Env = []string{"GIT_TERMINAL_PROMPT=0", "GIT_OPTIONAL_LOCKS=0", "GIT_PAGER=cat", "GIT_EXTERNAL_DIFF="}

// Options returns the -c options of a git command in the repository at dir. Besides baseOptions, they empty the clean,
// smudge and process programs of every filter that the configuration of the repository itself defines (its
// .git/config, its worktree config and the files they include), because a diff, a status or a file list runs the
// filter of each changed file that .gitattributes marks. Filters of the user's own and the system configuration, such
// as Git LFS, keep working.
func Options(ctx context.Context, dir string) ([]string, error) {
	return OptionsWithGit(ctx, dir, "git")
}

// OptionsWithGit reads the filter configuration with the selected Git executable.
func OptionsWithGit(ctx context.Context, dir, bin string) ([]string, error) {
	cmd := exec.CommandContext(ctx, bin, append(append([]string{"-C", dir}, baseOptions...),
		"config", "--show-scope", "--name-only", "-z", "--get-regexp", `^filter\.`)...)
	cmd.Env = append(os.Environ(), Env...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit) && exit.ExitCode() == 1 && len(out) == 0:
		// No filter is configured.
	case err != nil:
		return nil, fmt.Errorf("read the git filters: %w: %s", err, strings.TrimSpace(stderr.String()))
	}

	opts := append([]string(nil), baseOptions...)
	seen := map[string]bool{}
	fields := strings.Split(string(out), "\x00")
	for i := 0; i+1 < len(fields); i += 2 {
		scope, key := fields[i], fields[i+1]
		if scope != "local" && scope != "worktree" {
			continue
		}
		name := strings.TrimPrefix(key, "filter.")
		dot := strings.LastIndex(name, ".")
		if dot <= 0 {
			continue
		}
		name = name[:dot]
		if seen[name] {
			continue
		}
		seen[name] = true
		if strings.ContainsAny(name, "=\n") {
			return nil, fmt.Errorf("%w: %q", ErrUnsafeConfig, name)
		}
		for _, v := range []string{"clean=", "smudge=", "process=", "required=false"} {
			opts = append(opts, "-c", "filter."+name+"."+v)
		}
	}
	return opts, nil
}
