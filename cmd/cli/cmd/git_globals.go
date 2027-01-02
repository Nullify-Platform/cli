package cmd

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
)

type gitInvocation struct {
	prefix      []string
	command     string
	args        []string
	pushDir     string
	pushFlags   []string
	commitFlags []string
	// overridden is set when the global options can replace the hooks, the repository or the destination. The call is
	// complete, although parseGitInvocation also returns an error.
	overridden bool
}

// withOverrides returns the call with all its global options, for a computer where the user can change them. The launcher
// adds its own hooks after them, and the last value wins.
func (g gitInvocation) withOverrides() gitInvocation {
	var flags []string
	for i := 0; i < len(g.prefix); i++ {
		if g.prefix[i] == "-C" {
			i++
			continue
		}
		flags = append(flags, g.prefix[i])
	}
	g.pushFlags, g.commitFlags = flags, slices.Clone(flags)
	return g
}

func parseGitInvocation(args []string) (gitInvocation, error) {
	var call gitInvocation
	unsafePush := false
	unsafeCommit := false
	commandLineAlias, execPath := false, false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "-") {
			call.prefix, call.command, call.args = args[:i], arg, args[i+1:]
			call.overridden = true
			if execPath {
				return call, usageError("unsupported Git global option")
			}
			if commandLineAlias {
				return call, usageError("use a native Git command name instead of a command-line alias")
			}
			if (arg == "push" || (arg == "lfs" && gitSubcommand(args[i+1:]) == "push") || (arg == "subtree" && gitSubcommand(args[i+1:]) == "push")) && unsafePush {
				return call, usageError("unsupported Git push configuration. Use -C to select the repository and remove command-line overrides")
			}
			if (arg == "commit" || arg == "merge" || arg == "cherry-pick" || arg == "rebase" || arg == "am") && unsafeCommit {
				return call, usageError("unsupported Git commit configuration. Remove core.hooksPath, include.path, credential.helper, or hook overrides")
			}
			call.overridden = false
			return call, nil
		}

		key, value, attached := strings.Cut(arg, "=")
		switch key {
		case "-C", "-c", "--config-env", "--git-dir", "--work-tree", "--namespace", "--attr-source":
			if !attached {
				i++
				if i == len(args) {
					return call, usageError("Git %s requires a value", key)
				}
				value = args[i]
			} else if key == "-C" || key == "-c" {
				return call, usageError("use Git %s with a separate value", key)
			}
			switch key {
			case "-C":
				if call.pushDir == "" || filepath.IsAbs(value) {
					call.pushDir = value
				} else if value != "" {
					call.pushDir += string(os.PathSeparator) + value
				}
			case "-c", "--config-env":
				name, setting, hasValue := strings.Cut(value, "=")
				name = strings.ToLower(name)
				if strings.HasPrefix(name, "alias.") {
					commandLineAlias = true
				}
				if key == "-c" && hasValue && safeGitPushConfig(name, setting) {
					call.pushFlags = append(call.pushFlags, key, value)
				} else {
					unsafePush = true
				}
				if key == "-c" && hasValue && !unsafeGitHookConfig(name) {
					call.commitFlags = append(call.commitFlags, key, value)
				} else if unsafeGitHookConfig(name) {
					unsafeCommit = true
				}
			default:
				unsafePush = true
				if key == "--git-dir" || key == "--work-tree" {
					call.commitFlags = append(call.commitFlags, key, value)
				}
			}
		case "-p", "--paginate", "-P", "--no-pager", "--no-optional-locks", "--no-advice", "--no-lazy-fetch", "--no-replace-objects",
			"--literal-pathspecs", "--no-literal-pathspecs", "--glob-pathspecs", "--noglob-pathspecs", "--icase-pathspecs":
			if attached {
				return call, usageError("Git %s takes no value", key)
			}
			call.pushFlags = append(call.pushFlags, arg)
			call.commitFlags = append(call.commitFlags, arg)
		case "--bare":
			if attached {
				return call, usageError("Git --bare takes no value")
			}
			unsafePush = true
			unsafeCommit = true
		case "-v", "--version", "-h", "--help", "--exec-path", "--html-path", "--man-path", "--info-path", "--list-cmds":
			if attached && key == "--exec-path" {
				execPath = true
				continue
			}
			if attached && key != "--list-cmds" {
				return call, usageError("unsupported Git global option")
			}
			return call, nil
		default:
			return call, usageError("unsupported Git global option. Use a native Git command name")
		}
	}
	return call, nil
}

func unsafeGitHookConfig(name string) bool {
	return name == "core.hookspath" ||
		strings.HasPrefix(name, "hook.") ||
		name == "core.fsmonitor" ||
		name == "include.path" ||
		strings.HasPrefix(name, "includeif.") ||
		name == "credential.helper" ||
		strings.HasPrefix(name, "credential.")
}

func gitSubcommand(args []string) string {
	for _, a := range args {
		if a == "--" {
			return ""
		}
		if !strings.HasPrefix(a, "-") {
			return a
		}
	}
	return ""
}

func parseNoVerifyOnly(command string, args []string) error {
	for _, a := range args {
		if a == "--" {
			return nil
		}
		if strings.HasPrefix(a, "--") {
			key, _, _ := strings.Cut(a, "=")
			if key == "--no-verify" || (len(key) >= 6 && strings.HasPrefix("--no-verify", key)) {
				return usageError("the Developer firewall requires hook verification on git %s (remove --no-verify)", command)
			}
		}
	}
	return nil
}

func extractSubcommandPushTarget(command string, args []string) string {
	// Skip the "push" verb and command flags to locate the remote argument.
	seenPush := false
	valued := map[string]bool{"-P": true, "--prefix": true, "--annotate": true, "-m": true, "--message": true}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) {
				return args[i+1]
			}
			return ""
		}
		if !seenPush {
			if a == "push" {
				seenPush = true
			}
			continue
		}
		if strings.HasPrefix(a, "-") {
			if !strings.Contains(a, "=") && valued[a] {
				i++
			}
			continue
		}
		if command == "lfs" || command == "subtree" {
			return a
		}
	}
	return ""
}

// withoutNoVerify returns the arguments without the flags that skip the hooks of the repository, and whether there was
// such a flag. git merge -n and git push -n mean something else, so only git commit has the short flag.
func withoutNoVerify(command string, args []string) (rest []string, skipped bool) {
	if !slices.Contains([]string{"commit", "merge", "cherry-pick", "rebase", "am", "push"}, command) {
		return args, false
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		key, _, attached := strings.Cut(a, "=")
		takesNext := false
		switch {
		case a == "--":
			return append(rest, args[i:]...), skipped
		case len(key) >= 6 && strings.HasPrefix("--no-verify", key):
			skipped = true
			continue
		case command != "commit" || !strings.HasPrefix(a, "-"):
		case strings.HasPrefix(a, "--"):
			takesNext = commitValuedLong[key] && !attached
		default:
			flags, value := a, ""
			if at := strings.IndexAny(a, commitValuedShort+commitOptionalShort); at > 0 {
				flags, value = a[:at], a[at:]
				takesNext = len(value) == 1 && strings.Contains(commitValuedShort, value)
			}
			kept := strings.ReplaceAll(flags, "n", "")
			skipped = skipped || kept != flags
			a = kept + value
			if a == "-" && kept != flags {
				continue
			}
		}
		rest = append(rest, a)
		if takesNext && i+1 < len(args) {
			i++
			rest = append(rest, args[i])
		}
	}
	return rest, skipped
}

// commitValuedShort are the short flags of git commit that take a value, and commitOptionalShort the ones whose value
// can only be attached.
const (
	commitValuedShort   = "mFCct"
	commitOptionalShort = "uS"
)

var commitValuedLong = map[string]bool{
	"--message": true, "--file": true, "--reuse-message": true, "--reedit-message": true,
	"--fixup": true, "--squash": true, "--template": true, "--cleanup": true,
	"--author": true, "--date": true, "--pathspec-from-file": true,
	"--trailer": true,
}

// commitStages reports whether git commit with these arguments also stages files, so that the index before the command is
// not what it commits.
func commitStages(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		key, _, attached := strings.Cut(a, "=")
		switch {
		case !strings.HasPrefix(a, "-") || a == "--":
			return true
		case slices.Contains([]string{"--all", "--include", "--only", "--patch", "--interactive", "--pathspec-from-file"}, key):
			return true
		case strings.HasPrefix(a, "--"):
			if commitValuedLong[key] && !attached {
				i++
			}
		default:
			flags := a
			if at := strings.IndexAny(a, commitValuedShort+commitOptionalShort); at > 0 {
				flags = a[:at]
				if at == len(a)-1 && strings.Contains(commitValuedShort, a[at:]) {
					i++
				}
			}
			if strings.ContainsAny(flags, "aiop") {
				return true
			}
		}
	}
	return false
}

func parseCommitOptions(args []string) error {
	if _, skipped := withoutNoVerify("commit", args); skipped {
		return usageError("the Developer firewall requires pre-commit verification (remove --no-verify / -n)")
	}
	return nil
}

func safeGitPushConfig(name, value string) bool {
	switch name {
	case "core.quotepath", "core.precomposeunicode", "color.ui", "color.push", "log.showsignature", "user.useconfigonly", "advice.detachedhead":
		return true
	case "credential.helper":
		return value == ""
	}
	return false
}
