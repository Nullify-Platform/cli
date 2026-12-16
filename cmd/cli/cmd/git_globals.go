package cmd

import (
	"os"
	"path/filepath"
	"strings"
)

type gitInvocation struct {
	prefix    []string
	command   string
	args      []string
	pushDir   string
	pushFlags []string
}

func parseGitInvocation(args []string) (gitInvocation, error) {
	var call gitInvocation
	unsafePush := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "-") {
			if arg == "push" && unsafePush {
				return call, usageError("unsupported Git push configuration. Use -C to select the repository and remove command-line overrides")
			}
			call.prefix, call.command, call.args = args[:i], arg, args[i+1:]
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
					return call, usageError("use a native Git command name instead of a command-line alias")
				}
				if key == "-c" && hasValue && safeGitPushConfig(name, setting) {
					call.pushFlags = append(call.pushFlags, key, value)
				} else {
					unsafePush = true
				}
			default:
				unsafePush = true
			}
		case "-p", "--paginate", "-P", "--no-pager", "--no-optional-locks", "--no-advice", "--no-lazy-fetch", "--no-replace-objects",
			"--literal-pathspecs", "--no-literal-pathspecs", "--glob-pathspecs", "--noglob-pathspecs", "--icase-pathspecs":
			if attached {
				return call, usageError("Git %s takes no value", key)
			}
			call.pushFlags = append(call.pushFlags, arg)
		case "--bare":
			if attached {
				return call, usageError("Git --bare takes no value")
			}
			unsafePush = true
		case "-v", "--version", "-h", "--help", "--exec-path", "--html-path", "--man-path", "--info-path", "--list-cmds":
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

func safeGitPushConfig(name, value string) bool {
	switch name {
	case "core.quotepath", "core.precomposeunicode", "color.ui", "color.push", "log.showsignature", "user.useconfigonly", "advice.detachedhead":
		return true
	case "credential.helper":
		return value == ""
	}
	return false
}
