package localfirewall

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	profileMarker = "nullify firewall PATH"
	profileBegin  = "# >>> " + profileMarker + " >>>"
	profileEnd    = "# <<< " + profileMarker + " <<<"
)

func validProfilePath(value string) bool {
	return filepath.IsAbs(value) && filepath.Clean(value) == value && filepath.Dir(value) != value && utf8.ValidString(value) && strings.IndexFunc(value, unicode.IsControl) < 0
}

func shellDirectory(home, key, fallback string) (string, error) {
	dir := os.Getenv(key)
	if dir == "" {
		return fallback, nil
	}
	dir = filepath.Clean(dir)
	rel, err := filepath.Rel(home, dir)
	if err != nil || !validProfilePath(dir) || !filepath.IsLocal(rel) {
		return "", fmt.Errorf("%s must be an absolute directory inside your home to update this shell profile", key)
	}
	return dir, nil
}

// Profile returns the startup file for the selected shell.
func Profile(home, shell string) (string, error) {
	if !validProfilePath(home) {
		return "", errors.New("shell profile requires an absolute home directory")
	}
	if shell == "" || shell == "auto" {
		shell = os.Getenv("SHELL")
		if shell == "" {
			switch runtime.GOOS {
			case "windows":
				shell = "pwsh"
			case "darwin":
				shell = "zsh"
			default:
				shell = "bash"
			}
		}
	}

	var path string
	switch strings.TrimSuffix(strings.ToLower(filepath.Base(shell)), ".exe") {
	case "sh":
		path = ".profile"
	case "zsh":
		dir, err := shellDirectory(home, "ZDOTDIR", home)
		if err != nil {
			return "", err
		}
		return filepath.Join(dir, ".zshrc"), nil
	case "bash":
		path = ".bashrc"
		if runtime.GOOS == "darwin" {
			path = ".bash_profile"
			for _, file := range []string{".bash_profile", ".bash_login", ".profile"} {
				_, err := os.Lstat(filepath.Join(home, file))
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				if err != nil {
					return "", err
				}
				path = file
				break
			}
		}
	case "fish":
		dir, err := shellDirectory(home, "XDG_CONFIG_HOME", filepath.Join(home, ".config"))
		if err != nil {
			return "", err
		}
		return filepath.Join(dir, "fish", "config.fish"), nil
	case "pwsh":
		return powerShellProfile(home)
	default:
		return "", errors.New("unsupported shell, choose bash, zsh, fish, sh or pwsh")
	}
	return filepath.Join(home, path), nil
}

// CompanionProfiles returns any companion startup files that should also carry PATH activation
// for non-interactive shells (for example ~/.zshenv alongside ~/.zshrc for IDEs and AI agents).
func CompanionProfiles(profile string) []string {
	if filepath.Base(profile) == ".zshrc" {
		return []string{filepath.Join(filepath.Dir(profile), ".zshenv")}
	}
	return nil
}

// Profiles returns the primary startup file and any companion files for the selected shell.
func Profiles(home, shell string) ([]string, error) {
	primary, err := Profile(home, shell)
	if err != nil {
		return nil, err
	}
	return append([]string{primary}, CompanionProfiles(primary)...), nil
}

// Activation returns a command for the current shell. It does not run the command.
func Activation(profile, bin string) (string, error) {
	if !validProfilePath(profile) || !validProfilePath(bin) || strings.ContainsRune(bin, os.PathListSeparator) {
		return "", errors.New("use absolute profile and bin paths without control characters or PATH delimiters")
	}
	switch filepath.Base(profile) {
	case ".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zshenv":
		path := "'" + strings.ReplaceAll(bin, "'", "'\\''") + "'"
		return fmt.Sprintf(`case "${PATH-}" in %[1]s|%[1]s:*) ;; *) export PATH=%[1]s"${PATH:+:$PATH}" ;; esac`, path), nil
	case "config.fish":
		path := strings.NewReplacer("\\", "\\\\", "'", "\\'").Replace(bin)
		return "fish_add_path --path --move '" + path + "'", nil
	case "Microsoft.PowerShell_profile.ps1", "profile.ps1":
		if strings.ContainsAny(bin, "\u2018\u2019\u201a\u201b\u2028\u2029") {
			return "", errors.New("unsupported PowerShell path characters")
		}
		path := "'" + strings.ReplaceAll(bin, "'", "''") + "'"
		return fmt.Sprintf(`if (-not $env:PATH) { $env:PATH = %[1]s } elseif (($env:PATH -split [IO.Path]::PathSeparator)[0] -cne %[1]s) { $env:PATH = %[1]s + [IO.Path]::PathSeparator + $env:PATH }`, path), nil
	default:
		return "", errors.New("unrecognized shell startup file")
	}
}

func profileBlock(command, newline string) string {
	return profileBegin + newline + command + newline + profileEnd + newline
}

func withoutProfileBlock(data, command string) (string, bool, error) {
	if !strings.Contains(data, profileMarker) && !strings.Contains(data, command) {
		return data, false, nil
	}
	for _, newline := range []string{"\n", "\r\n"} {
		before, after, found := strings.Cut(data, profileBlock(command, newline))
		if !found || before != "" && !strings.HasSuffix(before, newline) {
			continue
		}
		if strings.Contains(before, profileMarker) || strings.Contains(after, profileMarker) ||
			strings.Contains(before, command) || strings.Contains(after, command) {
			break
		}

		prefix := strings.TrimSuffix(before, newline)
		if after != "" && prefix != "" && !strings.HasSuffix(prefix, "\n") {
			prefix += newline
		}
		return prefix + after, true, nil
	}
	return "", false, errors.New("shell profile has a modified or duplicate Nullify firewall entry. Review it before continuing")
}

// ProfileActive checks for the exact PATH entry without evaluating the profile.
func ProfileActive(profile, bin string) (bool, error) {
	command, err := Activation(profile, bin)
	if err != nil {
		return false, err
	}

	root, err := profileDirectory(profile, false)
	if err != nil || root == nil {
		return false, err
	}
	defer func() { _ = root.Close() }()
	current, err := readProfile(root, filepath.Base(profile))
	if err != nil {
		return false, err
	}

	_, active, err := withoutProfileBlock(current.data, command)
	return active, err
}

// SetProfile installs or removes only the PATH entry owned by Nullify.
func SetProfile(profile, bin string, enable bool) error {
	command, err := Activation(profile, bin)
	if err != nil {
		return err
	}

	root, err := profileDirectory(profile, enable)
	if err != nil || root == nil {
		return err
	}
	defer func() { _ = root.Close() }()
	name := filepath.Base(profile)
	current, err := readProfile(root, name)
	if err != nil {
		return err
	}

	next, active, err := withoutProfileBlock(current.data, command)
	if err != nil || enable == active {
		return err
	}

	if enable {
		newline := "\n"
		if strings.Contains(current.data, "\r\n") || runtime.GOOS == "windows" && !strings.Contains(current.data, "\n") {
			newline = "\r\n"
		}
		if current.info != nil {
			next += newline
		}
		next += profileBlock(command, newline)
	} else if strings.HasPrefix(current.data, profileBegin) && next == "" {
		if err := current.checkUnchanged(root, name); err != nil {
			return err
		}
		return root.Remove(name)
	}
	return current.replace(root, name, next)
}
