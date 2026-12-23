// Package childenv selects the environment variables that a child process gets. Everything that is not named stays
// out, so a credential in the environment of the CLI does not reach the child.
package childenv

import "strings"

// base are the process settings that every child needs. None holds a credential.
var base = []string{"PATH", "HOME", "USER", "LOGNAME", "SHELL", "TERM", "TMPDIR", "TZ", "LANG", "LC_ALL", "LC_CTYPE"}

// windowsBase are the settings that programs and command shims on Windows also need.
var windowsBase = []string{
	"SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP",
	"USERPROFILE", "USERNAME", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)",
}

// Allowlist is the set of variable names that a child process gets.
type Allowlist struct {
	fold  bool
	names map[string]string
}

// New returns the base settings of goos with extra. Windows ignores the case of a name, so the list does too there.
func New(goos string, extra ...string) Allowlist {
	a := Allowlist{fold: goos == "windows", names: map[string]string{}}
	lists := [][]string{base, extra}
	if a.fold {
		lists = append(lists, windowsBase)
	}
	for _, list := range lists {
		for _, name := range list {
			a.names[a.key(name)] = name
		}
	}
	return a
}

func (a Allowlist) key(name string) string {
	if a.fold {
		return strings.ToUpper(name)
	}
	return name
}

// Has reports whether the child gets the variable name.
func (a Allowlist) Has(name string) bool {
	_, ok := a.names[a.key(name)]
	return ok
}

// Filter returns the entries of environ that the child gets, with each name spelled as in the list. The result is
// never nil, because exec.Cmd gives a child with a nil environment the whole environment of its parent.
func (a Allowlist) Filter(environ []string) []string {
	out := []string{}
	for _, entry := range environ {
		name, value, _ := strings.Cut(entry, "=")
		if listed, ok := a.names[a.key(name)]; ok {
			out = append(out, listed+"="+value)
		}
	}
	return out
}
