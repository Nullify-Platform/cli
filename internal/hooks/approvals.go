package hooks

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
)

// approvalStore is the format of ~/.nullify/hook-approvals.json.
type approvalStore struct {
	Approved map[string]approval `json:"approved"`
}

type approval struct {
	Root    string `json:"root"`
	Event   Event  `json:"event"`
	Matcher string `json:"matcher,omitempty"`
	Command string `json:"command"`
	// CommandKey is the commandKey of the hook. An approval that has none was saved before files were pinned, and
	// its key is its commandKey.
	CommandKey string `json:"commandKey,omitempty"`
	// Files are the SHA-256 sums of the pinned files, by path relative to Root.
	Files      map[string]string `json:"files,omitempty"`
	ApprovedAt time.Time         `json:"approvedAt"`
}

// approvals are the approvals of ~/.nullify/hook-approvals.json: keys holds each approvalKey, and commands each
// commandKey.
type approvals struct {
	keys, commands map[string]bool
}

// pin is a file that a project hook command runs, with the SHA-256 sum of its content.
type pin struct {
	rel string
	sum string
}

func approvalsPath(home string) string {
	return filepath.Join(home, ".nullify", "hook-approvals.json")
}

// commandKey is the hash of the project folder, the event, the matcher and the command.
func commandKey(root string, h Hook) string {
	sum := sha256.Sum256([]byte(root + "\x00" + string(h.Event) + "\x00" + h.Matcher + "\x00" + h.Command))
	return hex.EncodeToString(sum[:])
}

// approvalKey is the commandKey of h, with the paths and the content sums of its pinned files. A change to any of
// them needs a new approval. A hook with no pinned files has its commandKey as its approval key.
func approvalKey(root string, h Hook) string {
	key := commandKey(root, h)
	if len(h.pins) == 0 {
		return key
	}
	data := key
	for _, p := range h.pins {
		data += "\x00" + p.rel + "\x00" + p.sum
	}
	sum := sha256.Sum256([]byte(data))
	return hex.EncodeToString(sum[:])
}

// with returns a copy of a that also holds the approval key and the command key.
func (a approvals) with(key, command string) approvals {
	out := approvals{keys: map[string]bool{key: true}, commands: map[string]bool{command: true}}
	for k := range a.keys {
		out.keys[k] = true
	}
	for k := range a.commands {
		out.commands[k] = true
	}
	return out
}

// interpreters are the commands that run a script file named as an argument, by their name in lower case without
// ".exe" and without a version number at the end.
var interpreters = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "mksh": true, "fish": true, "csh": true,
	"tcsh": true, "source": true, ".": true, "python": true, "pypy": true, "node": true, "nodejs": true, "deno": true,
	"bun": true, "tsx": true, "ts-node": true, "ruby": true, "perl": true, "php": true, "lua": true, "rscript": true,
	"osascript": true, "pwsh": true, "powershell": true, "cmd": true,
}

// runTools are the commands whose run verb runs a script file, such as uv run hook.py and go run hook.go.
var runTools = map[string]bool{"uv": true, "go": true, "deno": true, "bun": true}

// shells are the interpreters whose -c flag, alone or at the end of a group such as -lc, takes a script.
var shells = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "mksh": true,
	"fish": true, "csh": true, "tcsh": true}

// interpreterFlags are the interpreter flags that take the next word as their value, such as the ignore of
// python3 -W ignore hook.py. inlineFlags are the flags of the other interpreters whose value is code or a module, not
// a file, such as python -m and node -e: after them the command names no script file.
var (
	interpreterFlags = map[string]bool{"-W": true, "-X": true, "-r": true, "--require": true, "--import": true,
		"--loader": true, "-o": true, "-O": true}
	inlineFlags = map[string]bool{"-c": true, "-m": true, "-e": true, "--eval": true}
)

// toolBase returns the name of a command word in lower case, without its folder, ".exe" and a version number at the
// end, such as python for /usr/bin/python3.12.
func toolBase(word string) string {
	name := strings.ToLower(word[strings.LastIndexAny(word, `/\`)+1:])
	name = strings.TrimSuffix(name, ".exe")
	if trimmed := strings.TrimRight(name, "0123456789."); trimmed != "" {
		name = trimmed
	}
	return name
}

// isInterpreter reports whether word runs an interpreter, such as bash, /usr/bin/python3.12 or pwsh.exe.
func isInterpreter(word string) bool {
	return interpreters[toolBase(word)]
}

// pinnedFiles returns the regular files inside root that command runs, with the SHA-256 sums of their content. These
// are the program of each simple command when it is a path, such as ./scripts/hook.sh or
// "$CLAUDE_PROJECT_DIR"/.nullify/hooks/check.sh; the script of an interpreter, which is its first argument that is
// not a flag, such as the hook.sh of "bash hook.sh" and the hook.py of "uv run hook.py"; the script of a shell's -c;
// and the file that a shell reads its script from, such as the hook.sh of "cat hook.sh | sh" and "sh < hook.sh".
// Redirection targets and the other arguments, such as the hook.log of "bash hook.sh >> hook.log" or the
// src/index.ts of "node lint.js src/index.ts", are not pinned: the hook or the agent can write them. A relative path
// is a path from root, the folder where the hook runs. A command that cannot be parsed pins each word with a path
// separator.
func pinnedFiles(root, command string) []pin {
	var out []pin
	seen := map[string]bool{}
	add := func(path string) {
		if path == "" {
			return
		}
		if !filepath.IsAbs(path) {
			path = filepath.Join(root, path)
		}
		rel, err := filepath.Rel(root, path)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || seen[rel] {
			return
		}
		sum, ok := fileSum(path)
		if !ok {
			return
		}
		seen[rel] = true
		out = append(out, pin{rel: filepath.ToSlash(rel), sum: sum})
	}
	for _, path := range scriptPaths(root, command, 0) {
		add(path)
	}
	return out
}

// maxHookDepth bounds how deep the -c scripts of a hook command are read.
const maxHookDepth = 3

// scriptPaths returns the paths that pinnedFiles pins in command, which runs in root.
func scriptPaths(root, command string, depth int) []string {
	if runtime.GOOS == "windows" {
		// cmd /C runs hooks on Windows, where a backslash separates folders and escapes nothing.
		command = strings.ReplaceAll(command, `\`, `\\`)
	}
	f, err := syntax.NewParser().Parse(strings.NewReader(command), "")
	if err != nil {
		var out []string
		for _, w := range strings.Fields(command) {
			if w = strings.Trim(w, `"';&|`); strings.ContainsAny(w, `/\`) {
				out = append(out, w)
			}
		}
		return out
	}
	cfg := &expand.Config{Env: expand.ListEnviron("CLAUDE_PROJECT_DIR="+root, "NULLIFY_PROJECT_DIR="+root)}
	words := func(call *syntax.CallExpr) []string {
		var out []string
		for _, w := range call.Args {
			// A word that cannot be expanded, such as a command substitution, is empty and pins nothing.
			v, _ := expand.Literal(cfg, w)
			out = append(out, v)
		}
		return out
	}
	var out []string
	syntax.Walk(f, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.Stmt:
			// sh < hook.sh
			if call, ok := n.Cmd.(*syntax.CallExpr); ok && len(call.Args) > 0 && readsScript(words(call)) {
				for _, r := range n.Redirs {
					if r.Op == syntax.RdrIn && r.Word != nil {
						v, _ := expand.Literal(cfg, r.Word)
						out = append(out, v)
					}
				}
			}
		case *syntax.BinaryCmd:
			// cat hook.sh | sh
			x, xok := n.X.Cmd.(*syntax.CallExpr)
			y, yok := n.Y.Cmd.(*syntax.CallExpr)
			if (n.Op == syntax.Pipe || n.Op == syntax.PipeAll) && xok && yok && len(x.Args) > 1 && len(y.Args) > 0 &&
				toolBase(words(x)[0]) == "cat" && readsScript(words(y)) {
				for _, w := range words(x)[1:] {
					if !strings.HasPrefix(w, "-") {
						out = append(out, w)
					}
				}
			}
		case *syntax.CallExpr:
			if len(n.Args) > 0 {
				out = append(out, commandScripts(root, words(n), depth)...)
			}
		}
		return true
	})
	return out
}

// commandScripts returns the paths that pinnedFiles pins in one simple command.
func commandScripts(root string, words []string, depth int) []string {
	var out []string
	if strings.ContainsAny(words[0], `/\`) {
		out = append(out, words[0])
	}
	words = fromInterpreter(words)
	if len(words) == 0 {
		return out
	}
	tool, args := toolBase(words[0]), words[1:]
	if runTools[tool] && len(args) > 0 && args[0] == "run" {
		args = args[1:]
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case shells[tool] && strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.HasSuffix(a, "c"):
			if i+1 < len(args) && depth < maxHookDepth {
				return append(out, scriptPaths(root, args[i+1], depth+1)...)
			}
			return out
		case commandFlag(tool, a):
			// cmd /c and pwsh -Command run the rest of the words as a command.
			if i+1 < len(args) && depth < maxHookDepth {
				return append(out, scriptPaths(root, strings.Join(args[i+1:], " "), depth+1)...)
			}
			return out
		case !shells[tool] && inlineFlags[strings.ToLower(a)]:
			return out
		case interpreterFlags[a]:
			i++
		case strings.HasPrefix(a, "-"):
		default:
			out = append(out, a)
			if isInterpreter(a) {
				// uv run python hook.py
				out = append(out, commandScripts(root, args[i:], depth)...)
			}
			return out
		}
	}
	return out
}

// commandFlag reports whether a flag of cmd or PowerShell runs the rest of the words as a command.
func commandFlag(tool, flag string) bool {
	flag = strings.ToLower(flag)
	switch tool {
	case "cmd":
		return flag == "/c" || flag == "/k"
	case "pwsh", "powershell":
		return flag == "-c" || flag == "-command" || flag == "/c" || flag == "/command"
	}
	return false
}

// readsScript reports whether a command runs an interpreter with no script argument, which reads its script from its
// input.
func readsScript(words []string) bool {
	words = fromInterpreter(words)
	if len(words) == 0 || !isInterpreter(words[0]) {
		return false
	}
	for _, a := range words[1:] {
		if !strings.HasPrefix(a, "-") {
			return false
		}
	}
	return true
}

// fromInterpreter returns the words of a command from its first interpreter, or from its first run tool followed by
// run, such as the python3 of env PYTHONSAFEPATH=1 python3 check.py and the tsx of npx tsx hook.ts. It returns nil
// when the command runs neither.
func fromInterpreter(words []string) []string {
	for i, w := range words {
		if isInterpreter(w) || (runTools[toolBase(w)] && i+1 < len(words) && words[i+1] == "run") {
			return words[i:]
		}
	}
	return nil
}

// fileSum returns the SHA-256 sum of the regular file at path. ok is false when path is not a regular file that can
// be read; such a file is not pinned, and when it becomes readable the approval no longer matches.
func fileSum(path string) (sum string, ok bool) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", false
	}
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", false
	}
	return hex.EncodeToString(h.Sum(nil)), true
}

func readApprovals(home string) (approvals, error) {
	out := approvals{keys: map[string]bool{}, commands: map[string]bool{}}
	data, err := os.ReadFile(approvalsPath(home))
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return approvals{}, fmt.Errorf("read the hook approvals: %w", err)
	}
	var s approvalStore
	if err := json.Unmarshal(data, &s); err != nil {
		return approvals{}, fmt.Errorf("%w: %s: %w", ErrInvalidSettings, approvalsPath(home), err)
	}
	for k, a := range s.Approved {
		out.keys[k] = true
		if a.CommandKey != "" {
			out.commands[a.CommandKey] = true
		} else {
			out.commands[k] = true
		}
	}
	return out, nil
}

func saveApproval(home, root string, h Hook) error {
	file := approvalsPath(home)
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	var s approvalStore
	data, err := os.ReadFile(file)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return fmt.Errorf("read the hook approvals: %w", err)
	default:
		if err := json.Unmarshal(data, &s); err != nil {
			return fmt.Errorf("%w: %s: %w", ErrInvalidSettings, file, err)
		}
	}
	if s.Approved == nil {
		s.Approved = map[string]approval{}
	}
	a := approval{Root: root, Event: h.Event, Matcher: h.Matcher, Command: h.Command, CommandKey: commandKey(root, h),
		ApprovedAt: time.Now().UTC()}
	for _, p := range h.pins {
		if a.Files == nil {
			a.Files = map[string]string{}
		}
		a.Files[p.rel] = p.sum
	}
	s.Approved[approvalKey(root, h)] = a
	out, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}

	var suffix [6]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return err
	}
	tmp := file + "." + hex.EncodeToString(suffix[:])
	if err := os.WriteFile(tmp, append(out, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, file); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
