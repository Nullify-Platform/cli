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
	"strings"
	"time"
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

// isInterpreter reports whether word runs an interpreter, such as bash, /usr/bin/python3.12 or pwsh.exe.
func isInterpreter(word string) bool {
	name := strings.ToLower(word[strings.LastIndexAny(word, `/\`)+1:])
	name = strings.TrimSuffix(name, ".exe")
	if trimmed := strings.TrimRight(name, "0123456789."); trimmed != "" {
		name = trimmed
	}
	return interpreters[name]
}

// pinnedFiles returns the regular files inside root that command runs, with the SHA-256 sums of their content: a
// word with a path separator, such as ./scripts/hook.sh or "$CLAUDE_PROJECT_DIR"/.nullify/hooks/check.sh, and a word
// after an interpreter, such as the hook.sh of "bash hook.sh". A relative word is a path from root, the folder where
// the hook runs. A word without a path separator after another command, such as the lint of "make lint", is not
// pinned. A ;, & or | at the end of a word ends the interpreter's part of the command.
func pinnedFiles(root, command string) []pin {
	unquote := strings.NewReplacer(`"`, "", `'`, "", "${CLAUDE_PROJECT_DIR}", root, "$CLAUDE_PROJECT_DIR", root,
		"${NULLIFY_PROJECT_DIR}", root, "$NULLIFY_PROJECT_DIR", root)
	var out []pin
	seen := map[string]bool{}
	script := false // an interpreter came before word, in the same part of the command
	for _, word := range strings.Fields(command) {
		word = unquote.Replace(word)
		path := strings.TrimRight(word, ";&|")
		named := script || strings.ContainsAny(path, `/\`)
		script = (script || isInterpreter(path)) && path == word
		if !named || path == "" {
			continue
		}
		if !filepath.IsAbs(path) {
			path = filepath.Join(root, path)
		}
		rel, err := filepath.Rel(root, path)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || seen[rel] {
			continue
		}
		sum, ok := fileSum(path)
		if !ok {
			continue
		}
		seen[rel] = true
		out = append(out, pin{rel: filepath.ToSlash(rel), sum: sum})
	}
	return out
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
