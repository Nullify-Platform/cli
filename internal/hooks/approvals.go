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

// pinnedFiles returns the regular files inside root that command names as a path, such as ./scripts/hook.sh or
// "$CLAUDE_PROJECT_DIR"/.nullify/hooks/check.sh, with the SHA-256 sums of their content. A word without a path
// separator is not a path.
func pinnedFiles(root, command string) []pin {
	unquote := strings.NewReplacer(`"`, "", `'`, "", "${CLAUDE_PROJECT_DIR}", root, "$CLAUDE_PROJECT_DIR", root,
		"${NULLIFY_PROJECT_DIR}", root, "$NULLIFY_PROJECT_DIR", root)
	var out []pin
	seen := map[string]bool{}
	for _, word := range strings.Fields(command) {
		word = strings.TrimRight(unquote.Replace(word), ";&|")
		if !strings.ContainsAny(word, `/\`) {
			continue
		}
		path := word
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
