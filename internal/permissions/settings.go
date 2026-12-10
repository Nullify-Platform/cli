package permissions

import (
	"bytes"
	"context"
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

	"github.com/gofrs/flock"
)

// lockWait bounds how long a settings or trust write waits for another process.
const lockWait = 30 * time.Second

// settingsFile is the format of every settings file.
type settingsFile struct {
	Root        string             `json:"root,omitempty"`
	Permissions *permissionsConfig `json:"permissions,omitempty"`
	// Hooks is read by package hooks.
	Hooks json.RawMessage `json:"hooks,omitempty"`
}

type permissionsConfig struct {
	Allow       []string `json:"allow,omitempty"`
	Ask         []string `json:"ask,omitempty"`
	Deny        []string `json:"deny,omitempty"`
	DefaultMode string   `json:"defaultMode,omitempty"`
}

// ruleSet is the rules of one source, compiled.
type ruleSet struct {
	source      Source
	file        string
	allow       []compiledRule
	ask         []compiledRule
	deny        []compiledRule
	ignored     []ignoredRule // project allow rules, which v1 does not honour, and rules that managed settings turn off
	defaultMode Mode
}

// ignoredRule is a rule that is listed but not used.
type ignoredRule struct {
	rule     Rule
	behavior Behavior
}

type compiledRule struct {
	rule Rule
	path pathPattern
	bash bashPattern
}

// nullifyDir returns ~/.nullify.
func nullifyDir(home string) string {
	return filepath.Join(home, ".nullify")
}

func userSettingsPath(home string) string {
	return filepath.Join(nullifyDir(home), "settings.json")
}

func projectSettingsPath(root string) string {
	return filepath.Join(root, ".nullify", "settings.json")
}

// localSettingsDir returns the folder of the per-project rules that "don't ask again" writes. It is outside the
// repository, so a cloned repository cannot ship it.
func localSettingsDir(home, root string) string {
	sum := sha256.Sum256([]byte(root))
	return filepath.Join(nullifyDir(home), "projects", hex.EncodeToString(sum[:])[:16])
}

// maxSettingsBytes is the largest settings file that Load reads.
const maxSettingsBytes = 1 << 20

// readSettings reads and strictly decodes a settings file. A missing file is empty. A file that is not a regular
// file, such as a pipe or a device, or that is larger than maxSettingsBytes is invalid, so a repository cannot make
// the start of the chat wait or use all memory.
func readSettings(file string) (settingsFile, error) {
	info, err := os.Stat(file)
	if errors.Is(err, fs.ErrNotExist) {
		return settingsFile{}, nil
	}
	if err != nil {
		return settingsFile{}, fmt.Errorf("%w: %s: %w", ErrInvalidSettings, file, err)
	}
	if !info.Mode().IsRegular() {
		return settingsFile{}, fmt.Errorf("%w: %s: not a regular file", ErrInvalidSettings, file)
	}
	if info.Size() > maxSettingsBytes {
		return settingsFile{}, fmt.Errorf("%w: %s: larger than %d bytes", ErrInvalidSettings, file, maxSettingsBytes)
	}
	f, err := os.Open(file)
	if err != nil {
		return settingsFile{}, fmt.Errorf("%w: %s: %w", ErrInvalidSettings, file, err)
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxSettingsBytes+1))
	if err != nil {
		return settingsFile{}, fmt.Errorf("%w: %s: %w", ErrInvalidSettings, file, err)
	}
	if len(data) > maxSettingsBytes {
		return settingsFile{}, fmt.Errorf("%w: %s: larger than %d bytes", ErrInvalidSettings, file, maxSettingsBytes)
	}

	var s settingsFile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return settingsFile{}, fmt.Errorf("%w: %s: %w", ErrInvalidSettings, file, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return settingsFile{}, fmt.Errorf("%w: %s: extra data after the settings object", ErrInvalidSettings, file)
	}
	return s, nil
}

// compileSettings compiles the rules of one source. Any invalid rule or mode fails the whole file.
func compileSettings(src Source, file string, s settingsFile, anchors pathAnchors, fold bool) (ruleSet, error) {
	rs := ruleSet{source: src, file: file}
	if s.Root != "" && src != SourceLocal {
		return ruleSet{}, fmt.Errorf("%w: %s: unknown field \"root\"", ErrInvalidSettings, file)
	}
	if s.Permissions == nil {
		return rs, nil
	}
	p := s.Permissions
	if p.DefaultMode != "" {
		m, err := ParseMode(p.DefaultMode)
		if err != nil {
			return ruleSet{}, fmt.Errorf("%w: %s: defaultMode %q: %w", ErrInvalidSettings, file, p.DefaultMode, err)
		}
		rs.defaultMode = m
	}
	lists := []struct {
		raw      []string
		behavior Behavior
		out      *[]compiledRule
	}{{p.Allow, Allow, &rs.allow}, {p.Ask, Ask, &rs.ask}, {p.Deny, Deny, &rs.deny}}
	for _, l := range lists {
		for _, raw := range l.raw {
			r, err := parseRule(raw)
			if err != nil {
				return ruleSet{}, fmt.Errorf("%w: %s: %w", ErrInvalidSettings, file, err)
			}
			c, err := compileRule(r, l.behavior, anchors, fold)
			if err != nil {
				return ruleSet{}, fmt.Errorf("%w: %s: %w", ErrInvalidSettings, file, err)
			}
			*l.out = append(*l.out, c)
		}
	}
	if src == SourceProject {
		for _, c := range rs.allow {
			rs.ignored = append(rs.ignored, ignoredRule{rule: c.rule, behavior: Allow})
		}
		rs.allow = nil
		rs.defaultMode = ""
	}
	return rs, nil
}

// compileRule compiles a rule of behavior b. A deny or ask path rule ignores case on every system, because a folder
// on Linux can ignore case too, such as a WSL mount of a Windows drive, and a rule that matches more names there
// only asks or refuses more often. A negated deny or ask pattern, which makes the rule match fewer paths, and an allow
// rule follow the case rule of the system.
func compileRule(r Rule, b Behavior, anchors pathAnchors, fold bool) (compiledRule, error) {
	c := compiledRule{rule: r}
	var err error
	switch {
	case r.Tool == ToolBash:
		if r.Specifier != "" {
			c.bash, err = compileBashPattern(r.Specifier)
		}
	case b != Allow && !strings.HasPrefix(r.Specifier, "!"):
		c.path, err = compilePathPattern(r.Specifier, anchors, true)
		c.path.foldPaths = true
	default:
		c.path, err = compilePathPattern(r.Specifier, anchors, fold)
	}
	if err != nil {
		return compiledRule{}, fmt.Errorf("%w: %q: %w", ErrInvalidRule, r.String(), err)
	}
	return c, nil
}

// addLocalRule stores a rule in the local settings file under a file lock and returns the file as written.
func addLocalRule(home, root string, b Behavior, r Rule) (settingsFile, error) {
	dir := localSettingsDir(home, root)
	file := filepath.Join(dir, "settings.json")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return settingsFile{}, fmt.Errorf("create %s: %w", dir, err)
	}

	var out settingsFile
	err := withFileLock(filepath.Join(dir, ".lock"), func() error {
		s, err := readSettings(file)
		if err != nil {
			return err
		}
		s.Root = root
		if s.Permissions == nil {
			s.Permissions = &permissionsConfig{}
		}
		list := &s.Permissions.Allow
		switch b {
		case Ask:
			list = &s.Permissions.Ask
		case Deny:
			list = &s.Permissions.Deny
		}
		text := r.String()
		for _, existing := range *list {
			if existing == text {
				out = s
				return nil
			}
		}
		*list = append(*list, text)
		data, err := json.MarshalIndent(s, "", "  ")
		if err != nil {
			return err
		}
		if err := writeFileAtomic(file, append(data, '\n')); err != nil {
			return err
		}
		out = s
		return nil
	})
	return out, err
}

// withFileLock runs fn while it holds the lock file.
func withFileLock(lockFile string, fn func() error) error {
	lock := flock.New(lockFile)
	ctx, cancel := context.WithTimeout(context.Background(), lockWait)
	defer cancel()
	locked, err := lock.TryLockContext(ctx, 20*time.Millisecond)
	if err != nil {
		return fmt.Errorf("lock %s: %w", lockFile, err)
	}
	if !locked {
		return fmt.Errorf("lock %s: timed out", lockFile)
	}
	defer func() { _ = lock.Unlock() }()
	return fn()
}

// writeFileAtomic writes data to a temporary file in the same folder and renames it over file.
func writeFileAtomic(file string, data []byte) error {
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return err
	}
	tmp := file + "." + hex.EncodeToString(suffix[:]) + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, file); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace %s: %w", file, err)
	}
	return nil
}
