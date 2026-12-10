// Package history keeps the prompts that the user typed in the chat, one list for each project folder, so that the
// up arrow and ctrl+r find them in later sessions.
package history

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
)

const (
	// MaxPrompts is how many prompts a project keeps. The oldest go first.
	MaxPrompts = 500
	// MaxPromptBytes is the longest prompt that is kept. A longer prompt is not saved.
	MaxPromptBytes = 16 * 1024
	// maxFileBytes is the largest history file that Load reads.
	maxFileBytes = 2*MaxPrompts*MaxPromptBytes + 4096
)

// ErrTooLarge is returned when a history file is larger than a valid file can be.
var ErrTooLarge = errors.New("history file is too large")

// Store keeps prompt histories in a folder, one file for each project folder. The files have mode 0600.
type Store struct {
	dir string
	mu  sync.Mutex
}

// New returns a store that keeps its files in dir, for example ~/.nullify/history.
func New(dir string) *Store {
	return &Store{dir: dir}
}

type file struct {
	Project string   `json:"project"`
	Prompts []string `json:"prompts"`
}

// Load returns the prompts of project, the oldest first. A project with no history has none.
func (s *Store) Load(project string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read(project)
	if err != nil {
		return nil, err
	}
	return f.Prompts, nil
}

// Add adds prompt as the newest prompt of project. A prompt that is the same as the newest one is not added again,
// and a prompt longer than MaxPromptBytes is not saved.
func (s *Store) Add(project, prompt string) error {
	if prompt == "" || len(prompt) > MaxPromptBytes {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read(project)
	if err != nil {
		return err
	}
	if n := len(f.Prompts); n > 0 && f.Prompts[n-1] == prompt {
		return nil
	}
	f.Prompts = append(f.Prompts, prompt)
	if len(f.Prompts) > MaxPrompts {
		f.Prompts = f.Prompts[len(f.Prompts)-MaxPrompts:]
	}
	return s.write(f)
}

// path returns the file of project. The name is a hash of the folder path, so it has no path characters.
func (s *Store) path(project string) string {
	sum := sha256.Sum256([]byte(project))
	return filepath.Join(s.dir, hex.EncodeToString(sum[:16])+".json")
}

func (s *Store) read(project string) (file, error) {
	path := s.path(project)
	empty := file{Project: project}

	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return empty, nil
	}
	if err != nil {
		return empty, fmt.Errorf("read prompt history: %w", err)
	}
	if !info.Mode().IsRegular() {
		return empty, fmt.Errorf("read prompt history %s: not a regular file", path)
	}
	if info.Size() > maxFileBytes {
		return empty, fmt.Errorf("read prompt history %s: %w", path, ErrTooLarge)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return empty, fmt.Errorf("read prompt history: %w", err)
	}

	var f file
	if err := json.Unmarshal(data, &f); err != nil {
		return empty, fmt.Errorf("read prompt history %s: %w", path, err)
	}
	if f.Project != project {
		return empty, nil
	}
	return f, nil
}

// write replaces the file in one step, so a reader never sees half of it.
func (s *Store) write(f file) error {
	data, err := json.Marshal(f)
	if err != nil {
		return fmt.Errorf("encode prompt history: %w", err)
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return fmt.Errorf("save prompt history: %w", err)
	}
	tmp, err := os.CreateTemp(s.dir, ".history-*.json")
	if err != nil {
		return fmt.Errorf("save prompt history: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("save prompt history: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("save prompt history: %w", err)
	}
	if err := os.Rename(tmp.Name(), s.path(f.Project)); err != nil {
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("save prompt history: %w", err)
	}
	return nil
}
