// Package history keeps the prompts that the user typed in the chat, one list for each project folder, so that the
// up arrow and ctrl+r find them in later sessions.
package history

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strconv"

	"github.com/nullify-platform/cli/internal/statefile"
)

const (
	// MaxPrompts is how many prompts a project keeps. The oldest go first.
	MaxPrompts = 500
	// MaxPromptBytes is the longest prompt that is kept. A longer prompt is not saved.
	MaxPromptBytes = 16 * 1024

	promptsPerPage = 20
	pageCount      = MaxPrompts / promptsPerPage
	maxPageBytes   = promptsPerPage*(6*MaxPromptBytes+3) + 256<<10
	maxFileBytes   = MaxPrompts*(6*MaxPromptBytes+3) + 256<<10
)

// ErrTooLarge is returned when a history file is larger than a valid file can be.
var ErrTooLarge = statefile.ErrTooLarge

// Store keeps up to 500 prompts per project in private files.
type Store struct {
	dir string
}

// New returns a store that keeps its files in dir, for example ~/.nullify/history.
func New(dir string) *Store {
	return &Store{dir: dir}
}

type file struct {
	Project string  `json:"project"`
	Prompts prompts `json:"prompts"`
	Page    uint64  `json:"page,omitempty"`
	Oldest  prompts `json:"oldest,omitempty"`
}

type prompts []string

// UnmarshalJSON checks the count and size of the prompts as it reads them.
func (p *prompts) UnmarshalJSON(data []byte) error {
	if bytes.Equal(data, []byte("null")) {
		*p = nil
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	first, err := dec.Token()
	if err != nil {
		return err
	}
	if first != json.Delim('[') {
		return errors.New("expected a list of prompts")
	}
	var out prompts
	for dec.More() {
		if len(out) == MaxPrompts {
			return ErrTooLarge
		}
		var prompt string
		if err := dec.Decode(&prompt); err != nil {
			return err
		}
		if len(prompt) > MaxPromptBytes {
			return ErrTooLarge
		}
		out = append(out, prompt)
	}
	if _, err := dec.Token(); err != nil {
		return err
	}
	*p = out
	return nil
}

// Load returns the prompts of project, the oldest first. A project with no history has none.
func (s *Store) Load(project string) ([]string, error) {
	path := s.path(project)
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var prompts []string
	err := statefile.WithLock(path, func() error {
		head, err := readHead(path, project)
		if err != nil {
			return err
		}

		prompts = append(prompts, head.Oldest...)
		for i := head.Page - min(head.Page, pageCount-1); i < head.Page; i++ {
			page, err := readPage(path, project, i)
			if err != nil {
				return err
			}
			prompts = append(prompts, page...)
		}
		prompts = append(prompts, head.Prompts...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return prompts, nil
}

// Add adds prompt as the newest prompt of project. A prompt that is the same as the newest one is not added again,
// and a prompt longer than MaxPromptBytes is not saved.
func (s *Store) Add(project, prompt string) error {
	if prompt == "" || len(prompt) > MaxPromptBytes {
		return nil
	}

	path := s.path(project)
	return statefile.WithLock(path, func() error {
		head, err := readHead(path, project)
		if err != nil {
			return err
		}
		if n := len(head.Prompts); n > 0 && head.Prompts[n-1] == prompt {
			return nil
		}
		head.Prompts = append(head.Prompts, prompt)

		var retired string
		for len(head.Prompts) > promptsPerPage {
			if head.Page >= pageCount-1 {
				oldest := head.Page - (pageCount - 1)
				head.Oldest, err = readPage(path, project, oldest)
				if err != nil {
					return err
				}
				retired = pagePath(path, oldest)
			}
			page := file{Project: project, Page: head.Page, Prompts: head.Prompts[:promptsPerPage]}
			if err := write(pagePath(path, head.Page), page); err != nil {
				return err
			}
			head.Page++
			head.Prompts = head.Prompts[promptsPerPage:]
		}

		if len(head.Oldest) > 0 {
			head.Oldest = head.Oldest[1:]
		}
		if err := write(path, head); err != nil {
			return err
		}
		if retired != "" {
			if err := os.Remove(retired); err != nil {
				return fmt.Errorf("prompt was saved but the old history page could not be removed: %w", err)
			}
		}
		return nil
	})
}

func (s *Store) path(project string) string {
	sum := sha256.Sum256([]byte(project))
	return filepath.Join(s.dir, hex.EncodeToString(sum[:16])+".json")
}

func pagePath(path string, page uint64) string {
	return path + "." + strconv.FormatUint(page%pageCount, 10)
}

func readHead(path, project string) (file, error) {
	f, err := read(path, maxFileBytes)
	if errors.Is(err, fs.ErrNotExist) || (err == nil && f.Project != project) {
		return file{Project: project}, nil
	}
	if err != nil {
		return file{}, err
	}
	if f.Page == math.MaxUint64 ||
		(f.Page > 0 && len(f.Prompts)+len(f.Oldest) > promptsPerPage) ||
		(f.Page < pageCount && len(f.Oldest) > 0) {
		return file{}, fmt.Errorf("read prompt history %s: invalid page", path)
	}
	return f, nil
}

func readPage(path, project string, page uint64) ([]string, error) {
	part := pagePath(path, page)
	f, err := read(part, maxPageBytes)
	if err != nil {
		return nil, err
	}
	if f.Project != project || f.Page != page || len(f.Prompts) != promptsPerPage || len(f.Oldest) > 0 {
		return nil, fmt.Errorf("read prompt history %s: invalid page", part)
	}
	return f.Prompts, nil
}

func read(path string, limit int64) (file, error) {
	data, err := statefile.Read(path, limit)
	if err != nil {
		return file{}, fmt.Errorf("read prompt history: %w", err)
	}
	var f file
	if err := json.Unmarshal(data, &f); err != nil {
		return file{}, fmt.Errorf("read prompt history %s: %w", path, err)
	}
	return f, nil
}

func write(path string, f file) error {
	data, err := json.Marshal(f)
	if err != nil {
		return fmt.Errorf("encode prompt history: %w", err)
	}
	if err := statefile.Replace(path, data, maxPageBytes); err != nil {
		return fmt.Errorf("save prompt history: %w", err)
	}
	return nil
}
