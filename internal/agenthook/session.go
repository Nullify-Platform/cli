package agenthook

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/statefile"
)

const (
	// maxSessionBytes is the largest session file.
	maxSessionBytes = 1 << 20
	// sessionAge is how long a session file stays after its last change.
	sessionAge = 7 * 24 * time.Hour
	// secretBytes is the size of the key of Private.
	secretBytes = 32
)

// Session remembers what the end of turn check already told an agent, so that it says each problem once. It holds
// only hashes.
type Session struct {
	path string
	// secret is the key of Private. It is not in the session file, which would let a reader of the file guess a value.
	secret []byte
	// Reported are the keys of the problems that the agent was told about.
	Reported []string `json:"reported"`
	// Checked maps a file to the hash of its content at its last check.
	Checked map[string]string `json:"checked"`
	// Late maps the content of a manifest to the time of its last package check that was too slow.
	Late map[string]time.Time `json:"late"`
}

// OpenSession reads the session of a call in the folder dir. A call with no session id gives a session that is not
// stored.
func OpenSession(dir string, agent Agent, call Call) (*Session, error) {
	s := &Session{Checked: map[string]string{}, Late: map[string]time.Time{}, secret: make([]byte, secretBytes)}
	if _, err := rand.Read(s.secret); err != nil {
		return s, err
	}
	if call.SessionID == "" {
		return s, nil
	}
	if err := s.sharedSecret(filepath.Clean(dir) + ".key"); err != nil {
		return s, err
	}
	s.path = filepath.Join(dir, Key(string(agent), call.SessionID)[:32]+".json")
	data, err := statefile.Read(s.path, maxSessionBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(data, s); err != nil {
		return s, fmt.Errorf("%s: %w", s.path, err)
	}
	if s.Checked == nil {
		s.Checked = map[string]string{}
	}
	if s.Late == nil {
		s.Late = map[string]time.Time{}
	}
	return s, nil
}

// sharedSecret replaces the secret of s with the one in the file at path, or writes it there when the file has none.
func (s *Session) sharedSecret(path string) error {
	return statefile.WithLock(path, func() error {
		data, err := statefile.Read(path, maxSessionBytes)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if len(data) != secretBytes {
			return statefile.Replace(path, s.secret, maxSessionBytes)
		}
		s.secret = data
		return nil
	})
}

// Private returns the hash of a value that nobody may guess from the session file, such as a password.
func (s *Session) Private(value []byte) string {
	mac := hmac.New(sha256.New, s.secret)
	mac.Write(value)
	return hex.EncodeToString(mac.Sum(nil))
}

// Stored reports whether Save keeps the session.
func (s *Session) Stored() bool {
	return s.path != ""
}

// Report returns whether key is new to the session, and remembers it.
func (s *Session) Report(key string) bool {
	if slices.Contains(s.Reported, key) {
		return false
	}
	s.Reported = append(s.Reported, key)
	return true
}

// Save writes the session and removes the files of old sessions.
func (s *Session) Save(now time.Time) error {
	if !s.Stored() {
		return nil
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err := statefile.Replace(s.path, data, maxSessionBytes); err != nil {
		return err
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() || now.Sub(info.ModTime()) < sessionAge {
			continue
		}
		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Key returns the hash of parts.
func Key(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:])
}
