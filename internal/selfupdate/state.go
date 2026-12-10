package selfupdate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/gofrs/flock"
)

// DisableEnv turns automatic updates off when it is set to any value.
const DisableEnv = "NULLIFY_DISABLE_AUTOUPDATE"

// State is what automatic updates remember between runs, in
// ~/.nullify/update.json.
type State struct {
	// CheckedAt is when the last background update started.
	CheckedAt time.Time `json:"checked_at"`
	// Notice is a message from the background update for the next
	// interactive run to show.
	Notice string `json:"notice,omitempty"`
}

// Store holds the state file and the lock that serializes updates.
type Store struct {
	dir string
}

// DefaultStore returns the store in ~/.nullify.
func DefaultStore() (Store, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Store{}, err
	}
	return Store{dir: filepath.Join(home, ".nullify")}, nil
}

// TryLock takes the update lock without waiting. It returns false when
// another process holds it.
func (s Store) TryLock() (*flock.Flock, bool, error) {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return nil, false, err
	}
	lock := flock.New(filepath.Join(s.dir, "update.lock"))
	locked, err := lock.TryLock()
	if err != nil {
		return nil, false, fmt.Errorf("lock %s: %w", lock.Path(), err)
	}
	return lock, locked, nil
}

// Lock waits for the update lock until ctx ends.
func (s Store) Lock(ctx context.Context) (*flock.Flock, error) {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return nil, err
	}
	lock := flock.New(filepath.Join(s.dir, "update.lock"))
	locked, err := lock.TryLockContext(ctx, 100*time.Millisecond)
	if err != nil {
		return nil, fmt.Errorf("wait for another update to finish: %w", err)
	}
	if !locked {
		return nil, errors.New("wait for another update to finish: timed out")
	}
	return lock, nil
}

// Load reads the state. A missing file is the zero state.
func (s Store) Load() (State, error) {
	data, err := os.ReadFile(s.path())
	if errors.Is(err, os.ErrNotExist) {
		return State{}, nil
	}
	if err != nil {
		return State{}, err
	}

	var state State
	if err := json.Unmarshal(data, &state); err != nil {
		return State{}, fmt.Errorf("read %s: %w", s.path(), err)
	}
	return state, nil
}

// Save writes the state. The caller holds the lock.
func (s Store) Save(state State) error {
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.dir, ".update-*.json")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()

	_, writeErr := tmp.Write(data)
	closeErr := tmp.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.path())
}

func (s Store) path() string {
	return filepath.Join(s.dir, "update.json")
}

// Executable returns the path of the running binary, with symlinks
// resolved, so an update replaces the file and not a link to it.
func Executable() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(exe)
}

// StartBackground starts exe with args as a detached process with no
// standard input or output, and does not wait for it.
func StartBackground(exe string, args ...string) error {
	cmd := exec.Command(exe, args...)
	detach(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}
