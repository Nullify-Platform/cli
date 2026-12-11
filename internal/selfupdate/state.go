package selfupdate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/gofrs/flock"
	"github.com/nullify-platform/cli/internal/managed"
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
	// NoticeKey names the outcome the last notice told, so the same outcome
	// is not told again.
	NoticeKey string `json:"notice_key,omitempty"`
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

// ErrInvalidState reports a state file that can be replaced under the lock.
var ErrInvalidState = errors.New("invalid update state")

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
		return State{}, fmt.Errorf("%w: read %s: %w", ErrInvalidState, s.path(), err)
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

// Managed reports whether a package or version manager owns the binary at
// exe, which runs as version: the command that started it is a symlink, or
// a directory in its path is named after its version, as in
// .../nullify/1.2.3/bin/nullify. Such an install must be updated by its
// manager, not replaced in place.
func Managed(exe, version string, args0 string) bool {
	if NativePackage(exe) {
		return true
	}
	if invoked, err := exec.LookPath(args0); err == nil {
		if info, err := os.Lstat(invoked); err == nil && info.Mode()&os.ModeSymlink != 0 {
			return true
		}
	}
	for _, part := range strings.Split(filepath.ToSlash(filepath.Dir(exe)), "/") {
		if part == version || part == "v"+version {
			return true
		}
	}
	return false
}

// NativePackage reports whether exe may belong to a native package.
func NativePackage(exe string) bool {
	switch runtime.GOOS {
	case "linux", "darwin":
		return exe == "/opt/nullify/bin/nullify"
	case "windows":
		paths, err := managed.DefaultPaths("windows")
		if err != nil {
			return true
		}
		target := filepath.Join(filepath.Dir(paths.File), "bin", "nullify.exe")
		return strings.EqualFold(exe, target)
	}
	return false
}

// StartBackground skips managed installations. Otherwise it starts the
// resolved executable as a detached process in the temporary directory with
// the extra environment and no standard input or output.
func StartBackground(version string, env []string) error {
	exe, err := Executable()
	if err != nil {
		return err
	}
	if Managed(exe, version, os.Args[0]) {
		return nil
	}
	cmd := exec.Command(exe, "update", "--background")
	cmd.Dir = os.TempDir()
	cmd.Env = append(os.Environ(), env...)
	detach(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
