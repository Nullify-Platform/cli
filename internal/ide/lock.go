package ide

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	maxLockBytes   = 64 << 10
	lockSuffix     = ".lock"
	transportWS    = "ws"
	authTokenBytes = 32
)

// Lock is a lock file that an editor extension wrote to ~/.nullify/ide. Path and Cwd are not in the file: Path is
// the lock file path and Cwd is the working folder that Discover matched to WorkspaceFolders.
type Lock struct {
	ProtocolVersion  int      `json:"protocolVersion"`
	PID              int      `json:"pid"`
	IDEName          string   `json:"ideName"`
	IDEVersion       string   `json:"ideVersion"`
	ExtensionVersion string   `json:"extensionVersion"`
	Transport        string   `json:"transport"`
	Port             int      `json:"port"`
	AuthToken        string   `json:"authToken"`
	WorkspaceFolders []string `json:"workspaceFolders"`

	Path string `json:"-"`
	Cwd  string `json:"-"`
}

// Candidate is a lock file that Inspect found. Err is nil when the CLI can use Lock, otherwise it tells why the CLI
// skips the file. Lock is empty when Err is not nil.
type Candidate struct {
	Path string
	Lock Lock
	Err  error
}

// Discover returns the lock files in ~/.nullify/ide that the CLI can use from the working folder cwd. It returns no
// locks and no error when the directory does not exist.
func Discover(cwd string) ([]Lock, error) {
	candidates, err := Inspect(cwd)
	if err != nil {
		return nil, err
	}

	var locks []Lock
	for _, c := range candidates {
		if c.Err == nil {
			locks = append(locks, c.Lock)
		}
	}
	return locks, nil
}

// Inspect returns each lock file in ~/.nullify/ide with the reason the CLI cannot use it from the working folder
// cwd, so that /ide can tell the user why it skips a file.
func Inspect(cwd string) ([]Candidate, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("find home directory: %w", err)
	}
	return inspect(filepath.Join(home, ".nullify", "ide"), cwd)
}

func inspect(dir, cwd string) ([]Candidate, error) {
	cwd, err := filepath.Abs(cwd)
	if err != nil {
		return nil, fmt.Errorf("resolve working folder: %w", err)
	}

	info, err := os.Stat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read lock file directory: %w", err)
	}
	if err := checkDir(info); err != nil {
		return nil, fmt.Errorf("%s: %w", dir, err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read lock file directory: %w", err)
	}

	var candidates []Candidate
	for _, entry := range entries {
		if _, ok := lockPort(entry.Name()); !ok {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		lock, err := readLock(dir, entry.Name(), cwd)
		candidates = append(candidates, Candidate{Path: path, Lock: lock, Err: err})
	}
	return candidates, nil
}

func lockPort(name string) (int, bool) {
	digits, ok := strings.CutSuffix(name, lockSuffix)
	if !ok || digits == "" || strings.TrimLeft(digits, "0123456789") != "" {
		return 0, false
	}

	port, err := strconv.Atoi(digits)
	if err != nil || port <= 0 || port > 65535 {
		return 0, false
	}
	return port, true
}

func readLock(dir, name, cwd string) (Lock, error) {
	path := filepath.Join(dir, name)

	data, err := readLockFile(path)
	if err != nil {
		return Lock{}, fmt.Errorf("%s: %w", path, err)
	}

	lock, err := parseLock(data, name, cwd)
	if err != nil {
		return Lock{}, fmt.Errorf("%s: %w", path, err)
	}
	lock.Path = path
	return lock, nil
}

func readLockFile(path string) ([]byte, error) {
	linkInfo, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("stat lock file: %w", err)
	}
	if linkInfo.Mode()&fs.ModeSymlink != 0 {
		return nil, ErrLockSymlink
	}
	if !linkInfo.Mode().IsRegular() {
		return nil, ErrLockNotRegular
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open lock file: %w", err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat lock file: %w", err)
	}
	if !os.SameFile(linkInfo, info) {
		return nil, ErrLockSymlink
	}
	if err := checkFile(info); err != nil {
		return nil, err
	}

	data, err := io.ReadAll(io.LimitReader(f, maxLockBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read lock file: %w", err)
	}
	if len(data) > maxLockBytes {
		return nil, ErrLockTooLarge
	}
	return data, nil
}

func parseLock(data []byte, name, cwd string) (Lock, error) {
	var lock Lock
	if err := json.Unmarshal(data, &lock); err != nil {
		return Lock{}, fmt.Errorf("%w: %w", ErrLockFormat, err)
	}

	if lock.ProtocolVersion > ProtocolVersion {
		return Lock{}, fmt.Errorf("%w: protocol version %d", ErrLockVersion, lock.ProtocolVersion)
	}
	if lock.ProtocolVersion < 1 {
		return Lock{}, fmt.Errorf("%w: protocol version %d", ErrLockFormat, lock.ProtocolVersion)
	}
	if lock.Transport != transportWS {
		return Lock{}, fmt.Errorf("%w: %q", ErrLockTransport, lock.Transport)
	}
	if port, _ := lockPort(name); lock.Port != port {
		return Lock{}, fmt.Errorf("%w: port %d", ErrLockPort, lock.Port)
	}
	if !validToken(lock.AuthToken) {
		return Lock{}, ErrLockToken
	}

	alive, err := processAlive(lock.PID)
	if err != nil {
		return Lock{}, fmt.Errorf("check editor process %d: %w", lock.PID, err)
	}
	if !alive {
		return Lock{}, fmt.Errorf("%w: pid %d", ErrProcessDead, lock.PID)
	}

	if !workspaceMatches(cwd, lock.WorkspaceFolders) {
		return Lock{}, ErrWorkspaceMismatch
	}
	lock.Cwd = cwd
	return lock, nil
}

func validToken(token string) bool {
	decoded, err := hex.DecodeString(token)
	return err == nil && len(decoded) == authTokenBytes
}

func workspaceMatches(cwd string, folders []string) bool {
	cwds := resolvedPaths(cwd)
	for _, folder := range folders {
		if !filepath.IsAbs(folder) {
			continue
		}
		for _, f := range resolvedPaths(folder) {
			for _, c := range cwds {
				if within(c, f) || within(f, c) {
					return true
				}
			}
		}
	}
	return false
}

func resolvedPaths(path string) []string {
	cleaned := filepath.Clean(path)
	resolved, err := filepath.EvalSymlinks(cleaned)
	if err != nil || resolved == cleaned {
		return []string{cleaned}
	}
	return []string{cleaned, resolved}
}

func within(path, folder string) bool {
	rel, err := filepath.Rel(folder, path)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel))
}
