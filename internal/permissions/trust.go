package permissions

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/statefile"
)

const maxTrustBytes = 16 << 20

// trustStore is the format of ~/.nullify/trust.json.
type trustStore struct {
	Folders map[string]trustEntry `json:"folders"`
}

type trustEntry struct {
	TrustedAt time.Time `json:"trustedAt"`
}

func trustPath(home string) string {
	return filepath.Join(nullifyDir(home), "trust.json")
}

// trustRoot returns the folder that trust applies to: the nearest folder at or above dir that holds .git, or dir.
// It reads only the file system; it runs no git.
func trustRoot(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", err
	}
	for d := resolved; ; {
		if _, err := os.Lstat(filepath.Join(d, ".git")); err == nil {
			return d, nil
		}
		parent := filepath.Dir(d)
		if parent == d {
			return resolved, nil
		}
		d = parent
	}
}

// trustRefusal returns why root cannot be trusted, or "". fold compares paths without case, as the file systems of
// macOS and Windows do.
func trustRefusal(home, root string, fold bool) string {
	if h, err := filepath.EvalSymlinks(home); err == nil {
		home = h
	}
	home = foldString(filepath.ToSlash(filepath.Clean(home)), fold)
	if filepath.Dir(root) == root {
		return "Nullify does not run local tools in the top folder of a drive. Open a project folder instead."
	}
	root = foldString(filepath.ToSlash(root), fold)
	if root == home {
		return "Nullify does not run local tools in your home folder. Open a project folder instead."
	}
	if rel, ok := relWithin(root, home); ok && rel != "." {
		return "Nullify does not run local tools in a folder that holds your home folder. Open a project folder instead."
	}
	rel, ok := relWithin(home, root)
	if !ok {
		return ""
	}
	first, _, _ := strings.Cut(rel, "/")
	if first == foldString("Library", fold) || strings.HasPrefix(first, ".") {
		return "Nullify does not run local tools in application or settings folders. Open a project folder instead."
	}
	return ""
}

func checkTrust(home, dir string) (TrustStatus, error) {
	root, err := trustRoot(dir)
	if err != nil {
		return TrustStatus{}, fmt.Errorf("find the project folder of %s: %w", dir, err)
	}
	st := TrustStatus{Root: root, Refused: trustRefusal(home, root, foldCase(runtime.GOOS))}
	if st.Refused != "" {
		return st, nil
	}
	store, err := readTrustStore(home)
	if err != nil {
		return TrustStatus{}, err
	}
	_, st.Trusted = store.Folders[root]
	return st, nil
}

func trust(home, dir string) error {
	root, err := trustRoot(dir)
	if err != nil {
		return fmt.Errorf("find the project folder of %s: %w", dir, err)
	}
	if reason := trustRefusal(home, root, foldCase(runtime.GOOS)); reason != "" {
		return fmt.Errorf("%w: %s", ErrTrustRefused, reason)
	}
	ndir := nullifyDir(home)
	if err := os.MkdirAll(ndir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", ndir, err)
	}
	return withFileLock(filepath.Join(ndir, ".lock"), func() error {
		store, err := readTrustStore(home)
		if err != nil {
			return err
		}
		if store.Folders == nil {
			store.Folders = map[string]trustEntry{}
		}
		store.Folders[root] = trustEntry{TrustedAt: time.Now().UTC()}
		data, err := json.MarshalIndent(store, "", "  ")
		if err != nil {
			return err
		}
		return statefile.Replace(trustPath(home), append(data, '\n'), maxTrustBytes)
	})
}

func readTrustStore(home string) (trustStore, error) {
	file := trustPath(home)
	data, err := statefile.Read(file, maxTrustBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return trustStore{}, nil
	}
	if err != nil {
		return trustStore{}, fmt.Errorf("read %s: %w", file, err)
	}
	var s trustStore
	if err := json.Unmarshal(data, &s); err != nil {
		return trustStore{}, fmt.Errorf("%w: %s: %w", ErrInvalidSettings, file, err)
	}
	return s, nil
}
