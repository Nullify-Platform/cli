// Package statefile reads and replaces private files in the CLI state folder.
package statefile

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/gofrs/flock"
)

func regularFile(path string, limit int64) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", path)
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("%s: %w (limit %d bytes)", path, ErrTooLarge, limit)
	}
	return info, nil
}

// CheckWrite checks the size of the new data and refuses an oversized or
// non-regular destination. It does not require an existing file.
func CheckWrite(path string, data []byte, limit int64) error {
	if int64(len(data)) > limit {
		return fmt.Errorf("%s: %w (limit %d bytes)", path, ErrTooLarge, limit)
	}
	_, err := regularFile(path, limit)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// Read reads a regular file up to limit bytes. It refuses symbolic links.
func Read(path string, limit int64) ([]byte, error) {
	info, err := regularFile(path, limit)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, opened) {
		return nil, fmt.Errorf("%s: file changed during open", path)
	}

	data := make([]byte, info.Size()+1)
	n, err := io.ReadFull(f, data)
	if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
		return nil, err
	}
	if int64(n) != info.Size() {
		return nil, fmt.Errorf("%s: file changed size during read", path)
	}
	return data[:n], nil
}

// Replace writes a private file in an existing folder and replaces path in one step.
func Replace(path string, data []byte, limit int64) error {
	if int64(len(data)) > limit {
		return fmt.Errorf("%s: %w (limit %d bytes)", path, ErrTooLarge, limit)
	}

	tmp, err := os.CreateTemp(filepath.Dir(path), ".state-*.tmp")
	if err != nil {
		return err
	}
	_, err = tmp.Write(data)
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
	}
	return err
}

// WithLock serializes updates to the same file across processes.
func WithLock(path string, fn func() error) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	lock := flock.New(path + ".lock")
	locked, err := lock.TryLockContext(ctx, 5*time.Millisecond)
	if err != nil {
		return fmt.Errorf("lock %s: %w", path, err)
	}
	if !locked {
		return fmt.Errorf("lock %s: timed out", path)
	}
	defer func() { _ = lock.Unlock() }()
	return fn()
}
