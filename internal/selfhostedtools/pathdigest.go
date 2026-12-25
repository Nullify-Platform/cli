package selfhostedtools

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// pathAbsent is the digest of a path that does not exist.
const pathAbsent = "absent"

// pathDigests returns the content digest of each local path argument of
// args, by parameter name.
func pathDigests(ctx context.Context, a Action, args Args) (map[string]string, error) {
	digests := map[string]string{}
	for _, p := range a.AllParams() {
		if p.Path != LocalPath {
			continue
		}
		value, ok := args[p.Name].(string)
		if !ok {
			continue
		}
		digest, err := pathDigest(ctx, value)
		if err != nil {
			return nil, fmt.Errorf("%w: %q: %w", ErrInvalidArgs, p.Name, err)
		}
		digests[p.Name] = digest
	}
	return digests, nil
}

// backupChecksums is the file of a backup folder that lists the SHA-256 of
// its other files, in the format of sha256sum.
const backupChecksums = "checksums.sha256"

// pathDigest returns a SHA-256 of the content of a file, or of every entry
// of a folder: the relative path, the type and the content of each file and
// the target of each link. It does not follow links. A path that does not
// exist gives pathAbsent.
//
// A file that the backupChecksums of the folder lists counts with its size
// only, because a backup can hold many gigabytes: the list binds its content,
// and restore and rollback check the files against the list before they change
// anything.
func pathDigest(ctx context.Context, path string) (string, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return pathAbsent, nil
	}
	if err != nil {
		return "", err
	}

	h := sha256.New()
	if !info.IsDir() {
		if err := writeEntry(h, path, ".", info); err != nil {
			return "", err
		}
		return hex.EncodeToString(h.Sum(nil)), nil
	}
	listed, err := listedFiles(path)
	if err != nil {
		return "", err
	}
	err = filepath.WalkDir(path, func(p string, entry fs.DirEntry, err error) error {
		if err := cmp.Or(err, ctx.Err()); err != nil {
			return err
		}
		rel, err := filepath.Rel(path, p)
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		name := filepath.ToSlash(rel)
		if listed[name] && info.Mode().IsRegular() {
			_, _ = fmt.Fprintf(h, "%q listed %d\n", name, info.Size())
			return nil
		}
		return writeEntry(h, p, name, info)
	})
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// listedFiles returns the files that the backupChecksums of the folder lists.
func listedFiles(dir string) (map[string]bool, error) {
	data, err := os.ReadFile(filepath.Join(dir, backupChecksums))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	listed := map[string]bool{}
	for line := range strings.Lines(string(data)) {
		_, file, _ := strings.Cut(strings.TrimSpace(line), "  ")
		listed[file] = true
	}
	delete(listed, backupChecksums)
	return listed, nil
}

// writeEntry writes the name, the type and the content of one entry to h.
func writeEntry(h io.Writer, path, name string, info fs.FileInfo) error {
	mode := info.Mode()
	_, _ = fmt.Fprintf(h, "%q %s\n", name, mode.Type())
	switch {
	case mode.Type() == fs.ModeSymlink:
		target, err := os.Readlink(path)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(h, "%q\n", target)
	case mode.IsRegular():
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		sum := sha256.New()
		if _, err := io.Copy(sum, f); err != nil {
			return fmt.Errorf("read %s: %w", path, err)
		}
		_, _ = fmt.Fprintf(h, "%x\n", sum.Sum(nil))
	}
	return nil
}
