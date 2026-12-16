package localfirewall

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"unicode/utf8"
)

const maxProfileBytes = 4 << 20

type profileFile struct {
	info fs.FileInfo
	data string
}

func profileDirectory(profile string, create bool) (*os.Root, error) {
	dir := filepath.Dir(profile)
	for parent := dir; ; parent = filepath.Dir(parent) {
		info, err := os.Lstat(parent)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		if err == nil && !info.IsDir() {
			if runtime.GOOS == "darwin" && (parent == "/tmp" || parent == "/var") {
				break
			}
			return nil, fmt.Errorf("refuse to edit a startup file through %s, expected a real directory", parent)
		}
		if filepath.Dir(parent) == parent {
			break
		}
	}
	if create {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	root, err := os.OpenRoot(dir)
	if !create && errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	info, err := root.Stat(".")
	if err == nil {
		err = checkProfilePermissions(info)
	}
	if err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("unsafe shell profile directory: %w", err)
	}
	return root, nil
}

func readProfile(root *os.Root, name string) (profileFile, error) {
	info, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return profileFile{}, nil
	}
	if err != nil {
		return profileFile{}, err
	}
	if !info.Mode().IsRegular() || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return profileFile{}, errors.New("shell profile must be a regular file without special permissions")
	}
	if err := checkProfilePermissions(info); err != nil {
		return profileFile{}, err
	}

	f, err := root.Open(name)
	if err != nil {
		return profileFile{}, err
	}
	defer func() { _ = f.Close() }()
	opened, err := f.Stat()
	if err != nil {
		return profileFile{}, err
	}
	if !os.SameFile(info, opened) {
		return profileFile{}, errors.New("shell profile changed while opening it")
	}
	if err := checkProfileLinks(f, opened); err != nil {
		return profileFile{}, err
	}

	data, err := io.ReadAll(io.LimitReader(f, maxProfileBytes+1))
	if err != nil {
		return profileFile{}, err
	}
	if len(data) > maxProfileBytes || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return profileFile{}, errors.New("shell profile must be UTF-8 text up to 4 MiB")
	}
	return profileFile{info: opened, data: string(data)}, nil
}

func (p profileFile) checkUnchanged(root *os.Root, name string) error {
	current, err := readProfile(root, name)
	if err != nil {
		return err
	}
	if current.info == nil || !os.SameFile(p.info, current.info) || p.info.Mode() != current.info.Mode() || p.data != current.data {
		return errors.New("shell profile changed during update. Retry after the other editor finishes")
	}
	return nil
}

func (p profileFile) replace(root *os.Root, name, data string) error {
	if len(data) > maxProfileBytes {
		return errors.New("updated shell profile would exceed 4 MiB")
	}
	tmp := ".nullify-profile-" + rand.Text()
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = root.Remove(tmp) }()

	if p.info != nil {
		err = copyProfilePermissions(f, p.info)
	}
	if err == nil {
		_, err = f.WriteString(data)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}

	if p.info == nil {
		return root.Link(tmp, name)
	}
	if err := p.checkUnchanged(root, name); err != nil {
		return err
	}
	return root.Rename(tmp, name)
}
