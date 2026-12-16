package toolchain

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
)

var (
	errIntegrity = errors.New("installed tool failed integrity verification")
	errRevoked   = errors.New("this tool digest is revoked")
)

func (m *Manager) destination(a artifact) string {
	name := a.Name
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return filepath.Join(m.guard.ToolDirectory, a.SHA256, name)
}

func (m *Manager) digest(path string, native bool) (string, int64, error) {
	if err := m.checkExecutable(path); err != nil {
		return "", 0, err
	}
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	var header [4]byte
	if native {
		if _, err := io.ReadFull(f, header[:]); err != nil || !nativeHeader(string(header[:])) {
			return "", 0, errIntegrity
		}
		_, _ = h.Write(header[:])
	}
	n, err := io.Copy(h, io.LimitReader(f, maxArtifact+1))
	if native {
		n += 4
	}
	if err != nil {
		return "", 0, err
	}
	if n > maxArtifact || n == 0 {
		return "", 0, errIntegrity
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func nativeHeader(header string) bool {
	switch runtime.GOOS {
	case "windows":
		return len(header) == 4 && header[:2] == "MZ"
	case "darwin":
		switch header {
		case "\xcf\xfa\xed\xfe", "\xca\xfe\xba\xbe", "\xca\xfe\xba\xbf":
			return true
		}
		return false
	default:
		return header == "\x7fELF"
	}
}

func (m *Manager) verify(path string, a artifact) error {
	sum, n, err := m.digest(path, true)
	if err != nil {
		return err
	}
	if sum != a.SHA256 || n != a.Size {
		return errIntegrity
	}
	return nil
}

func (m *Manager) installed(a artifact) (Status, error) {
	path := m.destination(a)
	s := Status{Name: a.Name, Version: a.Version, Path: path}
	if err := m.checkDirectory(m.guard.ToolDirectory); err != nil {
		return s, err
	}
	if err := m.verify(path, a); err == nil {
		s.Installed = true
		return s, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return s, err
	}
	if pinned := m.guard.PackageManagerPaths[a.Name]; pinned != "" {
		if err := m.verify(pinned, a); err == nil {
			s.Path = pinned
			s.Installed = true
		} else if !errors.Is(err, errIntegrity) && !errors.Is(err, os.ErrNotExist) {
			return s, err
		}
	}
	return s, nil
}

func (m *Manager) install(ctx context.Context, a artifact) (Status, error) {
	s, err := m.installed(a)
	if err != nil || s.Installed {
		return s, err
	}
	dir := filepath.Dir(s.Path)
	if err := os.Mkdir(dir, 0755); err != nil && !errors.Is(err, os.ErrExist) {
		return s, fmt.Errorf("create protected tool directory (ask IT to run tools sync): %w", err)
	}
	if err := m.checkDirectory(dir); err != nil {
		return s, err
	}
	f, err := os.CreateTemp(dir, ".download-*.exe")
	if err != nil {
		return s, err
	}
	defer os.Remove(f.Name())
	defer f.Close()

	body, err := m.get(ctx, a.URL, a.Size)
	if err != nil {
		return s, err
	}
	defer body.Close()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(body, a.Size+1))
	if err != nil {
		return s, err
	}
	if n != a.Size || hex.EncodeToString(h.Sum(nil)) != a.SHA256 {
		return s, errIntegrity
	}
	current, err := m.selectTools(ctx, "", a.Name)
	if err != nil {
		return s, err
	}
	approved, err := current.find(a.Name, a.Version)
	if err != nil || approved != a {
		return s, errDenied
	}
	if runtime.GOOS != "windows" {
		if err := f.Chmod(0555); err != nil {
			return s, err
		}
	}
	if err := f.Sync(); err != nil {
		return s, err
	}
	if err := f.Close(); err != nil {
		return s, err
	}
	if err := m.verify(f.Name(), a); err != nil {
		return s, err
	}
	if err := os.Link(f.Name(), s.Path); err != nil && !errors.Is(err, os.ErrExist) {
		return s, err
	}
	if err := m.verify(s.Path, a); err != nil {
		return s, err
	}
	s.Installed = true
	return s, nil
}
