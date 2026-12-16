//go:build !windows

package localfirewall

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

func checkProfilePermissions(info fs.FileInfo) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) {
		return errors.New("expected a path owned by the current user")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return errors.New("path is writable by other users")
	}
	return nil
}

func checkProfileLinks(_ *os.File, info fs.FileInfo) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Nlink != 1 {
		return errors.New("shell profile must have exactly one link")
	}
	return nil
}

func copyProfilePermissions(f *os.File, original fs.FileInfo) error {
	before, ok := original.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot read shell profile group")
	}

	temp, err := f.Stat()
	if err != nil {
		return err
	}
	after, ok := temp.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot read temporary file group")
	}
	if before.Gid != after.Gid {
		if err := f.Chown(-1, int(before.Gid)); err != nil {
			return err
		}
	}
	return f.Chmod(original.Mode().Perm())
}

func powerShellProfile(home string) (string, error) {
	dir, err := shellDirectory(home, "XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "powershell", "Microsoft.PowerShell_profile.ps1"), nil
}
