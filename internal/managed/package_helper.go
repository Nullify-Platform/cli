package managed

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// PackageHelper verifies the machine helper before it receives any package names.
func PackageHelper() (string, error) {
	path := "/usr/local/bin/nullify-pkg"
	switch runtime.GOOS {
	case "windows":
		programFiles, _, err := windowsFolders()
		if err != nil {
			return "", err
		}
		path = filepath.Join(programFiles, "Nullify", "pkgfirewall", "nullify-pkg.exe")
	case "darwin":
		path = "/Library/Application Support/Nullify/pkgfirewall/bin/nullify-pkg"
	}
	if err := VerifyPackageExecutable(path); err != nil {
		return "", err
	}
	return path, nil
}

// VerifyPackageExecutable requires an executable file under machine ownership.
func VerifyPackageExecutable(path string) error {
	if runtime.GOOS == "windows" && (!strings.EqualFold(filepath.Ext(path), ".exe") || strings.HasPrefix(path, "\\\\")) {
		return ErrUnsafe
	}
	return verifyPackagePath(path, false)
}

// VerifyPackageDirectory requires a directory under machine ownership.
func VerifyPackageDirectory(path string) error {
	return verifyPackagePath(path, true)
}

func verifyPackagePath(path string, directory bool) error {
	if !filepath.IsAbs(path) || path != filepath.Clean(path) {
		return ErrUnsafe
	}
	for item := path; ; item = filepath.Dir(item) {
		info, err := os.Lstat(item)
		if err != nil {
			return err
		}
		dir := directory || item != path
		if dir && !info.IsDir() || !dir && (!info.Mode().IsRegular() || runtime.GOOS != "windows" && info.Mode().Perm()&0111 == 0) {
			return fmt.Errorf("%w: %s", ErrUnsafe, item)
		}
		if err := checkOwner(item, info); err != nil {
			return err
		}
		parent := filepath.Dir(item)
		if parent == item || runtime.GOOS == "windows" && filepath.Dir(filepath.Dir(parent)) == filepath.Dir(parent) {
			break
		}
	}
	return nil
}
