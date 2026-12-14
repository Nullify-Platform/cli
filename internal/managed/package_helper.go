package managed

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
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
	for item := path; ; item = filepath.Dir(item) {
		info, err := os.Lstat(item)
		if err != nil {
			return "", err
		}
		if item == path && !info.Mode().IsRegular() || item != path && !info.IsDir() {
			return "", fmt.Errorf("%w: %s", ErrUnsafe, item)
		}
		if err := checkOwner(item, info); err != nil {
			return "", err
		}
		parent := filepath.Dir(item)
		if parent == item || runtime.GOOS == "windows" && filepath.Dir(filepath.Dir(parent)) == filepath.Dir(parent) {
			break
		}
	}
	return path, nil
}
