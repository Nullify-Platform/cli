package localfirewall

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// BinDir returns the per-user launcher directory.
func BinDir(home string) string {
	return filepath.Join(home, ".nullify", "firewall", "bin")
}

// InvokedBinDir returns the launcher directory that argv0 runs from, which is not the one of home when a process has
// another HOME. It returns the directory of home when argv0 does not run from a launcher directory.
func InvokedBinDir(home, argv0 string) string {
	path, err := exec.LookPath(argv0)
	if err != nil {
		return BinDir(home)
	}
	dir := filepath.Dir(path)
	if owner := filepath.Dir(filepath.Dir(filepath.Dir(dir))); BinDir(owner) == dir {
		return dir
	}
	return BinDir(home)
}

// shimmedManagerEcosystems is the single source of truth for package manager executables
// intercepted by the local firewall shims and their mapped package ecosystems.
var shimmedManagerEcosystems = map[string]string{
	"brew":       "brew",
	"bun":        "npm",
	"bundle":     "gem",
	"bundler":    "gem",
	"bunx":       "npm",
	"cargo":      "cargo",
	"conda":      "conda",
	"corepack":   "npm",
	"deno":       "npm",
	"gem":        "gem",
	"go":         "go",
	"mamba":      "conda",
	"micromamba": "conda",
	"npm":        "npm",
	"npx":        "npm",
	"pdm":        "pypi",
	"pip":        "pypi",
	"pip3":       "pypi",
	"pipenv":     "pypi",
	"pipx":       "pypi",
	"pixi":       "conda",
	"pnpm":       "npm",
	"pnpx":       "npm",
	"poetry":     "pypi",
	"python":     "pypi",
	"python3":    "pypi",
	"ruby":       "gem",
	"uv":         "pypi",
	"uvx":        "pypi",
	"volta":      "npm",
	"yarn":       "npm",
}

// ManagerEcosystems returns a copy of the canonical package manager to ecosystem map.
func ManagerEcosystems() map[string]string {
	return maps.Clone(shimmedManagerEcosystems)
}

// ShimmedManagers returns the sorted list of package manager executables supported by the local firewall shims.
func ShimmedManagers() []string {
	return slices.Sorted(maps.Keys(shimmedManagerEcosystems))
}

func launcher(name string) string {
	if runtime.GOOS == "windows" {
		return name + ".exe"
	}
	return name
}

func toolName(name string) bool {
	if !filepath.IsLocal(name) || name == "" || name[0] == '.' || name[0] == '-' {
		return false
	}
	for _, c := range name {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' {
			continue
		}
		return false
	}
	return !strings.HasSuffix(name, ".")
}

func checkBin(bin string, create bool) error {
	if !filepath.IsAbs(bin) || filepath.Clean(bin) != bin || filepath.Dir(bin) == bin || strings.ContainsRune(bin, os.PathListSeparator) {
		return fmt.Errorf("invalid firewall directory %q", bin)
	}
	dirs := []string{bin}
	parent := filepath.Dir(bin)
	if filepath.Base(parent) == "firewall" && filepath.Base(filepath.Dir(parent)) == ".nullify" {
		dirs = []string{filepath.Dir(parent), parent, bin}
	}
	for _, dir := range dirs {
		if create {
			if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
				return err
			}
		}
		info, err := os.Lstat(dir)
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return fmt.Errorf("firewall path %s must be a real directory", dir)
		}
		if err := checkProfilePermissions(info); err != nil {
			return fmt.Errorf("unsafe directory %s, check ownership and write permissions", dir)
		}
	}
	return nil
}

func executable(path string) (os.FileInfo, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("expected an absolute executable path, got %q", path)
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular executable", path)
	}
	if _, err := exec.LookPath(path); err != nil {
		return nil, err
	}
	return info, nil
}

func sameLauncherTarget(got, expected string) bool {
	if got == expected {
		return true
	}
	if !filepath.IsAbs(got) || !filepath.IsAbs(expected) {
		return false
	}
	first, err := os.Stat(got)
	if err != nil {
		return false
	}
	second, err := os.Stat(expected)
	return err == nil && first.Mode().IsRegular() && os.SameFile(first, second)
}

// LauncherPresent reports whether a launcher path exists, including broken links.
func LauncherPresent(bin, name string) bool {
	if !toolName(name) {
		return false
	}
	_, err := os.Lstat(filepath.Join(bin, launcher(name)))
	return err == nil
}

// Install creates user launchers without resolving tools or overwriting existing files.
// Each launcher points to a private link so removal can identify the links we own.
func Install(bin, self string, names []string) error {
	if _, err := executable(self); err != nil {
		return fmt.Errorf("locate Nullify CLI: %w", err)
	}
	for _, name := range names {
		if !toolName(name) {
			return fmt.Errorf("invalid firewall tool name %q", name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	if err := checkBin(bin, true); err != nil {
		return err
	}
	root, err := os.OpenRoot(bin)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	marker := launcher(".nullify-firewall")
	links := map[string]string{marker: self}
	for _, name := range names {
		links[launcher(name)] = marker
	}
	var missing []string
	for name, target := range links {
		got, err := root.Readlink(name)
		switch {
		case errors.Is(err, os.ErrNotExist):
			missing = append(missing, name)
		case err != nil || !sameLauncherTarget(got, target):
			return fmt.Errorf("refusing to replace existing firewall path %s", filepath.Join(bin, name))
		}
	}
	slices.Sort(missing)
	for i, name := range missing {
		if err := root.Symlink(links[name], name); err != nil {
			for _, created := range missing[:i] {
				if got, err := root.Readlink(created); err == nil && got == links[created] {
					_ = root.Remove(created)
				}
			}
			return fmt.Errorf("create firewall link %s: %w", filepath.Join(bin, name), err)
		}
	}
	return nil
}

// CheckRemoval verifies launcher ownership before the caller changes the shell profile.
func CheckRemoval(bin, self string) error {
	return removeLaunchers(bin, self, true)
}

// Remove unlinks only launchers installed for this CLI. Other files stay in place.
func Remove(bin, self string) error {
	return removeLaunchers(bin, self, false)
}

func removeLaunchers(bin, self string, checkOnly bool) error {
	if err := checkBin(bin, false); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	root, err := os.OpenRoot(bin)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	marker := launcher(".nullify-firewall")
	target, err := root.Readlink(marker)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !sameLauncherTarget(target, self) || !filepath.IsAbs(self) {
		return fmt.Errorf("refusing to remove firewall links for another executable in %s", bin)
	}

	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return err
	}
	if checkOnly {
		return nil
	}
	for _, entry := range entries {
		name := entry.Name()
		if !toolName(name) || entry.Type()&os.ModeSymlink == 0 {
			continue
		}
		got, err := root.Readlink(name)
		if err != nil {
			return err
		}
		if got == marker {
			if err := root.Remove(name); err != nil {
				return err
			}
		}
	}
	return root.Remove(marker)
}

func sameDir(path, bin string) bool {
	dir, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return false
	}
	user, err := os.Stat(bin)
	return err == nil && os.SameFile(dir, user)
}

// IsShim checks both the invoked directory and the executable identity.
// Managed launchers can point to the same CLI from a different directory.
func IsShim(bin, self, argv0 string) bool {
	if argv0 == "" || checkBin(bin, false) != nil {
		return false
	}
	path, err := exec.LookPath(argv0)
	if err != nil || !sameDir(path, bin) {
		return false
	}
	cli, err := os.Stat(self)
	if err != nil || !cli.Mode().IsRegular() {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && os.SameFile(cli, info)
}

// Native finds the current tool on PATH without changing the environment.
// The returned path retains version-manager links and the invoked tool name.
func Native(bin, self, name string) (string, error) {
	if !toolName(name) {
		return "", fmt.Errorf("invalid firewall tool name %q", name)
	}
	cli, err := executable(self)
	if err != nil {
		return "", fmt.Errorf("locate Nullify CLI: %w", err)
	}

	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if !filepath.IsAbs(dir) {
			continue
		}
		path, err := exec.LookPath(filepath.Join(dir, name))
		if err != nil || sameDir(path, bin) {
			continue
		}
		if runtime.GOOS == "windows" && !strings.EqualFold(filepath.Ext(path), ".exe") {
			return "", fmt.Errorf("native %s requires a Windows .exe, found %s: %w", name, path, exec.ErrNotFound)
		}
		info, err := os.Stat(path)
		if err == nil && info.Mode().IsRegular() && !os.SameFile(info, cli) {
			return path, nil
		}
	}
	return "", fmt.Errorf("native %s: %w", name, exec.ErrNotFound)
}

// Check verifies the launcher, shell lookup order, and native tool.
func Check(bin, self, name string) error {
	if !toolName(name) {
		return fmt.Errorf("invalid firewall tool name %q", name)
	}
	if err := checkBin(bin, false); err != nil {
		return fmt.Errorf("check firewall directory: %w", err)
	}
	path := filepath.Join(bin, launcher(name))
	if _, err := os.Lstat(path); err != nil {
		return fmt.Errorf("missing firewall launcher for %s: %w", name, err)
	}
	if !IsShim(bin, self, path) {
		return fmt.Errorf("firewall launcher %s is broken or points to a different executable", path)
	}
	first, err := exec.LookPath(name)
	if err != nil {
		return fmt.Errorf("put %s first on PATH to use the %s firewall launcher", bin, name)
	}
	if !IsShim(bin, self, first) {
		return fmt.Errorf("%s shadows the firewall launcher. Put %s first on PATH", first, bin)
	}
	native, err := Native(bin, self, name)
	if err != nil || runtime.GOOS == "windows" {
		return err
	}
	return checkInterpreter(native)
}

func checkInterpreter(native string) error {
	file, err := os.Open(native)
	if err != nil {
		return nil
	}
	defer func() { _ = file.Close() }()

	var header [4096]byte
	n, err := file.Read(header[:])
	if err != nil || !bytes.HasPrefix(header[:n], []byte("#!")) {
		return nil
	}
	line, _, complete := bytes.Cut(header[2:n], []byte{'\n'})
	if !complete && n == len(header) {
		return nil
	}
	fields := bytes.Fields(line)
	if len(fields) == 0 {
		return nil
	}
	interpreter := string(fields[0])
	if !filepath.IsAbs(interpreter) {
		return nil
	}
	if _, err := os.Stat(interpreter); errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("native tool %q uses a missing interpreter %q. Reinstall the tool or restore the interpreter", native, interpreter)
	}
	return nil
}
