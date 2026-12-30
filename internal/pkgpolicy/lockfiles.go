package pkgpolicy

import (
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"golang.org/x/mod/modfile"
	"gopkg.in/yaml.v3"
)

const maxLockfileBytes = 64 << 20

var (
	lockfileSkipDirs = map[string]bool{
		".git":         true,
		"node_modules": true,
		"vendor":       true,
		".venv":        true,
		"target":       true,
		"dist":         true,
		"build":        true,
	}

	lockfilePyPISep   = regexp.MustCompile(`[-_.]+`)
	lockfileGemSpecRe = regexp.MustCompile(`^    ([A-Za-z0-9][A-Za-z0-9_.-]*) \(([^()\s]+)\)$`)
	lockfileGemVerRe  = regexp.MustCompile(`^[0-9][0-9A-Za-z._-]{0,127}$`)
)

// IsLockfile reports whether path refers to one of the 8 supported lockfile formats.
func IsLockfile(path string) bool {
	switch filepath.Base(path) {
	case "package-lock.json",
		"pnpm-lock.yaml",
		"yarn.lock",
		"uv.lock",
		"poetry.lock",
		"go.mod",
		"Cargo.lock",
		"Gemfile.lock":
		return true
	default:
		return false
	}
}

// DiscoverLockfiles recursively finds all supported lockfiles under root,
// skipping .git, node_modules, vendor, .venv, target, dist, and build directories.
func DiscoverLockfiles(root string) ([]string, error) {
	if strings.TrimSpace(root) == "" {
		root = "."
	}
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		if IsLockfile(root) {
			return []string{filepath.Clean(root)}, nil
		}
		return nil, fmt.Errorf("unsupported lockfile format: %s", filepath.Base(root))
	}

	var found []string
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if path != root && lockfileSkipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if IsLockfile(d.Name()) {
			found = append(found, filepath.Clean(path))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(found)
	return found, nil
}

// ParseLockfileFile reads and parses a supported lockfile from disk.
func ParseLockfileFile(path string) ([]Package, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxLockfileBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxLockfileBytes {
		return nil, fmt.Errorf("lockfile %s exceeds maximum supported size", path)
	}
	return ParseLockfile(path, data)
}

// ParseLockfile extracts deduplicated pinned packages from a supported lockfile's raw bytes.
func ParseLockfile(path string, data []byte) ([]Package, error) {
	base := filepath.Base(path)
	var pkgs []Package
	var err error
	switch base {
	case "package-lock.json":
		pkgs, err = parsePackageLockJSON(data)
	case "pnpm-lock.yaml":
		pkgs, err = parsePNPMLockYAML(data)
	case "yarn.lock":
		pkgs, err = parseYarnLock(data)
	case "uv.lock":
		pkgs, err = parseUVLock(data)
	case "poetry.lock":
		pkgs, err = parsePoetryLock(data)
	case "go.mod":
		pkgs, err = parseGoMod(data)
	case "Cargo.lock":
		pkgs, err = parseCargoLock(data)
	case "Gemfile.lock":
		pkgs, err = parseGemfileLock(data)
	default:
		return nil, fmt.Errorf("unsupported lockfile format: %s", base)
	}
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", base, err)
	}
	return dedupePackages(pkgs), nil
}

type packageKey struct {
	eco     Ecosystem
	name    string
	version string
	spec    string
	problem string
}

func dedupePackages(pkgs []Package) []Package {
	if len(pkgs) <= 1 {
		return pkgs
	}
	seen := make(map[packageKey]struct{}, len(pkgs))
	out := make([]Package, 0, len(pkgs))
	for _, p := range pkgs {
		k := packageKey{
			eco:     p.Ecosystem,
			name:    p.Name,
			version: p.Version,
			spec:    p.Spec,
			problem: p.Problem,
		}
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, p)
	}
	return out
}

func parsePackageLockJSON(data []byte) ([]Package, error) {
	type lockDep struct {
		Version      string             `json:"version"`
		Resolved     string             `json:"resolved"`
		Dependencies map[string]lockDep `json:"dependencies"`
	}
	var doc struct {
		Packages map[string]struct {
			Name     string `json:"name"`
			Version  string `json:"version"`
			Resolved string `json:"resolved"`
			Link     bool   `json:"link"`
		} `json:"packages"`
		Dependencies map[string]lockDep `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}

	var out []Package
	if len(doc.Packages) > 0 {
		keys := make([]string, 0, len(doc.Packages))
		for k := range doc.Packages {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			entry := doc.Packages[k]
			if k == "" || entry.Link {
				continue
			}
			name := entry.Name
			if name == "" {
				name = npmNameFromLockPath(k)
			}
			version := strings.TrimSpace(entry.Version)
			if name == "" || version == "" {
				continue
			}
			pkg := Package{Ecosystem: EcosystemNPM, Name: name, Version: version, Spec: version}
			if isGitOrURLSpec(entry.Resolved) {
				pkg.Problem = problemNotRegistry
			}
			out = append(out, pkg)
		}
		return out, nil
	}

	var walkDeps func(deps map[string]lockDep)
	walkDeps = func(deps map[string]lockDep) {
		names := make([]string, 0, len(deps))
		for name := range deps {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			dep := deps[name]
			ver := strings.TrimSpace(dep.Version)
			if ver != "" && !strings.HasPrefix(ver, "file:") {
				target, pin := name, ver
				if alias, ok := strings.CutPrefix(ver, "npm:"); ok {
					target, pin = splitAt(alias)
				}
				pkg := Package{Ecosystem: EcosystemNPM, Name: target, Version: pin, Spec: pin}
				if isGitOrURLSpec(dep.Resolved) || strings.HasPrefix(ver, "git+") || strings.HasPrefix(ver, "github:") {
					pkg.Problem = problemNotRegistry
				}
				out = append(out, pkg)
			}
			if len(dep.Dependencies) > 0 {
				walkDeps(dep.Dependencies)
			}
		}
	}
	walkDeps(doc.Dependencies)
	return out, nil
}

func npmNameFromLockPath(lockPath string) string {
	const marker = "node_modules/"
	if idx := strings.LastIndex(lockPath, marker); idx >= 0 {
		return strings.Trim(lockPath[idx+len(marker):], "/")
	}
	return ""
}

func isGitOrURLSpec(resolved string) bool {
	lower := strings.ToLower(strings.TrimSpace(resolved))
	return strings.HasPrefix(lower, "git+") || strings.HasPrefix(lower, "git://") || strings.HasPrefix(lower, "github:")
}

func parsePNPMLockYAML(data []byte) ([]Package, error) {
	var doc struct {
		Packages map[string]struct {
			Name       string `yaml:"name"`
			Version    string `yaml:"version"`
			Resolution struct {
				Tarball   string `yaml:"tarball"`
				Directory string `yaml:"directory"`
				Type      string `yaml:"type"`
			} `yaml:"resolution"`
		} `yaml:"packages"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}

	keys := make([]string, 0, len(doc.Packages))
	for k := range doc.Packages {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var out []Package
	for _, key := range keys {
		entry := doc.Packages[key]
		if entry.Resolution.Directory != "" || entry.Resolution.Type == "directory" {
			continue
		}
		if entry.Resolution.Type == "git" || strings.HasPrefix(key, "git+") || strings.HasPrefix(key, "github:") {
			name := entry.Name
			if name == "" {
				name = key
			}
			out = append(out, Package{Ecosystem: EcosystemNPM, Name: name, Problem: problemNotRegistry})
			continue
		}
		name, version, ok := parsePNPMLockKey(key, entry.Name, entry.Version)
		if !ok {
			continue
		}
		out = append(out, Package{Ecosystem: EcosystemNPM, Name: name, Version: version, Spec: version})
	}
	return out, nil
}

func parsePNPMLockKey(key, fallbackName, fallbackVersion string) (name, version string, ok bool) {
	s := strings.TrimPrefix(strings.TrimSpace(key), "/")
	if idx := strings.IndexByte(s, '('); idx >= 0 {
		s = s[:idx]
	}
	if _, target, ok := strings.Cut(s, "@npm:"); ok {
		s = target
	}
	if idx := strings.IndexByte(s, '_'); idx >= 0 {
		slashOrAt := strings.LastIndexAny(s[:idx], "/@")
		if slashOrAt >= 0 && strings.Contains(s[idx+1:], "@") {
			s = s[:idx]
		}
	}
	if at := strings.LastIndexByte(s, '@'); at > 0 {
		n, v := s[:at], s[at+1:]
		if n != "" && v != "" {
			return n, v, true
		}
	}
	if slash := strings.LastIndexByte(s, '/'); slash > 0 {
		n, v := s[:slash], s[slash+1:]
		if n != "" && v != "" && (v[0] >= '0' && v[0] <= '9') {
			return n, v, true
		}
	}
	if fallbackName != "" && fallbackVersion != "" {
		return fallbackName, fallbackVersion, true
	}
	return "", "", false
}

func parseYarnLock(data []byte) ([]Package, error) {
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	if strings.Contains(text, "\n__metadata:") || strings.HasPrefix(strings.TrimSpace(text), "__metadata:") {
		return parseYarnBerryLock(data)
	}
	return parseYarnClassicLock(text), nil
}

func parseYarnBerryLock(data []byte) ([]Package, error) {
	var raw map[string]yaml.Node
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var out []Package
	for _, key := range keys {
		if key == "__metadata" {
			continue
		}
		var entry struct {
			Version    string `yaml:"version"`
			Resolution string `yaml:"resolution"`
		}
		node := raw[key]
		if err := node.Decode(&entry); err != nil || entry.Resolution == "" {
			continue
		}
		if strings.Contains(entry.Resolution, "@workspace:") ||
			strings.Contains(entry.Resolution, "@portal:") ||
			strings.Contains(entry.Resolution, "@link:") {
			continue
		}
		if idx := strings.Index(entry.Resolution, "@npm:"); idx > 0 {
			name := entry.Resolution[:idx]
			ver := entry.Resolution[idx+len("@npm:"):]
			if target, pin := splitAt(ver); pin != "" {
				name, ver = target, pin
			}
			if ver == "" {
				ver = entry.Version
			}
			if name != "" && ver != "" {
				out = append(out, Package{Ecosystem: EcosystemNPM, Name: name, Version: ver, Spec: ver})
			}
			continue
		}
		if strings.Contains(entry.Resolution, "@git") || strings.Contains(entry.Resolution, "@https:") || strings.Contains(entry.Resolution, "@http:") {
			name := entry.Resolution
			if at := strings.Index(name, "@"); at > 0 {
				name = name[:at]
			}
			out = append(out, Package{Ecosystem: EcosystemNPM, Name: name, Problem: problemNotRegistry})
		}
	}
	return out, nil
}

func parseYarnClassicLock(text string) []Package {
	lines := strings.Split(text, "\n")
	var header, version, resolved string
	var out []Package

	flush := func() {
		if header == "" {
			return
		}
		defer func() { header, version, resolved = "", "", "" }()
		first, _, _ := strings.Cut(header, ",")
		first = strings.Trim(strings.TrimSpace(first), `"`)
		at := strings.LastIndexByte(first, '@')
		if at <= 0 || version == "" {
			return
		}
		name := first[:at]
		if _, target, ok := strings.Cut(first, "@npm:"); ok {
			name, _ = splitAt(target)
		}
		pkg := Package{Ecosystem: EcosystemNPM, Name: name, Version: version, Spec: version}
		if isGitOrURLSpec(resolved) {
			pkg.Problem = problemNotRegistry
		}
		out = append(out, pkg)
	}

	for _, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			flush()
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !strings.HasPrefix(raw, " ") && !strings.HasPrefix(raw, "\t") {
			flush()
			if strings.HasSuffix(trimmed, ":") {
				header = strings.TrimSuffix(trimmed, ":")
			}
			continue
		}
		if header == "" {
			continue
		}
		if strings.HasPrefix(raw, "  ") && !strings.HasPrefix(raw, "    ") {
			key, rest, ok := strings.Cut(trimmed, " ")
			if !ok {
				continue
			}
			val := strings.Trim(strings.TrimSpace(rest), `"`)
			switch key {
			case "version":
				version = val
			case "resolved":
				resolved = val
			}
		}
	}
	flush()
	return out
}

func normalizeLockPyPIName(name string) string {
	return lockfilePyPISep.ReplaceAllString(strings.ToLower(strings.TrimSpace(name)), "-")
}

func parseUVLock(data []byte) ([]Package, error) {
	var lock struct {
		Package []struct {
			Name    string `toml:"name"`
			Version string `toml:"version"`
			Source  struct {
				Registry  string `toml:"registry"`
				Virtual   string `toml:"virtual"`
				Editable  string `toml:"editable"`
				Directory string `toml:"directory"`
				Git       string `toml:"git"`
				URL       string `toml:"url"`
				Path      string `toml:"path"`
			} `toml:"source"`
		} `toml:"package"`
	}
	if err := toml.Unmarshal(data, &lock); err != nil {
		return nil, err
	}

	var out []Package
	for _, entry := range lock.Package {
		if entry.Source.Virtual != "" || entry.Source.Editable != "" || entry.Source.Directory != "" || entry.Source.Path != "" {
			continue
		}
		name := normalizeLockPyPIName(entry.Name)
		ver := strings.TrimSpace(entry.Version)
		if name == "" {
			continue
		}
		pkg := Package{Ecosystem: EcosystemPyPI, Name: name, Version: ver, Spec: "==" + ver}
		if entry.Source.Git != "" || entry.Source.URL != "" {
			pkg.Problem = problemNotRegistry
		}
		out = append(out, pkg)
	}
	return out, nil
}

func parsePoetryLock(data []byte) ([]Package, error) {
	var lock struct {
		Package []struct {
			Name    string `toml:"name"`
			Version string `toml:"version"`
			Source  struct {
				Type string `toml:"type"`
				URL  string `toml:"url"`
			} `toml:"source"`
		} `toml:"package"`
	}
	if err := toml.Unmarshal(data, &lock); err != nil {
		return nil, err
	}

	var out []Package
	for _, entry := range lock.Package {
		srcType := strings.ToLower(strings.TrimSpace(entry.Source.Type))
		if srcType == "directory" || srcType == "file" {
			continue
		}
		name := normalizeLockPyPIName(entry.Name)
		ver := strings.TrimSpace(entry.Version)
		if name == "" || ver == "" {
			continue
		}
		pkg := Package{Ecosystem: EcosystemPyPI, Name: name, Version: ver, Spec: "==" + ver}
		if srcType == "git" || srcType == "url" {
			pkg.Problem = problemNotRegistry
		}
		out = append(out, pkg)
	}
	return out, nil
}

func parseGoMod(data []byte) ([]Package, error) {
	file, err := modfile.Parse("go.mod", data, nil)
	if err != nil {
		return nil, err
	}
	var out []Package
	for _, req := range file.Require {
		if req.Mod.Path == "" || req.Mod.Version == "" {
			continue
		}
		out = append(out, Package{
			Ecosystem: EcosystemGo,
			Name:      req.Mod.Path,
			Version:   req.Mod.Version,
			Spec:      req.Mod.Version,
		})
	}
	for _, repl := range file.Replace {
		if repl.New.Version == "" || repl.New.Path == "" {
			continue
		}
		out = append(out, Package{
			Ecosystem: EcosystemGo,
			Name:      repl.New.Path,
			Version:   repl.New.Version,
			Spec:      repl.New.Version,
		})
	}
	return out, nil
}

func parseCargoLock(data []byte) ([]Package, error) {
	var lock struct {
		Package []struct {
			Name    string `toml:"name"`
			Version string `toml:"version"`
			Source  string `toml:"source"`
		} `toml:"package"`
	}
	if err := toml.Unmarshal(data, &lock); err != nil {
		return nil, err
	}

	var out []Package
	for _, entry := range lock.Package {
		if strings.TrimSpace(entry.Source) == "" {
			// Local workspace crate without an external registry/git source.
			continue
		}
		name := strings.TrimSpace(entry.Name)
		ver := strings.TrimSpace(entry.Version)
		if name == "" || ver == "" {
			continue
		}
		pkg := Package{Ecosystem: EcosystemCargo, Name: name, Version: ver, Spec: ver}
		if strings.HasPrefix(entry.Source, "git+") {
			pkg.Problem = problemNotRegistry
		}
		out = append(out, pkg)
	}
	return out, nil
}

func parseGemfileLock(data []byte) ([]Package, error) {
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	section := ""
	inSpecs := false
	var out []Package

	for _, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			inSpecs = false
			continue
		}
		if !strings.HasPrefix(raw, " ") && !strings.HasPrefix(raw, "\t") {
			section = trimmed
			inSpecs = false
			continue
		}
		if section != "GEM" {
			continue
		}
		if raw == "  specs:" {
			inSpecs = true
			continue
		}
		if !inSpecs || strings.HasPrefix(raw, "      ") {
			continue
		}
		m := lockfileGemSpecRe.FindStringSubmatch(raw)
		if m == nil {
			continue
		}
		name, rawVer := m[1], m[2]
		ver := stripGemPlatform(rawVer)
		out = append(out, Package{Ecosystem: EcosystemGem, Name: name, Version: ver, Spec: ver})
	}
	return out, nil
}

func stripGemPlatform(rawVer string) string {
	dash := strings.IndexByte(rawVer, '-')
	if dash <= 0 {
		return rawVer
	}
	base := rawVer[:dash]
	suffix := strings.ToLower(rawVer[dash+1:])
	if !lockfileGemVerRe.MatchString(base) {
		return rawVer
	}
	for _, plat := range []string{"darwin", "linux", "mingw", "mswin", "java", "x86", "arm64", "aarch64", "universal"} {
		if strings.Contains(suffix, plat) {
			return base
		}
	}
	return rawVer
}
