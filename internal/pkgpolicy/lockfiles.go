package pkgpolicy

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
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
	if err := decodeNPMJSON(data, &doc); err != nil {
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
		if entry.Resolution.Type == "directory" {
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
		if _, exact := exactVersion(EcosystemNPM, s[slashOrAt+1:idx]); exact {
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
	entries, err := yarnEntries(text)
	if err != nil {
		return nil, err
	}
	resolutions := map[string]bool{}
	for _, e := range entries {
		resolutions[e.resolution] = true
	}
	var out []Package
	for _, e := range entries {
		if p, ok := e.pin(resolutions); ok {
			out = append(out, p)
		}
	}
	return out, nil
}

func yarnBerry(text string) bool {
	return strings.Contains(text, "\n__metadata:") || strings.HasPrefix(strings.TrimSpace(text), "__metadata:")
}

var yarnProtocol = regexp.MustCompile(`^[a-z+]+:`)

// yarnResolution reads a pattern of the resolutions field, such as **/name or parent/@scope/name. parent is empty for a
// pattern of every package. conditional is set when the pattern applies to only some versions of name.
func yarnResolution(pattern string) (parent, name string, conditional bool) {
	parts := strings.Split(pattern, "/")
	last := len(parts) - 1
	name = parts[last]
	if last > 0 && strings.HasPrefix(parts[last-1], "@") {
		last--
		name = parts[last] + "/" + name
	}
	parent = strings.TrimPrefix(strings.Join(parts[:last], "/"), "**/")
	name, version := splitDescriptor(name)
	return strings.TrimPrefix(parent, "**"), name, version != ""
}

// yarnEntry is one entry of yarn.lock.
type yarnEntry struct {
	// descriptors are the name@range forms that the entry answers.
	descriptors []string
	version     string
	// resolution is the name@protocol:reference form of a Berry entry.
	resolution string
	// resolved is the download address of a classic entry.
	resolved     string
	dependencies map[string]string
}

// splitDescriptor splits name@range. The range can hold another @.
func splitDescriptor(s string) (name, spec string) {
	at := strings.IndexByte(strings.TrimPrefix(s, "@"), '@')
	if at < 0 {
		return s, ""
	}
	at += len(s) - len(strings.TrimPrefix(s, "@"))
	return s[:at], s[at+1:]
}

// answers reports whether the manager installs the package of the entry for a descriptor of its key. Yarn 1 ignores an
// entry without a download address.
func (e yarnEntry) answers(d npmEdge) bool {
	if e.resolution == "" {
		first, spec := splitDescriptor(e.descriptors[0])
		_, registry := npmDependency(d.name, d.spec)
		return !registry || e.resolved != "" && d.want() == npmEdge{first, spec}.want()
	}
	name, reference := splitDescriptor(e.resolution)
	protocol, _, _ := strings.Cut(reference, ":")
	switch protocol {
	case "workspace", "portal", "link", "file":
		return strings.HasPrefix(d.spec, protocol+":")
	case "patch":
		return name == d.name
	}
	return name == d.want()
}

// pin returns the package of the entry. ok is false for a local package, and for a patch of a package that another
// entry of the resolutions pins.
func (e yarnEntry) pin(resolutions map[string]bool) (p Package, ok bool) {
	if e.resolution == "" {
		name, spec := splitDescriptor(e.descriptors[0])
		if e.resolved == "" && (strings.HasPrefix(spec, "file:") || strings.HasPrefix(spec, "link:") || localPath(spec)) {
			return Package{}, false
		}
		if alias, ok := strings.CutPrefix(spec, "npm:"); ok {
			name, _ = splitDescriptor(alias)
		}
		resolved, _, _ := strings.Cut(e.resolved, "#")
		return npmSource(npmPin(name, e.version), resolved), true
	}

	name, reference := splitDescriptor(e.resolution)
	protocol, rest, _ := strings.Cut(reference, ":")
	switch protocol {
	case "workspace", "portal", "link", "file":
		return Package{}, false
	case "patch":
		source, _, _ := strings.Cut(rest, "#")
		if source, err := url.PathUnescape(source); err == nil && resolutions[source] {
			return Package{}, false
		}
	case "npm":
		version, binding, _ := strings.Cut(rest, "::")
		values, err := url.ParseQuery(binding)
		if err == nil {
			if target, pin := splitAt(version); pin != "" {
				name, version = target, pin
			}
			return npmSource(npmPin(name, version), values.Get("__archiveUrl")), true
		}
	}
	return Package{Ecosystem: EcosystemNPM, Name: name, Problem: problemNotRegistry}, true
}

func yarnEntries(text string) ([]yarnEntry, error) {
	if yarnBerry(text) {
		return yarnBerryEntries(text)
	}
	return yarnClassicEntries(text)
}

func yarnBerryEntries(text string) ([]yarnEntry, error) {
	var raw map[string]yaml.Node
	if err := yaml.Unmarshal([]byte(text), &raw); err != nil {
		return nil, err
	}
	var out []yarnEntry
	for _, key := range slices.Sorted(maps.Keys(raw)) {
		if key == "__metadata" {
			continue
		}
		var entry struct {
			Resolution   string
			Dependencies map[string]string
		}
		node := raw[key]
		if err := node.Decode(&entry); err != nil {
			return nil, err
		}
		if entry.Resolution == "" {
			return nil, errManifest
		}
		out = append(out, yarnEntry{descriptors: strings.Split(key, ", "), resolution: entry.Resolution, dependencies: entry.Dependencies})
	}
	return out, nil
}

// yarnWord matches a name or a value in the form in which Yarn 1 writes it.
const yarnWord = `(?:"(?:[^"\\\x00-\x1f]|\\.)*"|[a-zA-Z/.-][^\s:,"]*)`

var (
	yarnWords  = regexp.MustCompile(yarnWord)
	yarnKeys   = regexp.MustCompile(`^` + yarnWord + `(?:, ` + yarnWord + `)*:$`)
	yarnGroup  = regexp.MustCompile(`^  (?:dependencies|optionalDependencies):$`)
	yarnField  = regexp.MustCompile(`^  ` + yarnWord + ` ` + yarnWord + `$`)
	yarnMember = regexp.MustCompile(`^    ` + yarnWord + ` ` + yarnWord + `$`)
	// yarnFields are the fields of an entry that have a value.
	yarnFields = map[string]bool{"name": true, "version": true, "uid": true, "resolved": true, "integrity": true, "registry": true}
)

// yarnValues returns the names and values of a line of a Yarn 1 lockfile.
func yarnValues(line string) ([]string, error) {
	words := yarnWords.FindAllString(line, -1)
	for i, word := range words {
		switch {
		case word[0] == '"':
			if err := json.Unmarshal([]byte(word), &words[i]); err != nil {
				return nil, err
			}
		case strings.HasPrefix(word, "true") || strings.HasPrefix(word, "false"):
			return nil, errYarnLine
		}
	}
	return words, nil
}

// errYarnLine means that a line of a Yarn 1 lockfile is not one that Yarn writes.
var errYarnLine = errors.New("a line that Yarn does not write")

// yarnClassicEntries reads a Yarn 1 lockfile. The parser of Yarn accepts more than Yarn writes, such as a colon after the
// name of a field, and the last value of a field wins. So this one refuses each line that Yarn does not write, and a
// field that is there twice.
func yarnClassicEntries(text string) ([]yarnEntry, error) {
	var out []yarnEntry
	var fields map[string]bool
	group := false
	for i, line := range strings.Split(strings.TrimPrefix(text, "\ufeff"), "\n") {
		words, err := yarnValues(line)
		refused := fmt.Errorf("line %d: %w", i+1, errYarnLine)
		switch {
		case line == "" || line[0] == '#':
			fields, group = nil, false
		case err != nil:
			return nil, refused
		case yarnKeys.MatchString(line):
			out = append(out, yarnEntry{descriptors: words, dependencies: map[string]string{}})
			fields, group = map[string]bool{}, false
		case fields != nil && yarnGroup.MatchString(line) && !fields[words[0]]:
			fields[words[0]], group = true, true
		case fields != nil && yarnField.MatchString(line) && yarnFields[words[0]] && !fields[words[0]]:
			fields[words[0]], group = true, false
			switch e := &out[len(out)-1]; words[0] {
			case "version":
				e.version = words[1]
			case "resolved":
				e.resolved = words[1]
			}
		case group && yarnMember.MatchString(line):
			dependencies := out[len(out)-1].dependencies
			if spec, seen := dependencies[words[0]]; seen && spec != words[1] {
				return nil, refused
			}
			dependencies[words[0]] = words[1]
		default:
			return nil, refused
		}
	}
	return out, nil
}

func normalizeLockPyPIName(name string) string {
	return lockfilePyPISep.ReplaceAllString(strings.ToLower(strings.TrimSpace(name)), "-")
}

// parseUVLock reads uv.lock. A source with a registry is a registry package for uv, whatever other keys it has.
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
		if src := entry.Source; src.Registry == "" && (src.Virtual != "" || src.Editable != "" || src.Directory != "" || src.Path != "") {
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
		} else if entry.Source.Registry != "" && !strings.Contains(entry.Source.Registry, "://") {
			pkg.Problem = problemLocal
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
		srcType := entry.Source.Type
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
			out = append(out, Package{Ecosystem: EcosystemGem, Name: trimmed, Problem: problemUnparsed})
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
