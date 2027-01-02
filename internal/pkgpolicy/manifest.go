package pkgpolicy

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"golang.org/x/mod/modfile"
	"gopkg.in/yaml.v3"
)

// errManifest is returned when a manifest cannot be read after a change.
var (
	errManifest       = errors.New("the manifest cannot be read")
	errManifestObject = errors.New("expected a JSON object")
)

// manifestKind is a dependency manifest format.
type manifestKind int

const (
	notManifest manifestKind = iota
	manifestPackageJSON
	manifestNPMLock
	manifestRequirements
	manifestPyproject
	manifestPipfile
	manifestEnvironment
	manifestPixi
	manifestGoMod
	manifestCargo
	manifestGemfile
	manifestBrewfile
)

var requirementsName = regexp.MustCompile(`^requirements.*\.txt$`)

func kindOf(path string) manifestKind {
	base := strings.ToLower(filepath.Base(path))
	switch {
	case base == "package-lock.json" || base == "npm-shrinkwrap.json":
		return manifestNPMLock
	case base == "package.json":
		return manifestPackageJSON
	case requirementsName.MatchString(base):
		return manifestRequirements
	case base == "pyproject.toml":
		return manifestPyproject
	case base == "pipfile":
		return manifestPipfile
	case base == "environment.yml" || base == "environment.yaml":
		return manifestEnvironment
	case base == "pixi.toml":
		return manifestPixi
	case base == "go.mod":
		return manifestGoMod
	case base == "cargo.toml":
		return manifestCargo
	case base == "gemfile":
		return manifestGemfile
	case base == "brewfile" || strings.HasPrefix(base, "brewfile."):
		return manifestBrewfile
	}
	return notManifest
}

// IsManifest reports whether path is a dependency manifest that the check reads.
func IsManifest(path string) bool { return kindOf(path) != notManifest || IsLockfile(path) }

// IsPackageConfig reports whether path is a package manager configuration file that can name a registry, index or
// channel, such as .npmrc, pip.conf or .condarc.
func IsPackageConfig(path string) bool {
	_, ok := configEcosystem(path)
	return ok
}

// packageConfigs maps the name of a package manager configuration file to its ecosystem.
var packageConfigs = map[string]Ecosystem{".npmrc": EcosystemNPM, ".yarnrc": EcosystemNPM, ".yarnrc.yml": EcosystemNPM,
	".yarnrc.yaml": EcosystemNPM, ".pnpmrc": EcosystemNPM, "bunfig.toml": EcosystemNPM, "pip.conf": EcosystemPyPI,
	"pip.ini": EcosystemPyPI, "uv.toml": EcosystemPyPI, "poetry.toml": EcosystemPyPI, ".condarc": EcosystemConda,
	"condarc": EcosystemConda, ".mambarc": EcosystemConda, ".gemrc": EcosystemGem}

func configEcosystem(path string) (Ecosystem, bool) {
	base := strings.ToLower(filepath.Base(path))
	if eco, ok := packageConfigs[base]; ok {
		return eco, true
	}
	switch parent := strings.ToLower(filepath.Base(filepath.Dir(path))); {
	case parent == ".cargo" && (base == "config" || base == "config.toml"):
		return EcosystemCargo, true
	case parent == ".bundle" && base == "config":
		return EcosystemGem, true
	}
	return "", false
}

// configSourceWords are the words of a configuration line that names a registry, index or channel.
var configSourceWords = []string{"registry", "index", "channel", "source", "mirror", "find-links", "url", "://"}

// configSourceChanged reports whether a change to a package manager configuration file of the ecosystem eco adds,
// removes or changes a line that names a registry, index or channel that is not the public one, or a list item, such
// as a channel of .condarc.
func configSourceChanged(eco Ecosystem, before, after []byte) bool {
	count := map[string]int{}
	for _, line := range strings.Split(string(before), "\n") {
		count[strings.TrimSpace(line)]++
	}
	for _, line := range strings.Split(string(after), "\n") {
		count[strings.TrimSpace(line)]--
	}
	for line, n := range count {
		if n != 0 && configSourceLine(eco, line) {
			return true
		}
	}
	return false
}

// configSourceLine reports whether a line of a package manager configuration file names a registry, index or channel
// that is not the public one. Comments, the credentials of a registry (//host/:_authToken=...) and YAML keys with no
// value, such as channels:, and table headers, such as [[index]], name none: the lines under them do.
func configSourceLine(eco Ecosystem, line string) bool {
	switch {
	case line == "", strings.HasPrefix(line, "#"), strings.HasPrefix(line, ";"), strings.HasPrefix(line, "//"),
		strings.HasSuffix(line, ":"), strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]"):
		return false
	}
	if item, ok := strings.CutPrefix(line, "-"); ok {
		return !defaultSource(eco, strings.Trim(item, "\"' ")) && namesOtherSource(eco, line)
	}
	lower := strings.ToLower(line)
	for _, w := range configSourceWords {
		if strings.Contains(lower, w) {
			return namesOtherSource(eco, line)
		}
	}
	return false
}

// sourceURL matches a URL in a line of a configuration file or a manifest.
var sourceURL = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s"',\]}]+`)

// namesOtherSource reports whether a line that can name a registry, index or channel names one that is not the
// public one of eco. A line whose URLs are all public ones names none, and so do the name and verify_ssl keys of a
// source table. The PyTorch index is public for PyPI, as for pip --index-url.
func namesOtherSource(eco Ecosystem, line string) bool {
	if urls := sourceURL.FindAllString(line, -1); len(urls) > 0 {
		for _, u := range urls {
			if !defaultSource(eco, u) && (eco != EcosystemPyPI || !pytorchURL(u)) {
				return true
			}
		}
		return false
	}
	key, _, _ := strings.Cut(line, "=")
	switch strings.TrimSpace(key) {
	case "name", "verify_ssl":
		return false
	}
	return true
}

// pytorchURL reports whether a URL is on the PyTorch package index.
func pytorchURL(u string) bool {
	parsed, err := url.Parse(u)
	return err == nil && strings.EqualFold(parsed.Hostname(), "download.pytorch.org")
}

// sourceName returns the name of the package that stands for the registry, index or channel of a file.
func sourceName(path string) string {
	return "(the registry, index or channel of " + filepath.Base(path) + ")"
}

// ManifestChanges returns the dependencies that after adds or changes compared with before. A nil before is a new
// file. It returns an error when after cannot be read. A change to the registry, index or channel of a manifest or
// of a package manager configuration file gives a package that cannot be verified.
func ManifestChanges(path string, before, after []byte) ([]Package, error) {
	if eco, ok := configEcosystem(path); ok {
		if !configSourceChanged(eco, before, after) {
			return nil, nil
		}
		return []Package{{Ecosystem: eco, Name: sourceName(path), Problem: problemSourceChanged}}, nil
	}
	kind := kindOf(path)
	if kind == notManifest {
		if !IsLockfile(path) {
			return nil, nil
		}
		if len(after) > maxLockfileBytes || len(before) > maxLockfileBytes {
			return nil, fmt.Errorf("%w: %s exceeds the lockfile size limit", errManifest, filepath.Base(path))
		}

		cur, err := ParseLockfile(path, after)
		if err != nil {
			return nil, fmt.Errorf("%w: %s", errManifest, filepath.Base(path))
		}
		old, _ := ParseLockfile(path, before)
		return changedDependencies(old, cur), nil
	}
	old, _ := manifestDeps(kind, before)
	cur, err := manifestDeps(kind, after)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", errManifest, filepath.Base(path), err)
	}
	out := changedDependencies(old, cur)
	if eco := manifestEcosystem[kind]; !slices.Equal(manifestSources(kind, eco, before), manifestSources(kind, eco, after)) {
		out = append(out, Package{Ecosystem: eco, Name: sourceName(path), Problem: problemSourceChanged})
	}
	return out, nil
}

func changedDependencies(old, cur []Package) []Package {
	keyOf := func(p Package) string {
		return depKey(p) + "\x00" + p.Spec + "\x00" + p.Problem + "\x00" + p.gatewayHost
	}
	seen := map[string]bool{}
	for _, p := range old {
		seen[keyOf(p)] = true
	}
	var out []Package
	for _, p := range cur {
		key := keyOf(p)
		if !seen[key] {
			seen[key] = true
			out = append(out, p)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return keyOf(out[i]) < keyOf(out[j]) })
	return out
}

// manifestEcosystem is the ecosystem of the registry, index or channel of a manifest.
var manifestEcosystem = map[manifestKind]Ecosystem{manifestNPMLock: EcosystemNPM, manifestPackageJSON: EcosystemNPM, manifestRequirements: EcosystemPyPI,
	manifestPyproject: EcosystemPyPI, manifestPipfile: EcosystemPyPI, manifestEnvironment: EcosystemConda, manifestPixi: EcosystemConda,
	manifestGoMod: EcosystemGo, manifestCargo: EcosystemCargo, manifestGemfile: EcosystemGem, manifestBrewfile: EcosystemBrew}

// tomlSourceTables are the TOML tables of a manifest that name a registry, index or channel.
var tomlSourceTables = []string{"tool.uv.index", "tool.uv.sources", "tool.poetry.source", "tool.pdm.source", "source",
	"registries", "patch"}

// manifestSources returns the sorted lines of a manifest that name a registry, index or channel that is not the
// public one of eco: the index, source and channel tables of pyproject.toml, Pipfile and Cargo.toml, the keys of
// [tool.uv] and [tool.pdm] that name an index, the index lines of a requirements file, the channels of environment.yml
// and the source lines of a Gemfile.
func manifestSources(kind manifestKind, eco Ecosystem, data []byte) []string {
	var out []string
	add := func(prefix, line string) {
		if namesOtherSource(eco, line) {
			out = append(out, prefix+line)
		}
	}
	switch kind {
	case manifestPyproject, manifestPipfile, manifestCargo:
		section := ""
		for _, raw := range strings.Split(string(data), "\n") {
			line := strings.TrimSpace(stripComment(raw))
			if m := tomlHeader.FindStringSubmatch(line); m != nil {
				section = strings.Trim(m[1], `"`)
				continue
			}
			if line == "" {
				continue
			}
			for _, t := range tomlSourceTables {
				if section == t || strings.HasPrefix(section, t+".") {
					add(section+": ", line)
				}
			}
			if (section == "tool.uv" || section == "tool.pdm" || strings.HasPrefix(section, "tool.pdm.")) &&
				(strings.Contains(line, "index") || strings.Contains(line, "find-links") || strings.Contains(line, "://")) {
				add(section+": ", line)
			}
		}
	case manifestRequirements:
		for _, raw := range strings.Split(string(data), "\n") {
			line := strings.TrimSpace(stripComment(raw))
			for _, flag := range []string{"-i", "--index-url", "--extra-index-url", "-f", "--find-links"} {
				if line == flag || strings.HasPrefix(line, flag+" ") || strings.HasPrefix(line, flag+"=") {
					add("", line)
				}
			}
		}
	case manifestEnvironment:
		var doc struct {
			Channels []string `yaml:"channels"`
		}
		_ = yaml.Unmarshal(data, &doc)
		for _, c := range doc.Channels {
			if !defaultSource(eco, c) {
				out = append(out, c)
			}
		}
	case manifestGemfile:
		for _, raw := range strings.Split(string(data), "\n") {
			if line := strings.TrimSpace(raw); strings.HasPrefix(line, "source ") || strings.HasPrefix(line, "source(") {
				add("", line)
			}
		}
	}
	sort.Strings(out)
	return out
}

func depKey(p Package) string {
	if p.Ecosystem == EcosystemGo {
		return string(p.Ecosystem) + "\x00" + p.Name
	}
	return string(p.Ecosystem) + "\x00" + strings.ToLower(p.Name)
}

func manifestDeps(kind manifestKind, data []byte) ([]Package, error) {
	if data == nil {
		return nil, nil
	}
	switch kind {
	case manifestNPMLock:
		return npmLockDeps(data)
	case manifestPackageJSON:
		return packageJSONDeps(data)
	case manifestRequirements:
		return requirementsDeps(string(data)), nil
	case manifestPyproject:
		return pyprojectDeps(data)
	case manifestPipfile, manifestCargo:
		return tomlDeps(kind, string(data)), nil
	case manifestEnvironment:
		return environmentDeps(data)
	case manifestPixi:
		return pixiDeps(data)
	case manifestGoMod:
		return goModDeps(data)
	case manifestGemfile:
		return gemfileDeps(string(data)), nil
	case manifestBrewfile:
		return brewfileDeps(string(data)), nil
	}
	return nil, nil
}

func packageJSONDeps(data []byte) ([]Package, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if doc == nil {
		return nil, errManifestObject
	}
	var out []Package
	for _, field := range []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"} {
		raw, ok := doc[field]
		if !ok {
			continue
		}
		var deps map[string]string
		if err := json.Unmarshal(raw, &deps); err != nil {
			return nil, fmt.Errorf("%s: %w", field, err)
		}
		for name, spec := range deps {
			if p, ok := npmDependency(name, spec); ok {
				out = append(out, p)
			}
		}
	}
	return out, nil
}

// npmDependency returns the package of a dependency of package.json. ok is false for a local folder or file.
func npmDependency(name, spec string) (p Package, ok bool) {
	if strings.HasPrefix(spec, "file:") || strings.HasPrefix(spec, "link:") || strings.HasPrefix(spec, "workspace:") || localPath(spec) {
		return Package{}, false
	}
	p = parseNPMArg(name + "@" + spec)
	if p.Problem != "" {
		p = Package{Ecosystem: EcosystemNPM, Name: name, Spec: spec, Problem: p.Problem}
	}
	return p, true
}

func requirementsDeps(text string) []Package {
	var out []Package
	text = strings.ReplaceAll(text, "\\\n", " ")
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(stripComment(line))
		if strings.HasPrefix(line, "-r") || strings.HasPrefix(line, "--requirement") || strings.HasPrefix(line, "-e") || strings.HasPrefix(line, "--editable") || localPath(line) {
			out = append(out, Package{Ecosystem: EcosystemPyPI, Name: manifestName, Problem: problemLocal})
			continue
		}
		if line == "" || strings.HasPrefix(line, "-") {
			continue
		}
		line, _, _ = strings.Cut(line, " --")
		out = append(out, parsePEP508Arg(line))
	}
	return out
}

// stripComment removes a # comment that is not inside quotes.
func stripComment(line string) string {
	var quote byte
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote != 0 && c == quote:
			quote = 0
		case quote == 0 && (c == '"' || c == '\''):
			quote = c
		case quote == 0 && c == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t'):
			return line[:i]
		}
	}
	return line
}

var (
	tomlHeader = regexp.MustCompile(`^\[\[?\s*([^\]]+?)\s*\]\]?$`)
	tomlKV     = regexp.MustCompile(`^"?([A-Za-z0-9_.\-]+)"?\s*=\s*(.+)$`)
	tomlString = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"|'([^']*)'`)
	tomlVer    = regexp.MustCompile(`\bversion\s*=\s*["']([^"']*)["']`)
	cargoName  = regexp.MustCompile(`\bpackage\s*=\s*["']([^"']*)["']`)
	tomlSource = regexp.MustCompile(`\b(git|path|url|file)\s*=`)
	cargoTable = regexp.MustCompile(`^(?:target\..+\.)?(?:workspace\.)?(?:dev-|build-)?dependencies\.(.+)$`)
)

func pyprojectDeps(data []byte) ([]Package, error) {
	type poetryDependencies struct {
		Dependencies map[string]any
	}
	var doc struct {
		Project struct {
			Dependencies         []string
			OptionalDependencies map[string][]string `toml:"optional-dependencies"`
		}
		DependencyGroups map[string][]any `toml:"dependency-groups"`
		Tool             struct {
			Poetry struct {
				Dependencies    map[string]any
				DevDependencies map[string]any `toml:"dev-dependencies"`
				Group           map[string]poetryDependencies
			}
		}
	}
	if err := toml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}

	var out []Package
	addRequirements := func(requirements []string) {
		for _, requirement := range requirements {
			out = append(out, parsePEP508Arg(requirement))
		}
	}
	addRequirements(doc.Project.Dependencies)
	for _, group := range slices.Sorted(maps.Keys(doc.Project.OptionalDependencies)) {
		addRequirements(doc.Project.OptionalDependencies[group])
	}
	for _, group := range slices.Sorted(maps.Keys(doc.DependencyGroups)) {
		for _, item := range doc.DependencyGroups[group] {
			if requirement, ok := item.(string); ok {
				out = append(out, parsePEP508Arg(requirement))
			}
		}
	}

	addPoetry := func(deps map[string]any) {
		for _, name := range slices.Sorted(maps.Keys(deps)) {
			if strings.EqualFold(name, "python") {
				continue
			}
			var spec string
			switch dep := deps[name].(type) {
			case string:
				spec = dep
			case map[string]any:
				if slices.ContainsFunc([]string{"git", "path", "url", "file", "source"}, func(key string) bool {
					_, ok := dep[key]
					return ok
				}) {
					out = append(out, Package{Ecosystem: EcosystemPyPI, Name: name, Problem: problemNotRegistry})
					continue
				}
				spec, _ = dep["version"].(string)
			default:
				out = append(out, Package{Ecosystem: EcosystemPyPI, Name: name, Problem: "unsupported Poetry dependency specification"})
				continue
			}
			out = append(out, tomlVersion(Package{Ecosystem: EcosystemPyPI, Name: name, Spec: spec}))
		}
	}
	poetry := doc.Tool.Poetry
	addPoetry(poetry.Dependencies)
	addPoetry(poetry.DevDependencies)
	for _, group := range slices.Sorted(maps.Keys(poetry.Group)) {
		addPoetry(poetry.Group[group].Dependencies)
	}
	return out, nil
}

func tomlDeps(kind manifestKind, text string) []Package {
	var out []Package
	section := ""
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(stripComment(raw))
		if line == "" {
			continue
		}
		if m := tomlHeader.FindStringSubmatch(line); m != nil {
			section = strings.Trim(m[1], `"`)
			continue
		}

		eco, name, ok := tomlKVSection(kind, section)
		if !ok {
			continue
		}
		if name != "" {
			if m := tomlKV.FindStringSubmatch(line); m != nil && m[1] == "version" {
				out = append(out, tomlVersion(Package{Ecosystem: eco, Name: name, Spec: unquote(m[2])}))
			}
			continue
		}
		m := tomlKV.FindStringSubmatch(line)
		if m == nil || strings.EqualFold(m[1], "python") {
			continue
		}
		out = append(out, tomlDep(eco, m[1], strings.TrimSpace(m[2])))
	}
	return out
}

// tomlKVSection returns the ecosystem of a section that lists dependencies as name = spec. name is set for a Cargo
// table of one dependency, such as [dependencies.serde].
func tomlKVSection(kind manifestKind, section string) (eco Ecosystem, name string, ok bool) {
	switch kind {
	case manifestPipfile:
		if section == "packages" || section == "dev-packages" {
			return EcosystemPyPI, "", true
		}
	case manifestCargo:
		if m := cargoTable.FindStringSubmatch(section); m != nil {
			return EcosystemCargo, m[1], true
		}
		if strings.HasSuffix(section, "dependencies") {
			return EcosystemCargo, "", true
		}
	}
	return "", "", false
}

func tomlDep(eco Ecosystem, name, value string) Package {
	p := Package{Ecosystem: eco, Name: name}
	switch {
	case strings.HasPrefix(value, "{"):
		if tomlSource.MatchString(value) {
			p.Problem = problemNotRegistry
			return p
		}
		if m := tomlVer.FindStringSubmatch(value); m != nil {
			p.Spec = m[1]
		}
		if m := cargoName.FindStringSubmatch(value); eco == EcosystemCargo && m != nil {
			p.Name = m[1]
		}
	default:
		p.Spec = unquote(value)
	}
	return tomlVersion(p)
}

func tomlVersion(p Package) Package {
	if p.Spec == "*" {
		p.Spec = ""
	}
	if p.Ecosystem == EcosystemCargo && !strings.HasPrefix(p.Spec, "=") {
		return p
	}
	if v, ok := exactVersion(p.Ecosystem, p.Spec); ok {
		p.Version = v
	}
	if p.Ecosystem == EcosystemPyPI && p.Spec != "" && p.Spec[0] >= '0' && p.Spec[0] <= '9' {
		p.Version = p.Spec
	}
	return p
}

func unquote(s string) string {
	s = strings.TrimSpace(s)
	if m := tomlString.FindStringSubmatch(s); m != nil {
		return m[1] + m[2]
	}
	return s
}

func environmentDeps(data []byte) ([]Package, error) {
	var doc struct {
		Dependencies []any `yaml:"dependencies"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	var out []Package
	for _, d := range doc.Dependencies {
		switch v := d.(type) {
		case string:
			p := parseCondaArg(strings.TrimSpace(v))
			if p.Name == "python" || p.Name == "pip" {
				continue
			}
			out = append(out, p)
		case map[string]any:
			pip, _ := v["pip"].([]any)
			for _, item := range pip {
				if s, ok := item.(string); ok && !strings.HasPrefix(s, "-") && !localPath(s) {
					out = append(out, parsePEP508Arg(s))
				}
			}
		}
	}
	return out, nil
}

func goModDeps(data []byte) ([]Package, error) {
	file, err := modfile.Parse("go.mod", data, nil)
	if err != nil {
		return nil, errManifest
	}
	var out []Package
	for _, req := range file.Require {
		out = append(out, Package{Ecosystem: EcosystemGo, Name: req.Mod.Path, Spec: req.Mod.Version, Version: req.Mod.Version})
	}
	for _, repl := range file.Replace {
		p := Package{Ecosystem: EcosystemGo, Name: repl.New.Path, Spec: repl.New.Version, Version: repl.New.Version}
		if repl.New.Version == "" {
			p.Name, p.Problem = manifestName, problemLocal
		}
		out = append(out, p)
	}
	return out, nil
}

var (
	gemLine      = regexp.MustCompile(`^\s*gem\s+["']([^"']+)["'](?:\s*,\s*["']([^"']+)["'])?`)
	brewfileLine = regexp.MustCompile(`^\s*(brew|cask|tap)\s+["']([^"']+)["']`)
)

func gemfileDeps(text string) []Package {
	var out []Package
	for _, line := range strings.Split(text, "\n") {
		if m := gemLine.FindStringSubmatch(line); m != nil {
			p := Package{Ecosystem: EcosystemGem, Name: m[1], Spec: m[2]}
			p.Version, _ = exactVersion(EcosystemGem, m[2])
			out = append(out, p)
		}
	}
	return out
}

func brewfileDeps(text string) []Package {
	var out []Package
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		m := brewfileLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		kind, name := m[1], strings.TrimSpace(m[2])
		if name == "" {
			continue
		}
		switch kind {
		case "brew", "cask":
			out = append(out, parseBrewArg(name))
		case "tap":
			lower := strings.ToLower(name)
			if lower != "homebrew/core" && lower != "homebrew/cask" && lower != "homebrew/bundle" && lower != "homebrew/services" {
				out = append(out, Package{Ecosystem: EcosystemBrew, Name: name, Problem: problemOtherSource})
			}
		}
	}
	return out
}

func pixiDeps(data []byte) ([]Package, error) {
	var doc struct {
		Workspace    struct{ Channels []string }
		Project      struct{ Channels []string }
		Dependencies map[string]any
		PyPI         map[string]any `toml:"pypi-dependencies"`
		Features     map[string]any `toml:"feature"`
		Targets      map[string]any `toml:"target"`
	}
	if err := toml.Unmarshal(data, &doc); err != nil {
		return nil, errManifest
	}
	var out []Package
	for _, channel := range append(doc.Workspace.Channels, doc.Project.Channels...) {
		if channel != "conda-forge" && channel != "bioconda" {
			out = append(out, Package{Ecosystem: EcosystemConda, Name: manifestName, Problem: problemOtherSource})
		}
	}
	if len(doc.Features)+len(doc.Targets) > 0 {
		out = append(out, Package{Ecosystem: EcosystemConda, Name: manifestName, Problem: problemUnparsed})
	}
	for name, raw := range doc.Dependencies {
		if spec, ok := raw.(string); ok {
			p := Package{Ecosystem: EcosystemConda, Name: name, Spec: spec}
			p.Version, _ = exactVersion(p.Ecosystem, spec)
			out = append(out, p)
		} else {
			out = append(out, Package{Ecosystem: EcosystemConda, Name: name, Problem: problemUnparsed})
		}
	}
	for name, raw := range doc.PyPI {
		if spec, ok := raw.(string); ok {
			out = append(out, parsePEP508Arg(name+spec))
		} else {
			out = append(out, Package{Ecosystem: EcosystemPyPI, Name: name, Problem: problemUnparsed})
		}
	}
	return out, nil
}
