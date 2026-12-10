package pkgpolicy

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// errManifest is returned when a manifest cannot be read after a change.
var errManifest = errors.New("the manifest cannot be read")

// manifestKind is a dependency manifest format.
type manifestKind int

const (
	notManifest manifestKind = iota
	manifestPackageJSON
	manifestRequirements
	manifestPyproject
	manifestPipfile
	manifestEnvironment
	manifestGoMod
	manifestCargo
	manifestGemfile
)

var requirementsName = regexp.MustCompile(`^requirements.*\.txt$`)

func kindOf(path string) manifestKind {
	base := strings.ToLower(filepath.Base(path))
	switch {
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
	case base == "go.mod":
		return manifestGoMod
	case base == "cargo.toml":
		return manifestCargo
	case base == "gemfile":
		return manifestGemfile
	}
	return notManifest
}

// IsManifest reports whether path is a dependency manifest that the check reads.
func IsManifest(path string) bool { return kindOf(path) != notManifest }

// ManifestChanges returns the dependencies that after adds or changes compared with before. A nil before is a new
// file. It returns an error when after cannot be read.
func ManifestChanges(path string, before, after []byte) ([]Package, error) {
	kind := kindOf(path)
	if kind == notManifest {
		return nil, nil
	}
	old, _ := manifestDeps(kind, before)
	cur, err := manifestDeps(kind, after)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", errManifest, filepath.Base(path), err)
	}
	seen := map[string]bool{}
	var out []Package
	for _, p := range cur {
		key := depKey(p)
		if seen[key] {
			continue
		}
		seen[key] = true
		if prev, ok := findDep(old, key); ok && prev.Spec == p.Spec && prev.Problem == p.Problem {
			continue
		}
		out = append(out, p)
	}
	sort.SliceStable(out, func(i, j int) bool { return depKey(out[i]) < depKey(out[j]) })
	return out, nil
}

func depKey(p Package) string {
	return string(p.Ecosystem) + "\x00" + strings.ToLower(p.Name)
}

func findDep(deps []Package, key string) (Package, bool) {
	for _, p := range deps {
		if depKey(p) == key {
			return p, true
		}
	}
	return Package{}, false
}

func manifestDeps(kind manifestKind, data []byte) ([]Package, error) {
	if len(data) == 0 {
		return nil, nil
	}
	switch kind {
	case manifestPackageJSON:
		return packageJSONDeps(data)
	case manifestRequirements:
		return requirementsDeps(string(data)), nil
	case manifestPyproject, manifestPipfile, manifestCargo:
		return tomlDeps(kind, string(data)), nil
	case manifestEnvironment:
		return environmentDeps(data)
	case manifestGoMod:
		return goModDeps(string(data)), nil
	case manifestGemfile:
		return gemfileDeps(string(data)), nil
	}
	return nil, nil
}

func packageJSONDeps(data []byte) ([]Package, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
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
			if strings.HasPrefix(spec, "file:") || strings.HasPrefix(spec, "link:") || strings.HasPrefix(spec, "workspace:") || localPath(spec) {
				continue
			}
			p := parseNPMArg(name + "@" + spec)
			if p.Problem != "" {
				p = Package{Ecosystem: EcosystemNPM, Name: name, Spec: spec, Problem: p.Problem}
			}
			out = append(out, p)
		}
	}
	return out, nil
}

func requirementsDeps(text string) []Package {
	var out []Package
	text = strings.ReplaceAll(text, "\\\n", " ")
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(stripComment(line))
		if line == "" || strings.HasPrefix(line, "-") || localPath(line) {
			continue
		}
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
	tomlSource = regexp.MustCompile(`\b(git|path|url|file)\s*=`)
	cargoTable = regexp.MustCompile(`^(?:target\..+\.)?(?:workspace\.)?(?:dev-|build-)?dependencies\.(.+)$`)
)

// tomlDeps reads the dependencies of pyproject.toml, Pipfile or Cargo.toml line by line. It reads the forms that
// these files use for dependencies; it is not a full TOML parser.
func tomlDeps(kind manifestKind, text string) []Package {
	var out []Package
	section, inArray := "", false
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(stripComment(raw))
		if line == "" {
			continue
		}
		if m := tomlHeader.FindStringSubmatch(line); m != nil && !inArray {
			section = strings.Trim(m[1], `"`)
			continue
		}

		arrays := kind == manifestPyproject && (section == "project" || section == "project.optional-dependencies" || section == "dependency-groups")
		if arrays {
			if !inArray {
				m := tomlKV.FindStringSubmatch(line)
				if m == nil || !strings.HasPrefix(strings.TrimSpace(m[2]), "[") || (section == "project" && m[1] != "dependencies") {
					continue
				}
				line, inArray = m[2], true
			}
			for _, s := range tomlString.FindAllStringSubmatch(line, -1) {
				out = append(out, parsePEP508Arg(s[1]+s[2]))
			}
			if strings.Contains(line, "]") {
				inArray = false
			}
			continue
		}

		eco, name, ok := tomlKVSection(kind, section)
		if !ok {
			continue
		}
		if name != "" {
			if m := tomlKV.FindStringSubmatch(line); m != nil && m[1] == "version" {
				out = append(out, Package{Ecosystem: eco, Name: name, Spec: unquote(m[2])})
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
	case manifestPyproject:
		if section == "tool.poetry.dependencies" || section == "tool.poetry.dev-dependencies" ||
			(strings.HasPrefix(section, "tool.poetry.group.") && strings.HasSuffix(section, ".dependencies")) {
			return EcosystemPyPI, "", true
		}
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
	default:
		p.Spec = unquote(value)
	}
	if p.Spec == "*" {
		p.Spec = ""
	}
	if v, ok := exactVersion(eco, p.Spec); ok {
		p.Version = v
	}
	if eco == EcosystemPyPI && p.Spec != "" && p.Spec[0] >= '0' && p.Spec[0] <= '9' {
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

func goModDeps(text string) []Package {
	var out []Package
	inBlock := false
	for _, raw := range strings.Split(text, "\n") {
		line, _, _ := strings.Cut(raw, "//")
		fields := strings.Fields(line)
		switch {
		case len(fields) == 0:
			continue
		case fields[0] == "require" && len(fields) >= 2 && fields[1] == "(":
			inBlock = true
			continue
		case inBlock && fields[0] == ")":
			inBlock = false
			continue
		case fields[0] == "require" && len(fields) >= 3:
			fields = fields[1:]
		case !inBlock:
			continue
		}
		if len(fields) >= 2 {
			out = append(out, Package{Ecosystem: EcosystemGo, Name: fields[0], Spec: fields[1], Version: fields[1]})
		}
	}
	return out
}

var gemLine = regexp.MustCompile(`^\s*gem\s+["']([^"']+)["'](?:\s*,\s*["']([^"']+)["'])?`)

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
