package pkgpolicy

import (
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/managed"
)

const maxInstallBytes = 4 << 20

const problemInputs = "the install inputs are missing, unsupported or too large to check"

// InstallPackages includes dependencies from install inputs under the working directory.
func InstallPackages(command, dir string, powerShell bool) ([]Package, bool) {
	s := scan{dir: dir, readInputs: true, root: dir}
	if powerShell {
		s.powerShell(command, 0)
	} else {
		s.shell(command, 0)
	}
	return s.result(command)
}

func (s *scan) installInputs(in install, script string) []Package {
	unknown := Package{Ecosystem: in.eco, Name: manifestName, Problem: problemInputs}
	if !filepath.IsAbs(s.root) || !filepath.IsAbs(in.dir) {
		return []Package{unknown}
	}
	if in.target != "" {
		if strings.Contains(in.target, dynamicWord) || !filepath.IsLocal(in.target) || len(in.files) > 0 {
			return []Package{unknown}
		}
		in.dir = filepath.Join(in.dir, in.target)
	}
	rel, err := filepath.Rel(s.root, in.dir)
	if err != nil || !filepath.IsLocal(rel) {
		return []Package{unknown}
	}
	root, err := os.OpenRoot(s.root)
	if err != nil {
		return []Package{unknown}
	}
	defer func() { _ = root.Close() }()

	if in.eco == EcosystemNPM {
		return s.npmInputs(root, rel, in, script)
	}

	files := in.files
	if len(files) == 0 {
		switch in.eco {
		case EcosystemPyPI:
			files = []string{"pyproject.toml"}
			if in.tool == "pipenv" {
				files = []string{"Pipfile"}
			}
		case EcosystemConda:
			if in.tool == "pixi" {
				files = []string{"pixi.toml"}
			} else {
				files = []string{"environment.yml"}
			}
		case EcosystemGo:
			files = []string{"go.mod"}
		case EcosystemCargo:
			files = []string{"Cargo.toml"}
		case EcosystemGem:
			files = []string{"Gemfile"}
		case EcosystemBrew:
			files = []string{"Brewfile"}
		default:
			return []Package{unknown}
		}
	}
	var out []Package
	included := requirements{seen: map[string]bool{}}
	for _, file := range files {
		if !filepath.IsLocal(file) || !IsManifest(file) {
			return append(out, unknown)
		}
		if len(in.files) > 0 && (in.eco == EcosystemPyPI && kindOf(file) != manifestRequirements ||
			in.eco == EcosystemConda && kindOf(file) != manifestEnvironment ||
			in.eco == EcosystemBrew && kindOf(file) != manifestBrewfile) {
			return append(out, unknown)
		}
		data, ok := s.readInput(root, filepath.Join(rel, file), maxInstallBytes)
		if !ok {
			return append(out, unknown)
		}
		if kindOf(file) == manifestRequirements {
			included.lines, included.unread = nil, false
			s.includeRequirements(root, filepath.Join(rel, file), data, false, &included)
			data = included.lines
		}
		deps, err := ManifestChanges(file, nil, data)
		if err != nil {
			return append(out, unknown)
		}
		if in.tool == "poetry" && kindOf(file) == manifestPyproject {
			if host := managed.PoetryGateway(data); host != "" {
				deps = slices.DeleteFunc(deps, func(p Package) bool { return p.Problem == problemSourceChanged })
				for i := range deps {
					if deps[i].Problem == "" {
						deps[i].Problem, deps[i].gatewayHost = problemOtherSource, host
					}
				}
			}
		}
		out = append(out, deps...)
		if included.unread {
			out = append(out, Package{Ecosystem: EcosystemPyPI, Name: sourceName(file), Problem: problemSourceChanged})
		}
	}
	included.limit(out, in.constrained)
	if pins, ok := s.lockedPins(root, rel, in); ok {
		out = append(withoutPins(out, pins, frozenInstall(in.tool, in.args)), pins...)
	}
	if len(out) == 0 {
		return []Package{unknown}
	}
	return out
}

// requirementName is the name at the start of a requirement, which a version, an extra, a marker or an @ URL follows.
var requirementName = regexp.MustCompile(`^([A-Za-z0-9][\w.-]*)\s*(?:$|[\[<>=!~;@(])`)

var requirementsInclude = regexp.MustCompile(`^(-r|--requirement|-c|--constraint)[\s=]*(\S.*)$`)

// requirements holds the content of a requirements file and of the files that it includes.
type requirements struct {
	// lines are the options of all the files, and the packages to install.
	lines []byte
	// constraints are the packages of the constraints files. They set versions and install nothing.
	constraints []byte
	// unread and unreadConstraint are set when an included file of that kind cannot be read.
	unread, unreadConstraint bool
	seen                     map[string]bool
}

// includeRequirements adds a requirements file and the files that it includes to out, as pip reads them.
func (s *scan) includeRequirements(root *os.Root, path string, data []byte, constraint bool, out *requirements) {
	key := fmt.Sprint(constraint, path)
	if out.seen[key] {
		return
	}
	out.seen[key] = true
	for line := range strings.SplitSeq(strings.ReplaceAll(string(data), "\\\n", " "), "\n") {
		trimmed := strings.TrimSpace(stripComment(line))
		m := requirementsInclude.FindStringSubmatch(trimmed)
		if m == nil && constraint && !strings.HasPrefix(trimmed, "-") {
			out.constraints = append(out.constraints, line+"\n"...)
			continue
		}
		if m == nil {
			out.lines = append(out.lines, line+"\n"...)
			continue
		}

		limits := constraint || strings.HasPrefix(m[1], "-c") || m[1] == "--constraint"
		next := filepath.Join(filepath.Dir(path), strings.TrimSpace(m[2]))
		var text []byte
		ok := filepath.IsLocal(next) && !strings.Contains(m[2], "://")
		if ok {
			text, ok = s.readInput(root, next, maxInstallBytes)
		}
		switch {
		case ok:
			s.includeRequirements(root, next, text, limits, out)
		case limits:
			out.unreadConstraint = true
		default:
			out.unread = true
			out.lines = append(out.lines, line+"\n"...)
		}
	}
}

// limit gives each package with no exact version the version of its constraint. A package whose constraint is not one
// exact version, or can be in a file that was not read, has a version that only the package manager knows.
func (r *requirements) limit(pkgs []Package, unknown bool) {
	limits := map[string]string{}
	unknown = unknown || r.unreadConstraint
	for line := range strings.SplitSeq(string(r.constraints), "\n") {
		line = strings.TrimSpace(stripComment(line))
		if line == "" {
			continue
		}
		m := requirementName.FindStringSubmatch(line)
		if m == nil {
			unknown = true
			continue
		}
		name, version := normalizeLockPyPIName(m[1]), ""
		if p := requirementsDeps(line); len(p) == 1 && p[0].Problem == "" && !strings.Contains(line, ";") {
			version = p[0].Version
		}
		if before, ok := limits[name]; ok && before != version {
			version = ""
		}
		limits[name] = version
	}
	for i, p := range pkgs {
		if p.Ecosystem != EcosystemPyPI || p.Version != "" || p.Problem != "" {
			continue
		}
		version, limited := limits[normalizeLockPyPIName(p.Name)]
		if unknown || limited && version == "" {
			pkgs[i].Problem = problemNoVersion
			continue
		}
		pkgs[i].Version = version
	}
}

// readInput reads a regular file. limit bounds the bytes of all the files read so far and of this one.
func (s *scan) readInput(root *os.Root, path string, limit int) ([]byte, bool) {
	info, err := root.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > int64(limit-s.inputBytes) {
		return nil, false
	}
	f, err := root.Open(path)
	if err != nil {
		return nil, false
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, int64(limit-s.inputBytes+1)))
	read := s.inputBytes + len(data)
	if limit == maxInstallBytes {
		s.inputBytes = read
	}
	return data, err == nil && read <= limit
}

func gatewayTarball(u *url.URL, name string) bool {
	file, ok := strings.CutPrefix(u.Path, "/npm/"+name+"/-/")
	return ok && u.RawQuery == "" && u.Fragment == "" && strings.HasSuffix(file, ".tgz") &&
		!strings.HasPrefix(file, ".") && !strings.ContainsAny(file, `/\`)
}
