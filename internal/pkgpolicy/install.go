package pkgpolicy

import (
	"io"
	"net/url"
	"os"
	"path/filepath"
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
	}
	if pins, ok := s.frozenPins(root, rel, in); ok {
		out = slices.DeleteFunc(out, func(p Package) bool { return p.Problem == "" || p.gatewayHost != "" })
		out = append(out, pins...)
	}
	if len(out) == 0 {
		return []Package{unknown}
	}
	return out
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
