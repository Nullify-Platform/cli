package pkgpolicy

import (
	"encoding/json"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/managed"
)

const maxInstallBytes = 4 << 20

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

func (s *scan) installInputs(in install) []Package {
	unknown := Package{Ecosystem: in.eco, Name: manifestName, Problem: "the install inputs are missing, unsupported or too large to check"}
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

	files := in.files
	if len(files) == 0 {
		switch in.eco {
		case EcosystemNPM:
			files = []string{"package.json"}
			if in.tool != "npm" {
				break
			}
			for _, lock := range []string{"npm-shrinkwrap.json", "package-lock.json"} {
				if _, err := root.Lstat(filepath.Join(rel, lock)); !os.IsNotExist(err) {
					files = append(files, lock)
					break
				}
			}
			if in.lockRequired && len(files) == 1 {
				return []Package{unknown}
			}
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
		data, ok := s.readInput(root, filepath.Join(rel, file))
		if !ok {
			return append(out, unknown)
		}
		if in.lockRequired && kindOf(file) == manifestNPMLock {
			locked := make(map[string]version)
			deps, err := npmLockDeps(data, locked)
			if err != nil || len(deps) == 0 {
				return append(out, unknown)
			}
			out = slices.DeleteFunc(out, func(p Package) bool {
				v, ok := locked[p.Name]
				if p.Problem != "" || !ok {
					return false
				}
				r, valid := parseNPMRange(p.Spec)
				return valid && r.matches(v)
			})
			return append(out, changedDependencies(nil, deps)...)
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
		if len(out) > maxPackages {
			break
		}
	}
	if len(out) == 0 {
		return []Package{unknown}
	}
	return out
}

func (s *scan) readInput(root *os.Root, path string) ([]byte, bool) {
	info, err := root.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > int64(maxInstallBytes-s.inputBytes) {
		return nil, false
	}
	f, err := root.Open(path)
	if err != nil {
		return nil, false
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, int64(maxInstallBytes-s.inputBytes+1)))
	s.inputBytes += len(data)
	return data, err == nil && s.inputBytes <= maxInstallBytes
}

func npmLockDeps(data []byte, locked map[string]version) ([]Package, error) {
	var lock struct {
		Packages map[string]struct {
			Name, Version, Resolved string
			Link                    bool
		}
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, err
	}
	if lock.Packages == nil {
		return nil, errManifestObject
	}
	var deps []Package
	for path, entry := range lock.Packages {
		if path == "" {
			continue
		}
		name := entry.Name
		if name == "" {
			i := strings.LastIndex(path, "node_modules/")
			if i < 0 {
				return nil, errManifestObject
			}
			name = path[i+len("node_modules/"):]
		}
		p := parseNPMArg(name + "@" + entry.Version)
		if entry.Link || p.Version == "" {
			p.Problem = problemLocal
		}
		if entry.Resolved != "" {
			u, err := url.Parse(entry.Resolved)
			switch {
			case err != nil || u.Scheme != "https" || u.User != nil || u.Host == "":
				p.Problem = problemOtherSource
			case u.Host != "registry.npmjs.org":
				if p.Problem == "" && gatewayTarball(u, p.Name) {
					p.gatewayHost = u.Host
				}
				p.Problem = problemOtherSource
			}
		}
		if locked != nil && path == "node_modules/"+p.Name && p.Problem == "" {
			if v, ok := parseVersion(p.Version); ok {
				locked[p.Name] = v
			}
		}
		deps = append(deps, p)
	}
	return deps, nil
}

func gatewayTarball(u *url.URL, name string) bool {
	file, ok := strings.CutPrefix(u.Path, "/npm/"+name+"/-/")
	return ok && u.RawQuery == "" && u.Fragment == "" && strings.HasSuffix(file, ".tgz") &&
		!strings.HasPrefix(file, ".") && !strings.ContainsAny(file, `/\`)
}
