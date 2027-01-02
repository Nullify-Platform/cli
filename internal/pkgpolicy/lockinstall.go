package pkgpolicy

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/bmatcuk/doublestar/v4"
	"github.com/pelletier/go-toml/v2"
	"gopkg.in/yaml.v3"
)

var (
	// lockOff matches a flag, a variable or a setting that makes a package manager ignore its lockfile, or read it from
	// a different place.
	lockOff = regexp.MustCompile(`(?im)no-(?:package-lock|shrinkwrap|lockfile)\b|--flat\b|` +
		`(?:^|[^a-z_-]|--|config[_.])(?:shared[-_]?workspace[-_]?)?(?:package[-_]?lock|shrinkwrap|lockfile)["']?(?:\s*[=:]\s*|\s+)["']?(?:false|0|off|no|null)\b|` +
		`(?:^|[^a-z])lockfile[-_]?dir|git[-_]?branch[-_]?lockfile`)
	// legacyPeers matches the npm setting that installs no peer dependencies.
	legacyPeers = regexp.MustCompile(`(?im)--legacy-peer-deps(?:=true|\s*$|\s+[^\sf])|legacy[-_]peer[-_]deps\s*=\s*["']?true`)
	// gemOtherSource matches the sections of Gemfile.lock that hold gems from outside a registry.
	gemOtherSource = regexp.MustCompile(`(?m)^(?:GIT|PLUGIN SOURCE)\r?$`)
	// gemRemote matches the addresses of Gemfile.lock.
	gemRemote = regexp.MustCompile(`(?m)^  remote: (\S*://\S*)`)

	npmConfigFiles = []string{".npmrc", ".yarnrc", ".yarnrc.yml", "pnpm-workspace.yaml", "bunfig.toml"}
	homeConfigs    = []string{".npmrc", ".yarnrc", ".yarnrc.yml", ".bunfig.toml", ".config/pnpm/rc", "Library/Preferences/pnpm/rc"}
	// npmLockfiles are the lockfiles that each manager reads, the preferred one first.
	npmLockfiles = map[string][]string{"npm": {"npm-shrinkwrap.json", "package-lock.json"}, "pnpm": {"pnpm-lock.yaml"},
		"yarn": {"yarn.lock"}, "bun": {"bun.lock"}}
	// frozenLockfiles are the lockfiles of the managers whose lockfile is the only source of versions when it is frozen.
	frozenLockfiles = map[string]string{"uv": "uv.lock", "poetry": "poetry.lock", "cargo": "Cargo.lock", "bundle": "Gemfile.lock",
		"bundler": "Gemfile.lock"}
	// workspaceMarks are the file and the text in it that make a folder the root of a workspace.
	workspaceMarks = map[string][2]string{"npm": {"package.json", `"workspaces"`}, "yarn": {"package.json", `"workspaces"`},
		"bun": {"package.json", `"workspaces"`}, "pnpm": {"pnpm-workspace.yaml", ""}, "uv": {"pyproject.toml", "tool.uv.workspace"},
		"cargo": {"Cargo.toml", "[workspace"}}
)

// defaultLockHosts serve the files of the public registries.
var defaultLockHosts = map[string]bool{"pypi.org": true, "pypi.python.org": true, "files.pythonhosted.org": true,
	"index.crates.io": true, "rubygems.org": true}

// frozenFlags are the flags that forbid any version that the lockfile does not pin. npm has none: it ignores them, and
// only npm ci does so.
var frozenFlags = map[string][]string{
	"pnpm": {"--frozen-lockfile", "--frozen-lockfile=true"}, "bun": {"--frozen-lockfile"}, "yarn": {"--frozen-lockfile", "--immutable"},
	"uv": {"--frozen", "--locked"}, "cargo": {"--frozen", "--locked"}, "bundle": {"--frozen", "--deployment"}, "bundler": {"--frozen", "--deployment"},
}

// thawFlag matches an argument that can take a frozen flag of pnpm, Yarn or Bun back. With --force, Yarn 1 installs
// also when it ignored the lockfile.
var thawFlag = regexp.MustCompile(`(?i)fro|immutable|lock|^--fix|^-f$|^--(?:force|no)$|^false$`)

// frozenInstall reports whether the arguments of an install forbid any version that the lockfile does not pin.
func frozenInstall(tool string, args []string) bool {
	frozen := tool == "poetry" || (tool == "pnpm" || tool == "bun") && npmCIVerbs[firstArg(args, npmValued)]
	for _, a := range args {
		switch {
		case slices.Contains(frozenFlags[tool], a):
			frozen = true
		case npmLockfiles[tool] != nil && a != "--immutable-cache" && thawFlag.MatchString(a):
			return false
		}
	}
	return frozen
}

var (
	// yarnForce matches a line of .yarnrc that gives each install the flag --force.
	yarnForce = regexp.MustCompile(`(?m)^\s*"?--(?:[\w*-]+\.)?force\b`)
	// yarnModern matches the packageManager field for Yarn 2 or later.
	yarnModern = regexp.MustCompile(`^yarn@(?:[2-9]|[1-9]\d+)\.`)
	// yarnIgnorePath matches the setting that makes Yarn 1 ignore yarnPath.
	yarnIgnorePath = regexp.MustCompile(`(?i)yarn[-_]ignore[-_]path`)
	// corepackNoSpec matches the variable that makes Corepack ignore packageManager and run Yarn 1.
	corepackNoSpec = regexp.MustCompile(`(?i)COREPACK_ENABLE_PROJECT_SPEC`)
)

const yarnHeader = "# yarn lockfile v1"

// ignoredLock says why Yarn does not read the lockfile of the project, or returns "" when the manager reads it. An
// install without a frozen flag also keeps each locked version that satisfies package.json.
func (p npmProject) ignoredLock(in install, data []byte, config string) string {
	if in.tool != "yarn" {
		return ""
	}

	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	headers := strings.Count("\n"+text+"\n", "\n"+yarnHeader+"\n")
	switch {
	case yarnBerry(text):
		frozen := frozenInstall(in.tool, in.args) && slices.Contains(in.args, "--frozen-lockfile") && !yarnForce.MatchString(config)
		if p.modernYarn(config) || frozen {
			return ""
		}
		return "Yarn 1 does not read it and can install other versions. Use Yarn 2 or later"
	case headers == 0 || headers != strings.Count(text, "yarn lockfile v") || strings.Contains(text, "__metadata"):
		return "Yarn can ignore it, because it does not have the one line '" + yarnHeader + "'"
	}
	return ""
}

// modernYarn reports whether the project runs Yarn 2 or later, which obeys --immutable. Yarn 1 ignores that flag. It
// starts the release of yarnPath from 1.22.0, and refuses a project with another packageManager from 1.22.20.
func (p npmProject) modernYarn(config string) bool {
	classic := classicYarn()
	return p.workspace.YarnPath != "" && !yarnIgnorePath.MatchString(config) && (classic == "" || MatchesNPMVersion(">=1.22.0", classic)) ||
		yarnModern.MatchString(p.root.PackageManager) && !corepackNoSpec.MatchString(config) && (classic == "" || MatchesNPMVersion(">=1.22.20", classic))
}

// classicYarn returns the version of the Yarn 1 that the command yarn runs, or "" when it is another program.
func classicYarn() string {
	file, err := exec.LookPath("yarn")
	if err != nil {
		return ""
	}
	if file, err = filepath.EvalSymlinks(file); err != nil {
		return ""
	}
	for _, folder := range []string{"..", "../libexec", "node_modules/yarn"} {
		var manifest struct{ Name, Version string }
		data, err := os.ReadFile(filepath.Join(filepath.Dir(file), filepath.FromSlash(folder), "package.json"))
		if err == nil && json.Unmarshal(data, &manifest) == nil && manifest.Name == "yarn" && strings.HasPrefix(manifest.Version, "1.") {
			return manifest.Version
		}
	}
	return ""
}

// inWorkspace reports whether a folder above dir is the root of a workspace of the manager, whose lockfile the manager
// can read instead of the one in dir.
func inWorkspace(tool, dir string) bool {
	mark, ok := workspaceMarks[tool]
	for parent := filepath.Dir(dir); ok && parent != dir; dir, parent = parent, filepath.Dir(parent) {
		if data, err := os.ReadFile(filepath.Join(parent, mark[0])); err == nil && bytes.Contains(data, []byte(mark[1])) {
			return true
		}
	}
	return false
}

// npmManifest holds the parts of package.json that decide which packages an install adds.
type npmManifest struct {
	Name, Version, PackageManager                                         string
	Dependencies, DevDependencies, OptionalDependencies, PeerDependencies map[string]string
	PeerDependenciesMeta                                                  map[string]struct{ Optional bool }
	Workspaces                                                            json.RawMessage
	Overrides, Resolutions                                                map[string]any
	npmCatalogs
}

type npmCatalogs struct {
	Catalog  map[string]string
	Catalogs map[string]map[string]string
}

// version returns the version that a catalog gives a package. spec is catalog: or catalog:<name>.
func (c npmCatalogs) version(name, spec string) string {
	catalog := strings.TrimPrefix(spec, "catalog:")
	if v := c.Catalog[name]; v != "" && (catalog == "" || catalog == "default") {
		return v
	}
	if catalog == "" {
		catalog = "default"
	}
	return c.Catalogs[catalog][name]
}

// npmWorkspace is the part of pnpm-workspace.yaml and .yarnrc.yml that decides which packages an install adds.
type npmWorkspace struct {
	Packages           []string
	ConfigDependencies map[string]string `yaml:"configDependencies"`
	YarnPath           string            `yaml:"yarnPath"`
	npmCatalogs        `yaml:",inline"`
}

// specs returns the declared version of each dependency. A peer dependency is included when nothing else declares it.
func (m npmManifest) specs() map[string]string {
	out := map[string]string{}
	for _, deps := range []map[string]string{m.PeerDependencies, m.DevDependencies, m.Dependencies, m.OptionalDependencies} {
		maps.Copy(out, deps)
	}
	return out
}

func (m npmManifest) onlyPeer(name string) bool {
	_, dev := m.DevDependencies[name]
	_, dep := m.Dependencies[name]
	_, optional := m.OptionalDependencies[name]
	return !dev && !dep && !optional
}

// textValues merges maps whose values are text. ok is false when a value is not text or refers to another package.
func textValues(all ...map[string]any) (out map[string]string, ok bool) {
	out = map[string]string{}
	for _, m := range all {
		for k, v := range m {
			s, text := v.(string)
			if !text || strings.HasPrefix(s, "$") {
				return nil, false
			}
			out[k] = s
		}
	}
	return out, true
}

// npmProject is a JavaScript project with a lockfile that the manager reads.
type npmProject struct {
	root      npmManifest
	workspace npmWorkspace
	// frozen is set for npm ci, which installs nothing that the lockfile does not pin.
	frozen bool
	// legacyPeers is set when npm installs no peer dependencies.
	legacyPeers bool
}

// npmLocked is what a lockfile says about a project.
type npmLocked struct {
	// pins are the packages of the lockfile, transitive ones too.
	pins []Package
	// gaps are dependencies of the pinned packages that the lockfile does not hold.
	gaps []Package
	// stale is set when a setting that changes the versions differs from the one that made the lockfile.
	stale bool
	// noPeers is set when the manager does not install the peer dependencies of the project.
	noPeers bool
	// links reports whether the manager uses a workspace package for the dependency of a folder when the version matches.
	links func(folder, name, spec string) bool
	// linked are the dependencies of the pinned packages that the lockfile answers with a workspace package.
	linked []npmEdge
	// folders are the local packages of the lockfile.
	folders []string
	// readsFolders is set for Yarn 1, which reads package.json of each local folder and not the lockfile for its
	// dependencies.
	readsFolders bool
	// locals are the dependencies on a local folder that the lockfile and the resolutions add, for Yarn 1.
	locals []npmEdge
	// holds reports whether one of pins is the package that the manager installs for the dependency of a folder.
	holds func(folder, name, spec string) bool
}

// npmEdge is a dependency on a version range of a package.
type npmEdge struct{ name, spec string }

// want returns the name of the package that a dependency installs, which differs from name for an alias.
func (d npmEdge) want() string {
	if version, ok := strings.CutPrefix(d.spec, "npm:"); ok && !strings.Contains(version, "@") {
		return d.name
	}
	p, _ := npmDependency(d.name, d.spec)
	return p.Name
}

// lockedPins are the names and exact versions of the packages that a lockfile pins.
type lockedPins map[npmEdge]bool

// has reports whether a pin with the name of the dependency exists at the version.
func (l lockedPins) has(d npmEdge, name, version string) bool {
	return l[npmEdge{name, version}] && name == d.want()
}

// npmInputs returns the packages that an install from package.json adds: each version that the lockfile pins, and each
// declared dependency that the lockfile does not satisfy. Without a lockfile it returns the declared dependencies.
func (s *scan) npmInputs(root *os.Root, rel string, in install, script string) []Package {
	unknown := []Package{{Ecosystem: EcosystemNPM, Name: manifestName, Problem: problemInputs}}
	var p npmProject
	if !s.readJSON(root, path.Join(filepath.ToSlash(rel), "package.json"), &p.root) {
		return unknown
	}

	lockfile := ""
	for _, name := range npmLockfiles[in.tool] {
		if _, err := root.Lstat(filepath.Join(rel, name)); !os.IsNotExist(err) {
			lockfile = name
			break
		}
	}
	if lockfile == "" {
		out, _ := unlockedDependencies(p.root, func(string, string) bool { return false })
		if in.lockRequired || len(out) == 0 {
			return unknown
		}
		return changedDependencies(nil, out)
	}

	config, readable := s.npmConfig(root, rel, script)
	workspaceFile := map[string]string{"pnpm": "pnpm-workspace.yaml", "yarn": ".yarnrc.yml"}[in.tool]
	if data, ok := s.readInput(root, filepath.Join(rel, workspaceFile), maxInstallBytes); workspaceFile != "" && ok && yaml.Unmarshal(data, &p.workspace) != nil {
		return unknown
	}
	p.frozen = in.lockRequired
	p.legacyPeers = legacyPeers.MatchString(config)

	data, ok := s.readInput(root, filepath.Join(rel, lockfile), maxLockfileBytes)
	if !ok {
		return append(s.declared(root, rel, p, lockfile, "", nil), unknown...)
	}
	if in.tool != "npm" {
		if why := p.ignoredLock(in, data, config); why != "" || updateVerbs[in.verb] {
			return s.declared(root, rel, p, lockfile, why, unknown)
		}
	}
	locked, err := p.readLock(in.tool, data)
	if err != nil {
		return append(s.declared(root, rel, p, lockfile, "", nil), unknown...)
	}
	refetch := in.tool == "bun" && (slices.Contains(in.args, "--force") || slices.Contains(in.args, "-f"))
	loose := refetch || locked.stale || !readable || updateVerbs[in.verb] || lockOff.MatchString(config) ||
		inWorkspace(in.tool, filepath.Join(s.root, rel))

	manifests, ok := s.workspaceManifests(root, rel, p, locked.folders)
	if !ok {
		return unknown
	}
	siblings := map[string]string{}
	for _, m := range manifests {
		siblings[m.Name] = m.Version
	}
	out := append(slices.Clone(locked.pins), locked.gaps...)
	if locked.readsFolders {
		unread, ok := s.localManifests(root, rel, manifests, locked.locals)
		if !ok {
			return unknown
		}
		out = append(out, unread...)
	}
	for _, d := range locked.linked {
		version, sibling := siblings[d.name]
		dep, registry := npmDependency(d.name, d.spec)
		if registry && (!sibling || !MatchesNPMVersion(dep.Spec, version)) {
			out = append(out, dep)
		}
	}
	out = append(out, p.workspace.configPins()...)
	for folder, m := range manifests {
		deps, peers := unlockedDependencies(m, func(name, spec string) bool {
			version, sibling := siblings[name]
			return !loose && (locked.holds(folder, name, spec) ||
				sibling && MatchesNPMVersion(spec, version) && locked.links(folder, name, spec))
		})
		out = append(out, deps...)
		if loose || !locked.noPeers {
			out = append(out, peers...)
		}
	}
	if len(out) == 0 {
		return unknown
	}
	return changedDependencies(nil, out)
}

// declared returns the declared dependencies of a project whose lockfile does not decide the versions. why, unless it is
// empty, becomes the problem of the lockfile.
func (s *scan) declared(root *os.Root, rel string, p npmProject, lockfile, why string, unknown []Package) []Package {
	manifests, ok := s.workspaceManifests(root, rel, p, nil)
	if !ok {
		return unknown
	}
	out := p.workspace.configPins()
	for _, m := range manifests {
		deps, peers := unlockedDependencies(m, func(string, string) bool { return false })
		out = append(append(out, deps...), peers...)
	}
	if why != "" {
		out = append(out, Package{Ecosystem: EcosystemNPM, Name: lockfile, Problem: why})
	}
	if len(out) == 0 {
		return unknown
	}
	return changedDependencies(nil, out)
}

func (w npmWorkspace) configPins() []Package {
	var out []Package
	for name, spec := range w.ConfigDependencies {
		version, _, _ := strings.Cut(spec, "+")
		out = append(out, npmPin(name, version))
	}
	return out
}

// unlockedDependencies returns the dependencies of a manifest that held does not report, and apart from them the ones
// that only peerDependencies declares. A local dependency is left out, and a git or URL one is always included.
func unlockedDependencies(m npmManifest, held func(name, spec string) bool) (deps, peers []Package) {
	for name, spec := range m.specs() {
		p, ok := npmDependency(name, spec)
		if !ok || p.Problem == "" && held(name, spec) {
			continue
		}
		if m.onlyPeer(name) {
			if !m.PeerDependenciesMeta[name].Optional {
				peers = append(peers, p)
			}
			continue
		}
		deps = append(deps, p)
	}
	return deps, peers
}

// npmConfig returns the text of the command, the environment and the configuration files that can turn the lockfile
// off. ok is false when a file of the project cannot be read.
func (s *scan) npmConfig(root *os.Root, rel, script string) (text string, ok bool) {
	parts := append([]string{script}, os.Environ()...)
	for _, name := range npmConfigFiles {
		file := filepath.Join(rel, name)
		if _, err := root.Lstat(file); os.IsNotExist(err) {
			continue
		}
		data, ok := s.readInput(root, file, maxInstallBytes)
		if !ok {
			return "", false
		}
		parts = append(parts, string(data))
	}
	if home, err := os.UserHomeDir(); err == nil {
		for _, name := range homeConfigs {
			data, err := os.ReadFile(filepath.Join(home, filepath.FromSlash(name)))
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return "", false
			}
			parts = append(parts, string(data))
		}
	}
	return strings.Join(parts, "\n"), true
}

// npmFields are the fields of package.json and package-lock.json that decide what an install adds.
var npmFields = func() map[string]string {
	out := map[string]string{}
	for _, field := range []string{"name", "version", "resolved", "link", "optional", "packages", "dependencies", "devDependencies",
		"optionalDependencies", "peerDependencies", "peerDependenciesMeta", "workspaces", "overrides", "resolutions",
		"packageManager", "catalog", "catalogs"} {
		out[strings.ToLower(field)] = field
	}
	return out
}()

// errNPMField means that a field of package.json or package-lock.json is there twice or in another case.
var errNPMField = errors.New("a field is there twice, or in capital letters that npm does not read")

// decodeNPMJSON decodes package.json or package-lock.json. The decoder does not look at the case of a field and merges a
// field that is there twice, and the package managers do neither, so it refuses both.
func decodeNPMJSON(data []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	var object func(top bool) error
	value := func() error {
		token, err := dec.Token()
		if err != nil {
			return err
		}
		switch token {
		case json.Delim('{'):
			return object(false)
		case json.Delim('['):
			for dec.More() {
				var item json.RawMessage
				if err := dec.Decode(&item); err != nil {
					return err
				}
			}
			_, err = dec.Token()
		}
		return err
	}
	object = func(top bool) error {
		seen := map[string]bool{}
		for dec.More() {
			token, err := dec.Token()
			if err != nil {
				return err
			}
			key, _ := token.(string)
			field, known := npmFields[strings.ToLower(strings.ToUpper(key))]
			if known && (field != key || seen[field]) {
				return fmt.Errorf("%w: %s", errNPMField, field)
			}
			seen[field] = true
			if top && !known {
				var other json.RawMessage
				err = dec.Decode(&other)
			} else {
				err = value()
			}
			if err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	}

	if token, err := dec.Token(); err != nil {
		return err
	} else if token == json.Delim('{') {
		if err := object(true); err != nil {
			return err
		}
	}
	return json.Unmarshal(data, out)
}

func (s *scan) readJSON(root *os.Root, name string, out any) bool {
	data, ok := s.readInput(root, filepath.FromSlash(name), maxInstallBytes)
	return ok && !bytes.Equal(bytes.TrimSpace(data), []byte("null")) && decodeNPMJSON(data, out) == nil
}

// workspaceManifests reads package.json of the project, of its workspace folders and of the local packages of the
// lockfile. The keys are the folders, and "" is the project.
func (s *scan) workspaceManifests(root *os.Root, rel string, p npmProject, folders []string) (map[string]npmManifest, bool) {
	out := map[string]npmManifest{"": p.root}
	base := filepath.ToSlash(rel)
	read := func(folder string) bool {
		var m npmManifest
		if _, seen := out[folder]; seen {
			return true
		}
		ok := s.readJSON(root, path.Join(base, folder, "package.json"), &m)
		out[folder] = m
		return ok
	}
	for _, folder := range folders {
		_, err := root.Lstat(filepath.Join(rel, filepath.FromSlash(folder), "package.json"))
		if folder != "" && !os.IsNotExist(err) && !read(folder) {
			return nil, false
		}
	}

	patterns := slices.Clone(p.workspace.Packages)
	if p.root.Workspaces != nil && json.Unmarshal(p.root.Workspaces, &patterns) != nil {
		var nested struct {
			Packages []string
		}
		if json.Unmarshal(p.root.Workspaces, &nested) != nil {
			return nil, false
		}
		patterns = nested.Packages
	}
	var include, exclude []string
	for _, pattern := range patterns {
		name, not := strings.CutPrefix(pattern, "!")
		name = path.Clean(strings.TrimPrefix(name, "/"))
		if !doublestar.ValidatePattern(name) || strings.ContainsAny(name, "()") {
			return nil, false
		}
		if not {
			exclude = append(exclude, name)
		} else {
			include = append(include, name)
		}
	}
	if len(include) == 0 {
		return out, true
	}
	err := fs.WalkDir(root.FS(), base, func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name != base && (d.Name() == "node_modules" || d.Name() == ".git") {
				return fs.SkipDir
			}
			return nil
		}
		folder := strings.TrimPrefix(path.Dir(name), base+"/")
		matches := func(pattern string) bool { return doublestar.MatchUnvalidated(pattern, folder) }
		if d.Name() != "package.json" || path.Dir(name) == base || !slices.ContainsFunc(include, matches) || slices.ContainsFunc(exclude, matches) {
			return nil
		}
		if !read(folder) {
			return errManifest
		}
		return nil
	})
	return out, err == nil
}

// localSpec returns the path of a dependency on a local folder or archive.
func localSpec(spec string) (location string, ok bool) {
	for _, protocol := range []string{"file:", "link:"} {
		if location, ok = strings.CutPrefix(spec, protocol); ok {
			return location, true
		}
	}
	return spec, localPath(spec)
}

// localManifests adds the manifests of the local folders that Yarn 1 installs, also the ones that another folder needs.
// Such a manifest has no name, because it does not answer a dependency on a version, and only the dependencies that Yarn
// installs. unread are the dependencies whose package.json is outside the project or in an archive.
func (s *scan) localManifests(root *os.Root, rel string, manifests map[string]npmManifest, locals []npmEdge) (unread []Package, ok bool) {
	type need struct {
		folder string
		npmEdge
	}
	var queue []need
	add := func(folder string, deps map[string]string) {
		for name, spec := range deps {
			if _, local := localSpec(spec); local {
				queue = append(queue, need{folder, npmEdge{name, spec}})
			}
		}
	}
	for folder, m := range manifests {
		add(folder, m.specs())
	}
	for _, d := range locals {
		queue = append(queue, need{"", d})
	}

	base := filepath.ToSlash(rel)
	for len(queue) > 0 {
		next := queue[0]
		queue = queue[1:]
		location, _ := localSpec(next.spec)
		folder := path.Join(next.folder, location)
		if folder == "." {
			folder = ""
		}
		absolute := strings.HasPrefix(location, "/") || strings.HasPrefix(location, "~") || strings.ContainsAny(location, `\:`)
		if _, seen := manifests[folder]; seen && !absolute {
			continue
		}

		file := path.Join(base, folder)
		info, err := root.Stat(filepath.FromSlash(file))
		if absolute || err != nil && !os.IsNotExist(err) || err == nil && !info.IsDir() {
			unread = append(unread, Package{Ecosystem: EcosystemNPM, Name: next.name, Spec: next.spec, Problem: problemLocal})
			continue
		}
		var m npmManifest
		if _, err := root.Lstat(filepath.FromSlash(path.Join(file, "package.json"))); os.IsNotExist(err) {
			continue
		}
		if !s.readJSON(root, path.Join(file, "package.json"), &m) {
			return nil, false
		}
		m = npmManifest{Dependencies: m.Dependencies, OptionalDependencies: m.OptionalDependencies}
		manifests[folder] = m
		add(folder, m.specs())
	}
	return unread, true
}

func (p npmProject) readLock(tool string, data []byte) (npmLocked, error) {
	switch tool {
	case "npm":
		return p.npmLock(data)
	case "pnpm":
		return p.pnpmLock(data)
	case "yarn":
		return p.yarnLock(data)
	default:
		return p.bunLock(data)
	}
}

// npmPin returns the package of a lockfile entry. A version that is not exact comes from outside the registry.
func npmPin(name, version string) Package {
	p := parseNPMArg(name + "@" + version)
	if p.Problem == "" && p.Version == "" {
		p.Problem = problemNotRegistry
	}
	return p
}

// npmSource sets the problem of a package whose lockfile entry names a download address that is not the one of that
// package on the public registry.
func npmSource(p Package, resolved string) Package {
	if resolved == "" || p.Problem != "" {
		return p
	}
	u, err := url.Parse(resolved)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Host == "" {
		p.Problem = problemOtherSource
		return p
	}
	version, _, _ := strings.Cut(p.Version, "+")
	file := "/" + p.Name + "/-/" + path.Base(p.Name) + "-" + version + ".tgz"
	public := u.Host == "registry.npmjs.org" || u.Host == "registry.yarnpkg.com"
	if public && u.Path == file && u.RawQuery == "" {
		return p
	}
	if !public && gatewayTarball(u, p.Name) {
		p.gatewayHost = u.Host
	}
	p.Problem = problemOtherSource
	return p
}

// alwaysLinks is the rule of npm and yarn 1, which prefer a workspace package of a matching version to the registry.
func alwaysLinks(string, string, string) bool { return true }

type npmLockEntry struct {
	Name, Version, Resolved                                               string
	Link                                                                  bool
	Dependencies, DevDependencies, OptionalDependencies, PeerDependencies map[string]string
	PeerDependenciesMeta                                                  map[string]struct{ Optional bool }

	pin   Package
	local bool
}

// readNPMLock reads package-lock.json. An entry of a folder of the project, and the link to it, are local.
func readNPMLock(data []byte) (map[string]*npmLockEntry, error) {
	var lock struct{ Packages map[string]*npmLockEntry }
	if err := decodeNPMJSON(data, &lock); err != nil {
		return nil, err
	}
	if lock.Packages == nil {
		return nil, errManifestObject
	}
	folder := func(key string) bool {
		e := lock.Packages[key]
		return e != nil && !e.Link && e.Resolved == "" && filepath.IsLocal(key) && !strings.Contains(key, "node_modules/")
	}
	for key, e := range lock.Packages {
		if e == nil {
			return nil, errManifestObject
		}
		if key == "" || folder(key) || e.Link && folder(e.Resolved) {
			e.local = true
			continue
		}
		name := e.Name
		if name == "" {
			name = npmNameFromLockPath(key)
		}
		if name == "" {
			return nil, errManifestObject
		}
		e.pin = parseNPMArg(name + "@" + e.Version)
		if e.Link || e.pin.Version == "" {
			e.pin.Problem = problemLocal
			continue
		}
		e.pin = npmSource(e.pin, e.Resolved)
	}
	return lock.Packages, nil
}

func npmLockDeps(data []byte) ([]Package, error) {
	entries, err := readNPMLock(data)
	if err != nil {
		return nil, err
	}
	var deps []Package
	for _, e := range entries {
		if !e.local {
			deps = append(deps, e.pin)
		}
	}
	return deps, nil
}

func (p npmProject) npmLock(data []byte) (npmLocked, error) {
	entries, err := readNPMLock(data)
	if err != nil {
		return npmLocked{}, err
	}
	overrides, readable := textValues(p.root.Overrides)
	for name := range overrides {
		readable = readable && strings.LastIndex(name, "@") <= 0
	}
	out := npmLocked{stale: !readable && !p.frozen, noPeers: p.legacyPeers, links: alwaysLinks}
	resolve := func(folder, name string) *npmLockEntry {
		for {
			if path.Base(folder) != "node_modules" {
				if e := entries[path.Join(folder, "node_modules", name)]; e != nil {
					return e
				}
			}
			if folder == "." || folder == "" {
				return nil
			}
			folder = path.Dir(folder)
		}
	}
	satisfied := func(e *npmLockEntry, folder, name, spec string) bool {
		want, _ := npmDependency(name, spec)
		if want.Name != e.pin.Name {
			return false
		}
		if want.Spec == "" || want.Spec == "*" {
			return true
		}
		if _, isRange := parseNPMRange(want.Spec); isRange {
			return MatchesNPMVersion(want.Spec, e.pin.Version)
		}
		from := entries[folder]
		return from != nil && (from.Dependencies[name] == spec || from.DevDependencies[name] == spec ||
			from.OptionalDependencies[name] == spec || from.PeerDependencies[name] == spec)
	}
	out.holds = func(folder, name, spec string) bool {
		e := resolve(folder, name)
		return e != nil && !e.local && (e.pin.Problem == "" || e.pin.gatewayHost != "") && satisfied(e, folder, name, spec)
	}
	for key, e := range entries {
		if e.local {
			if !e.Link {
				out.folders = append(out.folders, key)
			}
			continue
		}
		out.pins = append(out.pins, e.pin)
		if p.frozen {
			continue
		}
		edges := map[string]string{}
		for name, spec := range e.PeerDependencies {
			if !p.legacyPeers && !e.PeerDependenciesMeta[name].Optional {
				edges[name] = spec
			}
		}
		maps.Copy(edges, e.Dependencies)
		maps.Copy(edges, e.OptionalDependencies)
		for name, spec := range edges {
			if v, ok := overrides[name]; ok {
				spec = v
			}
			dep, registry := npmDependency(name, spec)
			if !registry {
				continue
			}
			to := resolve(key, name)
			if to == nil || !to.local && dep.Problem == "" && !satisfied(to, key, name, spec) {
				out.gaps = append(out.gaps, dep)
			}
		}
	}
	return out, nil
}

type pnpmImporter struct {
	Specifiers           map[string]string
	Dependencies         map[string]yaml.Node
	DevDependencies      map[string]yaml.Node `yaml:"devDependencies"`
	OptionalDependencies map[string]yaml.Node `yaml:"optionalDependencies"`
}

// dependency returns the declared range of a dependency and the version that the lockfile gives it.
func (i pnpmImporter) dependency(name string) (specifier, version string) {
	for _, deps := range []map[string]yaml.Node{i.Dependencies, i.DevDependencies, i.OptionalDependencies} {
		if node, ok := deps[name]; ok {
			var entry struct{ Specifier, Version string }
			if node.Decode(&entry) == nil {
				return entry.Specifier, entry.Version
			}
			return i.Specifiers[name], node.Value
		}
	}
	return "", ""
}

type pnpmResolution struct{ Integrity, Tarball, Directory, Type string }

// pnpmSnapshot lists the versions of the dependencies of a pinned package.
type pnpmSnapshot struct {
	Dependencies         map[string]string
	OptionalDependencies map[string]string `yaml:"optionalDependencies"`
}

type pnpmLockfile struct {
	Settings struct {
		AutoInstallPeers bool `yaml:"autoInstallPeers"`
	}
	Overrides map[string]string
	Catalogs  map[string]map[string]struct{ Specifier string }
	Importers map[string]pnpmImporter
	Packages  map[string]struct {
		Name, Version string
		Resolution    pnpmResolution
		pnpmSnapshot  `yaml:",inline"`
	}
	Snapshots    map[string]pnpmSnapshot
	pnpmImporter `yaml:",inline"`
}

func (p npmProject) pnpmLock(data []byte) (npmLocked, error) {
	var out npmLocked
	var lock pnpmLockfile
	pinned, local := lockedPins{}, map[string]bool{}
	var snapshots []pnpmSnapshot
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for {
		var doc pnpmLockfile
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return npmLocked{}, err
		}
		complete := map[string]bool{}
		for key, s := range doc.Snapshots {
			base, _, _ := strings.Cut(key, "(")
			complete[base] = true
			snapshots = append(snapshots, s)
		}
		for key, e := range doc.Packages {
			if e.Resolution.Type == "directory" {
				local[key] = true
				continue
			}
			snapshots = append(snapshots, e.pnpmSnapshot)
			name, version, ok := parsePNPMLockKey(key, e.Name, e.Version)
			pin := npmPin(name, version)
			if !ok || e.Resolution.Type == "git" {
				pin = Package{Ecosystem: EcosystemNPM, Name: key, Problem: problemNotRegistry}
			}
			out.pins = append(out.pins, npmSource(pin, e.Resolution.Tarball))
			if e.Resolution != (pnpmResolution{}) && (complete[key] || len(doc.Snapshots) == 0) {
				pinned[npmEdge{name, version}] = true
			}
		}
		for key := range doc.Snapshots {
			base, _, _ := strings.Cut(key, "(")
			if _, ok := doc.Packages[base]; !ok {
				name, version, _ := parsePNPMLockKey(base, "", "")
				out.pins = append(out.pins, npmPin(name, version))
			}
		}
		lock = doc
	}

	if lock.Importers == nil {
		lock.Importers = map[string]pnpmImporter{".": lock.pnpmImporter}
	}
	for folder := range lock.Importers {
		if folder != "." && filepath.IsLocal(folder) {
			out.folders = append(out.folders, folder)
		}
	}
	held := func(d npmEdge, version string) bool {
		name, exact, _ := parsePNPMLockKey(d.name+"@"+version, "", "")
		alias, target, _ := parsePNPMLockKey(version, "", "")
		return pinned.has(d, name, exact) || pinned.has(d, alias, target)
	}
	for _, s := range snapshots {
		for _, deps := range []map[string]string{s.Dependencies, s.OptionalDependencies} {
			for name, version := range deps {
				base, _, _ := strings.Cut(version, "(")
				if strings.HasPrefix(version, "link:") || local[name+"@"+base] || local[base] {
					continue
				}
				alias, _, _ := parsePNPMLockKey(version, "", "")
				if !held(npmEdge{name: name}, version) && !held(npmEdge{name: alias}, version) {
					out.gaps = append(out.gaps, Package{Ecosystem: EcosystemNPM, Name: name, Spec: version, Problem: problemInputs})
				}
			}
		}
	}
	out.noPeers = !lock.Settings.AutoInstallPeers
	out.links = func(folder, name, spec string) bool {
		_, version := lock.Importers[cmp.Or(folder, ".")].dependency(name)
		return strings.HasPrefix(version, "link:") || strings.HasPrefix(version, "file:")
	}
	out.holds = func(folder, name, spec string) bool {
		specifier, version := lock.Importers[cmp.Or(folder, ".")].dependency(name)
		if specifier == "" || specifier != spec && specifier != lock.Overrides[name] {
			return false
		}
		if catalog, ok := strings.CutPrefix(specifier, "catalog:"); ok {
			specifier = lock.Catalogs[cmp.Or(catalog, "default")][name].Specifier
		}
		return specifier != "" && held(npmEdge{name, specifier}, version)
	}
	return out, nil
}

func (p npmProject) yarnLock(data []byte) (npmLocked, error) {
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	berry := yarnBerry(text)
	entries, err := yarnEntries(text)
	if err != nil {
		return npmLocked{}, err
	}

	out := npmLocked{noPeers: true, links: alwaysLinks, readsFolders: !berry}
	answered, linked, resolutions := map[npmEdge]bool{}, map[npmEdge]bool{}, map[string]bool{}
	for _, e := range entries {
		resolutions[e.resolution] = true
		for _, d := range e.descriptors {
			name, spec := splitDescriptor(d)
			spec, _, _ = strings.Cut(spec, "::")
			edge := npmEdge{name, spec}
			before, seen := answered[edge]
			answered[edge] = e.answers(edge) && (before || !seen)
			linked[edge] = strings.HasPrefix(e.resolution, name+"@workspace:")
		}
	}
	descriptor := func(name, spec string) npmEdge {
		if strings.HasPrefix(spec, "catalog:") {
			spec = p.workspace.version(name, spec)
		}
		if berry && !yarnProtocol.MatchString(spec) {
			spec = "npm:" + spec
		}
		return npmEdge{name, spec}
	}
	if berry {
		out.links = func(_, name, spec string) bool { return linked[descriptor(name, spec)] }
	}
	overrides, readable := textValues(p.root.Resolutions)
	type override struct{ parent, name string }
	overridden := map[override]string{}
	for pattern, spec := range overrides {
		parent, name, conditional := yarnResolution(pattern)
		if !conditional {
			overridden[override{parent, name}] = spec
		}
		out.stale = out.stale || !answered[descriptor(name, spec)]
		if _, local := localSpec(spec); local {
			out.locals = append(out.locals, npmEdge{name, spec})
		}
	}
	out.stale = (out.stale || !readable) && !berry
	out.holds = func(_, name, spec string) bool {
		return answered[descriptor(name, cmp.Or(overridden[override{"", name}], spec))]
	}

	for _, e := range entries {
		if pin, ok := e.pin(resolutions); ok {
			out.pins = append(out.pins, pin)
		}
		if berry || strings.Contains(e.resolution, "@workspace:") {
			continue
		}
		parent, _ := splitDescriptor(cmp.Or(e.resolution, e.descriptors[0]))
		for name, spec := range e.dependencies {
			spec = cmp.Or(overridden[override{e.resolution, name}], overridden[override{parent, name}], overridden[override{"", name}], spec)
			if _, local := localSpec(spec); local {
				out.locals = append(out.locals, npmEdge{name, spec})
			}
			d := descriptor(name, spec)
			if answered[d] {
				continue
			}
			if version, ok := strings.CutPrefix(spec, "npm:"); ok && !strings.Contains(version, "@") {
				spec = version
			}
			if linked[d] {
				out.linked = append(out.linked, npmEdge{name, spec})
			} else if dep, ok := npmDependency(name, spec); ok {
				out.gaps = append(out.gaps, dep)
			}
		}
	}
	return out, nil
}

func (p npmProject) bunLock(data []byte) (npmLocked, error) {
	var lock struct {
		Workspaces  map[string]npmBunWorkspace
		Overrides   map[string]string
		Packages    map[string][]any
		npmCatalogs `yaml:",inline"`
	}
	if err := yaml.Unmarshal(data, &lock); err != nil {
		return npmLocked{}, err
	}
	var out npmLocked
	pinned, linked := lockedPins{}, map[string]bool{}
	for key, entry := range lock.Packages {
		var locator, source string
		if len(entry) > 0 {
			locator, _ = entry[0].(string)
		}
		if len(entry) > 1 {
			source, _ = entry[1].(string)
		}
		name, version := splitDescriptor(locator)
		switch {
		case name == "" || version == "":
			out.pins = append(out.pins, Package{Ecosystem: EcosystemNPM, Name: key, Problem: problemNotRegistry})
		case strings.HasPrefix(version, "workspace:"):
			linked[key] = true
		case strings.HasPrefix(version, "link:"), strings.HasPrefix(version, "root:"), strings.HasPrefix(version, "file:"):
		default:
			out.pins = append(out.pins, npmSource(npmPin(name, version), source))
			pinned[npmEdge{key, name}] = true
		}
	}
	// resolve returns the key of the entry that answers a dependency of the package or the workspace folder at parent.
	resolve := func(parent, name string) string {
		for ; parent != "." && parent != "/"; parent = path.Dir(parent) {
			if key := parent + "/" + name; lock.Packages[key] != nil && !strings.HasPrefix(path.Base(parent), "@") {
				return key
			}
		}
		return name
	}
	effective := func(name, spec string) npmEdge {
		if strings.HasPrefix(spec, "catalog:") {
			spec = lock.version(name, spec)
		}
		return npmEdge{name, cmp.Or(lock.Overrides[name], spec)}
	}
	for key, entry := range lock.Packages {
		for _, part := range entry {
			info, _ := part.(map[string]any)
			optional, _ := info["optionalPeers"].([]any)
			for _, field := range []string{"dependencies", "optionalDependencies", "peerDependencies"} {
				deps, _ := info[field].(map[string]any)
				for name, value := range deps {
					spec, _ := value.(string)
					to, d := resolve(key, name), effective(name, spec)
					dep, registry := npmDependency(d.name, d.spec)
					switch {
					case !registry, pinned[npmEdge{to, d.want()}], slices.Contains(optional, any(name)):
					case linked[to]:
						out.linked = append(out.linked, d)
					default:
						out.gaps = append(out.gaps, dep)
					}
				}
			}
		}
	}
	out.links = func(folder, name, _ string) bool { return linked[resolve(lock.Workspaces[folder].Name, name)] }
	for folder := range lock.Workspaces {
		if folder != "" && filepath.IsLocal(folder) {
			out.folders = append(out.folders, folder)
		}
	}

	out.holds = func(folder, name, spec string) bool {
		workspace := lock.Workspaces[folder]
		declared, ok := workspace.specs()[name]
		return ok && declared == spec && spec != "" && pinned[npmEdge{resolve(workspace.Name, name), effective(name, spec).want()}]
	}
	return out, nil
}

type npmBunWorkspace struct {
	Name                 string
	Dependencies         map[string]string
	DevDependencies      map[string]string `yaml:"devDependencies"`
	OptionalDependencies map[string]string `yaml:"optionalDependencies"`
	PeerDependencies     map[string]string `yaml:"peerDependencies"`
}

func (w npmBunWorkspace) specs() map[string]string {
	return npmManifest{Dependencies: w.Dependencies, DevDependencies: w.DevDependencies,
		OptionalDependencies: w.OptionalDependencies, PeerDependencies: w.PeerDependencies}.specs()
}

// upgradeFlag matches an argument that makes uv, cargo or bundler ignore versions of the lockfile.
var upgradeFlag = regexp.MustCompile(`^(?:-U|-P.*|--upgrade.*|--refresh.*|--resolution.*|--prerelease.*|--update.*|--redownload)$`)

// lockedPins returns the versions that the lockfile of uv, poetry, cargo or bundler pins for an install. ok is false
// when the install does not start from the lockfile.
func (s *scan) lockedPins(root *os.Root, rel string, in install) (pins []Package, ok bool) {
	name := frozenLockfiles[in.tool]
	if name == "" || updateVerbs[in.verb] || slices.ContainsFunc(in.args, upgradeFlag.MatchString) || len(in.files) > 0 || inWorkspace(in.tool, filepath.Join(s.root, rel)) {
		return nil, false
	}
	data, ok := s.readInput(root, filepath.Join(rel, name), maxLockfileBytes)
	if !ok {
		return nil, false
	}
	pins, err := ParseLockfile(name, data)
	if err != nil || len(pins) == 0 {
		return nil, false
	}

	foreign := map[string]bool{}
	for _, address := range lockAddresses(in.eco, data) {
		u, err := url.Parse(strings.TrimPrefix(address, "sparse+"))
		switch {
		case address == "registry+https://github.com/rust-lang/crates.io-index":
		case err != nil || u.Scheme != "https" || u.User != nil || u.Host == "":
			foreign[""] = true
		case !defaultLockHosts[u.Host]:
			foreign[u.Host] = true
		}
	}
	host := ""
	for h := range foreign {
		host = h
	}
	if len(foreign) > 1 {
		host = ""
	}
	for i := range pins {
		if len(foreign) > 0 && pins[i].Problem == "" {
			pins[i].Problem, pins[i].gatewayHost = problemOtherSource, host
		}
	}
	if in.eco == EcosystemGem && gemOtherSource.Match(data) {
		pins = append(pins, Package{Ecosystem: in.eco, Name: manifestName, Problem: problemNotRegistry})
	}
	return pins, true
}

// lockAddresses returns the registry, file and git addresses of uv.lock, poetry.lock, Cargo.lock or Gemfile.lock.
func lockAddresses(eco Ecosystem, data []byte) []string {
	var out []string
	if eco == EcosystemGem {
		for _, m := range gemRemote.FindAllStringSubmatch(string(data), -1) {
			out = append(out, m[1])
		}
		return out
	}

	var doc map[string]any
	if toml.Unmarshal(data, &doc) != nil {
		return []string{""}
	}
	var walk func(key string, value any)
	walk = func(key string, value any) {
		switch v := value.(type) {
		case map[string]any:
			for k, child := range v {
				walk(k, child)
			}
		case []map[string]any:
			for _, child := range v {
				walk(key, child)
			}
		case []any:
			for _, child := range v {
				walk(key, child)
			}
		case string:
			if slices.Contains([]string{"registry", "url", "source"}, key) && strings.Contains(v, "://") {
				out = append(out, v)
			}
		}
	}
	walk("", doc)
	return out
}

// withoutPins returns the declared dependencies that need a check of their own when the versions come from pins: the
// ones that have no pin, the ones that do not come from the public registry, and, unless the install is frozen, the
// ones whose range no pin satisfies.
func withoutPins(declared, pins []Package, frozen bool) []Package {
	name := func(p Package) string {
		if p.Ecosystem == EcosystemPyPI {
			return normalizeLockPyPIName(p.Name)
		}
		return p.Name
	}
	pinned := map[string][]string{}
	for _, p := range pins {
		pinned[name(p)] = append(pinned[name(p)], p.Version)
	}
	return slices.DeleteFunc(declared, func(p Package) bool {
		held := frozen && len(pinned[name(p)]) > 0 ||
			slices.ContainsFunc(pinned[name(p)], func(version string) bool { return satisfies(p, version) })
		return (p.Problem == "" || p.gatewayHost != "") && held
	})
}

// satisfies reports whether the locked version answers the declared dependency.
func satisfies(p Package, locked string) bool {
	spec := strings.TrimSpace(cmp.Or(p.Version, p.Spec))
	switch {
	case spec == "" || spec == locked:
		return true
	case p.Ecosystem == EcosystemCargo && spec[0] >= '0' && spec[0] <= '9':
		spec = "^" + spec
	case p.Ecosystem == EcosystemGem:
		spec = strings.ReplaceAll(spec, "~>", "~=")
	}
	r, ok := rangeFor(p.Ecosystem, spec)
	v, parsed := parseVersion(locked)
	return ok && parsed && r.matches(v)
}
