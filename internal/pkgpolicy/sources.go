package pkgpolicy

import (
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

var (
	npmRegistrySetting = regexp.MustCompile(`(?im)(?:^[ \t"']*(@[^:\s"']+):)?registr(?:y|ies)\w*["']?\s*[=:\s]\s*["']?([^\s"']*)`)
	npmOtherSetting    = regexp.MustCompile(`(?im)install\.scopes|^\s*npmScopes\b|^\s*(?:user|global)config\s*=`)
	npmEnvironment     = regexp.MustCompile(`(?i)^(?:npm_config_|pnpm_config_|yarn_|bun_config_)`)
	npmConfigPath      = regexp.MustCompile(`(?i)^npm_config_(?:user|global)config$`)
	npmRCPath          = regexp.MustCompile(`(?i)^yarn_rc_filename$`)
	pypiSetting        = regexp.MustCompile(`(?im)^\s*(?:global\.|install\.)?(?:extra[-_]|default[-_])?index(?:[-_]url)?\s*=|^\s*(?:find[-_]links|no[-_]index)\b|` +
		`^\s*\[+\s*(?:tool\.(?:uv|poetry|pdm)\.)?(?:index|source|repositories)\b|^\s*pypi\.`)
	pypiEnvironment = regexp.MustCompile(`(?i)^(?:pip|uv|pdm|pipenv|poetry)_\w*(?:index|find_links|pypi|repositories|config_file)`)
)

var publicNPMHosts = map[string]bool{"registry.npmjs.org": true, "registry.yarnpkg.com": true}

// PublicSources reads the package manager settings of the folder dir, the user and the machine, and returns whether a
// package comes from the default public registry. A package for which the settings name another registry, or settings
// that cannot be read, are not public, so that a private name never goes to a public registry.
func PublicSources(dir string) func(Package) bool {
	npmScopes, npm := npmRegistries(dir)
	pypi := pypiPublic(dir)
	return func(p Package) bool {
		switch p.Ecosystem {
		case EcosystemNPM:
			scope, _, scoped := strings.Cut(p.Name, "/")
			return npm && (!scoped || !npmScopes[strings.ToLower(scope)])
		case EcosystemPyPI:
			return pypi
		}
		return false
	}
}

// CommandSources returns PublicSources for every folder that an install command works in. dir is the folder that the
// command runs in, and a flag such as --prefix can name another one.
func CommandSources(command, dir string) func(Package) bool {
	s := scan{dir: dir}
	s.shell(command, 0)

	sources := []func(Package) bool{PublicSources(dir)}
	for _, target := range s.targets {
		switch {
		case strings.Contains(target, dynamicWord):
			return func(Package) bool { return false }
		case filepath.IsAbs(target):
			sources = append(sources, PublicSources(target))
		default:
			sources = append(sources, PublicSources(filepath.Join(dir, target)))
		}
	}
	return func(p Package) bool {
		return !slices.ContainsFunc(sources, func(public func(Package) bool) bool { return !public(p) })
	}
}

// npmRegistries returns the scopes that have a registry of their own. ok is false when every package can come from
// another registry.
func npmRegistries(dir string) (scopes map[string]bool, ok bool) {
	files := ancestorFiles(dir, npmConfigFiles...)
	if home, err := os.UserHomeDir(); err == nil {
		for _, name := range homeConfigs {
			files = append(files, filepath.Join(home, filepath.FromSlash(name)))
		}
	}
	files = append(files, "/etc/npmrc", "/usr/local/etc/npmrc")
	if npm, err := exec.LookPath("node"); err == nil {
		files = append(files, filepath.Join(filepath.Dir(npm), "..", "etc", "npmrc"))
	}

	var env []string
	for _, entry := range os.Environ() {
		key, value, _ := strings.Cut(entry, "=")
		switch {
		case npmRCPath.MatchString(key):
			return nil, false
		case npmConfigPath.MatchString(key):
			files = append(files, value)
		case npmEnvironment.MatchString(key):
			env = append(env, entry)
		}
	}
	text, readable := readSettings(files)
	if !readable || npmOtherSetting.MatchString(text) {
		return nil, false
	}

	scopes = map[string]bool{}
	for _, m := range npmRegistrySetting.FindAllStringSubmatch(text+"\n"+strings.Join(env, "\n"), -1) {
		u, err := url.Parse(m[2])
		public := err == nil && publicNPMHosts[u.Host]
		switch {
		case m[1] != "":
			scopes[strings.ToLower(m[1])] = scopes[strings.ToLower(m[1])] || !public
		case !public:
			return nil, false
		}
	}
	return scopes, true
}

func pypiPublic(dir string) bool {
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if pypiEnvironment.MatchString(key) {
			return false
		}
	}

	files := ancestorFiles(dir, "pyproject.toml", "uv.toml", "pdm.toml", "poetry.toml")
	if home, err := os.UserHomeDir(); err == nil {
		for _, name := range []string{".pip/pip.conf", ".config/pip/pip.conf", "Library/Application Support/pip/pip.conf",
			"pip/pip.ini", "AppData/Roaming/pip/pip.ini", "AppData/Roaming/uv/uv.toml", ".config/uv/uv.toml",
			".config/pypoetry/config.toml", "Library/Application Support/pypoetry/config.toml",
			".config/pdm/config.toml", "Library/Application Support/pdm/config.toml"} {
			files = append(files, filepath.Join(home, filepath.FromSlash(name)))
		}
	}
	if config := os.Getenv("XDG_CONFIG_HOME"); config != "" {
		files = append(files, filepath.Join(config, "pip", "pip.conf"), filepath.Join(config, "uv", "uv.toml"))
	}
	if venv := os.Getenv("VIRTUAL_ENV"); venv != "" {
		files = append(files, filepath.Join(venv, "pip.conf"), filepath.Join(venv, "pip.ini"))
	}
	files = append(files, "/etc/pip.conf", "/etc/xdg/pip/pip.conf", "/Library/Application Support/pip/pip.conf", "/etc/uv/uv.toml")
	text, readable := readSettings(files)
	return readable && !pypiSetting.MatchString(text)
}

func ancestorFiles(dir string, names ...string) []string {
	var files []string
	for {
		for _, name := range names {
			files = append(files, filepath.Join(dir, name))
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return files
		}
		dir = parent
	}
}

// readSettings joins the files that exist. ok is false when one of them cannot be read.
func readSettings(files []string) (text string, ok bool) {
	var b strings.Builder
	for _, file := range files {
		info, err := os.Stat(file)
		if err != nil && os.IsNotExist(err) || err == nil && info.IsDir() {
			continue
		}
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxInstallBytes {
			return "", false
		}
		data, err := os.ReadFile(file)
		if err != nil {
			return "", false
		}
		b.Write(data)
		b.WriteByte('\n')
	}
	return b.String(), true
}
