package managed

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Scopes of a registry setting, from the lowest precedence to the highest.
const (
	ScopeGlobal  = "global"
	ScopeUser    = "user"
	ScopeSite    = "site"
	ScopeProject = "project"
	ScopeEnv     = "environment"
)

// scopeRank orders the scopes: a higher rank wins.
var scopeRank = map[string]int{ScopeGlobal: 0, ScopeUser: 1, ScopeSite: 2, ScopeProject: 3, ScopeEnv: 4}

// Package managers that the audit reads.
const (
	ManagerNPM   = "npm"
	ManagerPNPM  = "pnpm"
	ManagerYarn  = "yarn"
	ManagerPip   = "pip"
	ManagerUV    = "uv"
	ManagerConda = "conda"
)

// Managers are the package managers that the audit reads, in report order.
var Managers = []string{ManagerNPM, ManagerPNPM, ManagerYarn, ManagerPip, ManagerUV, ManagerConda}

// defaultRegistries are the registries that a package manager uses when nothing sets one.
var defaultRegistries = map[string]string{
	ManagerNPM: "https://registry.npmjs.org", ManagerPNPM: "https://registry.npmjs.org", ManagerYarn: "https://registry.yarnpkg.com",
	ManagerPip: "https://pypi.org/simple", ManagerUV: "https://pypi.org/simple", ManagerConda: "https://conda.anaconda.org",
}

// Registry is one registry setting of a package manager.
type Registry struct {
	Manager string `json:"manager"`
	// Source is the file or the environment variable that sets the registry.
	Source string `json:"source"`
	Scope  string `json:"scope"`
	URL    string `json:"url"`
	// Extra is set for an extra index, which the package manager also uses.
	Extra bool `json:"extra,omitempty"`
}

// PackagePaths are the configuration files of the package managers, by manager and scope.
type PackagePaths struct {
	Files []ConfigFile
}

// ConfigFile is one configuration file of a package manager.
type ConfigFile struct {
	Manager string
	Scope   string
	Path    string
}

// DefaultPackagePaths returns the configuration files that npm, pnpm, yarn, pip, uv and conda read on goos, for the
// user with home folder home, in the working folder cwd. env reads the environment.
func DefaultPackagePaths(goos, home, cwd string, env func(string) string) PackagePaths {
	var files []ConfigFile
	add := func(manager, scope string, paths ...string) {
		for _, p := range paths {
			if p != "" {
				files = append(files, ConfigFile{Manager: manager, Scope: scope, Path: p})
			}
		}
	}
	xdg := env("XDG_CONFIG_HOME")
	if xdg == "" {
		xdg = filepath.Join(home, ".config")
	}
	appData := env("APPDATA")
	programData := env("ProgramData")

	npmUser := env("NPM_CONFIG_USERCONFIG")
	if npmUser == "" {
		npmUser = filepath.Join(home, ".npmrc")
	}
	npmGlobal := []string{env("NPM_CONFIG_GLOBALCONFIG")}
	switch goos {
	case "windows":
		npmGlobal = append(npmGlobal, filepath.Join(appData, "npm", "etc", "npmrc"))
	case "darwin":
		npmGlobal = append(npmGlobal, "/usr/local/etc/npmrc", "/opt/homebrew/etc/npmrc", "/etc/npmrc")
	default:
		npmGlobal = append(npmGlobal, "/usr/local/etc/npmrc", "/usr/etc/npmrc", "/etc/npmrc")
	}
	for _, m := range []string{ManagerNPM, ManagerPNPM} {
		add(m, ScopeGlobal, npmGlobal...)
		add(m, ScopeUser, npmUser)
		add(m, ScopeProject, filepath.Join(cwd, ".npmrc"))
	}
	pnpmRC := filepath.Join(xdg, "pnpm", "rc")
	if goos == "darwin" {
		pnpmRC = filepath.Join(home, "Library", "Preferences", "pnpm", "rc")
	}
	add(ManagerPNPM, ScopeUser, pnpmRC)

	add(ManagerYarn, ScopeUser, filepath.Join(home, ".yarnrc"), filepath.Join(home, ".yarnrc.yml"))
	add(ManagerYarn, ScopeProject, filepath.Join(cwd, ".yarnrc"), filepath.Join(cwd, ".yarnrc.yml"))

	pipFile := "pip.conf"
	if goos == "windows" {
		pipFile = "pip.ini"
	}
	switch goos {
	case "windows":
		add(ManagerPip, ScopeGlobal, filepath.Join(programData, "pip", "pip.ini"))
		add(ManagerPip, ScopeUser, filepath.Join(appData, "pip", "pip.ini"))
	case "darwin":
		add(ManagerPip, ScopeGlobal, "/Library/Application Support/pip/pip.conf", "/etc/pip.conf")
		add(ManagerPip, ScopeUser, filepath.Join(home, ".pip", "pip.conf"), filepath.Join(home, "Library", "Application Support", "pip", "pip.conf"),
			filepath.Join(xdg, "pip", "pip.conf"))
	default:
		add(ManagerPip, ScopeGlobal, "/etc/xdg/pip/pip.conf", "/etc/pip.conf")
		add(ManagerPip, ScopeUser, filepath.Join(home, ".pip", "pip.conf"), filepath.Join(xdg, "pip", "pip.conf"))
	}
	if venv := env("VIRTUAL_ENV"); venv != "" {
		add(ManagerPip, ScopeSite, filepath.Join(venv, pipFile))
	}
	add(ManagerPip, ScopeEnv, env("PIP_CONFIG_FILE"))

	switch goos {
	case "windows":
		add(ManagerUV, ScopeGlobal, filepath.Join(programData, "uv", "uv.toml"))
		add(ManagerUV, ScopeUser, filepath.Join(appData, "uv", "uv.toml"))
	default:
		add(ManagerUV, ScopeGlobal, "/etc/xdg/uv/uv.toml", "/etc/uv/uv.toml")
		add(ManagerUV, ScopeUser, filepath.Join(xdg, "uv", "uv.toml"))
	}
	add(ManagerUV, ScopeProject, filepath.Join(cwd, "uv.toml"))

	add(ManagerConda, ScopeGlobal, "/etc/conda/.condarc", "/opt/conda/.condarc")
	add(ManagerConda, ScopeUser, filepath.Join(home, ".condarc"), filepath.Join(xdg, "conda", ".condarc"))
	if prefix := env("CONDA_PREFIX"); prefix != "" {
		add(ManagerConda, ScopeSite, filepath.Join(prefix, ".condarc"))
	}
	return PackagePaths{Files: files}
}

// registryEnv are the environment variables that set a registry, by manager. Extra is set for an extra index.
var registryEnv = []struct {
	manager, name string
	extra         bool
	list          string // the separator of a list of URLs, or ""
}{
	{ManagerNPM, "npm_config_registry", false, ""},
	{ManagerNPM, "NPM_CONFIG_REGISTRY", false, ""},
	{ManagerPNPM, "npm_config_registry", false, ""},
	{ManagerPNPM, "NPM_CONFIG_REGISTRY", false, ""},
	{ManagerYarn, "YARN_NPM_REGISTRY_SERVER", false, ""},
	{ManagerYarn, "YARN_REGISTRY", false, ""},
	{ManagerPip, "PIP_INDEX_URL", false, ""},
	{ManagerPip, "PIP_EXTRA_INDEX_URL", true, " "},
	{ManagerUV, "UV_INDEX_URL", false, ""},
	{ManagerUV, "UV_DEFAULT_INDEX", false, ""},
	{ManagerUV, "UV_EXTRA_INDEX_URL", true, " "},
	{ManagerUV, "UV_INDEX", true, " "},
	{ManagerConda, "CONDA_CHANNELS", false, ","},
}

// ReadRegistries returns every registry that the files of p and the environment set. A file that cannot be read
// returns an error that names it; a missing file is skipped.
func ReadRegistries(p PackagePaths, env func(string) string) ([]Registry, error) {
	var out []Registry
	var errs []error
	for _, f := range p.Files {
		data, err := os.ReadFile(f.Path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("read %s: %w", f.Path, err))
			continue
		}
		for _, r := range parseRegistries(f.Manager, f.Path, data) {
			r.Scope = f.Scope
			out = append(out, r)
		}
	}
	for _, e := range registryEnv {
		value := strings.TrimSpace(env(e.name))
		if value == "" {
			continue
		}
		values := []string{value}
		if e.list != "" {
			values = strings.FieldsFunc(value, func(r rune) bool { return strings.ContainsRune(e.list, r) || r == ' ' })
		}
		for _, v := range values {
			if _, u, ok := strings.Cut(v, "="); ok && e.name == "UV_INDEX" {
				v = u
			}
			out = append(out, Registry{Manager: e.manager, Source: e.name, Scope: ScopeEnv, URL: redactURL(channelURL(e.manager, v)), Extra: e.extra})
		}
	}
	return out, errors.Join(errs...)
}

// urlPattern finds an http or https URL.
var urlPattern = regexp.MustCompile(`https?://[^\s"',\]]+`)

// parseRegistries reads the registry settings of one configuration file.
func parseRegistries(manager, path string, data []byte) []Registry {
	var out []Registry
	add := func(value string, extra bool) {
		for _, u := range urlPattern.FindAllString(value, -1) {
			out = append(out, Registry{Manager: manager, Source: path, URL: redactURL(u), Extra: extra})
		}
	}

	key, alias := "", ""
	inChannels := false
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		raw := scanner.Text()
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		continued := raw != strings.TrimLeft(raw, " \t")
		name, value, hasValue := cutSetting(line)

		switch manager {
		case ManagerNPM, ManagerPNPM:
			if hasValue && (name == "registry" || strings.HasSuffix(name, ":registry")) {
				add(value, name != "registry")
			}
		case ManagerYarn:
			if hasValue && (name == "registry" || name == "npmRegistryServer") {
				add(value, false)
			}
		case ManagerPip:
			switch {
			case hasValue && !continued:
				key = strings.ReplaceAll(name, "_", "-")
				if key == "index-url" || key == "extra-index-url" {
					add(value, key == "extra-index-url")
				}
			case continued && key == "extra-index-url":
				add(line, true)
			default:
				key = ""
			}
		case ManagerUV:
			if hasValue && (name == "index-url" || name == "url") {
				add(value, false)
			}
			if hasValue && name == "extra-index-url" {
				add(value, true)
			}
		case ManagerConda:
			switch {
			case inChannels && strings.HasPrefix(line, "-"):
				out = append(out, Registry{Manager: manager, Source: path, URL: redactURL(channelURL(manager, strings.TrimSpace(strings.TrimPrefix(line, "-"))))})
			case hasValue && name == "channel_alias":
				alias, inChannels = redactURL(strings.TrimRight(value, "/")), false
			case hasValue && (name == "default_channels" || name == "channels"):
				inChannels = value == ""
				for _, v := range strings.Split(strings.Trim(value, "[]"), ",") {
					if v = strings.TrimSpace(v); v != "" {
						out = append(out, Registry{Manager: manager, Source: path, URL: redactURL(channelURL(manager, v))})
					}
				}
			default:
				inChannels = false
			}
		}
	}
	if alias != "" {
		for i, r := range out {
			if rest, ok := strings.CutPrefix(r.URL, defaultRegistries[ManagerConda]+"/"); ok {
				out[i].URL = alias + "/" + rest
			}
		}
	}
	return out
}

// cutSetting splits "name = value", "name: value" and "name value" (yarn v1) settings.
func cutSetting(line string) (name, value string, ok bool) {
	i := strings.IndexByte(line, '=')
	if i < 0 {
		if c := strings.Index(line, ": "); c >= 0 {
			i = c
		} else if strings.HasSuffix(line, ":") {
			i = len(line) - 1
		} else {
			i = strings.IndexAny(line, " \t")
		}
	}
	if i < 0 {
		return "", "", false
	}
	name = strings.Trim(strings.TrimSpace(line[:i]), `"'`)
	value = strings.Trim(strings.TrimSpace(line[i+1:]), `"'`)
	return name, value, true
}

// channelURL returns the URL of a conda channel: the channel itself when it is a URL, or the channel on the public
// conda server.
func channelURL(manager, channel string) string {
	channel = strings.Trim(channel, `"'`)
	if manager != ManagerConda || strings.Contains(channel, "://") {
		return channel
	}
	return defaultRegistries[ManagerConda] + "/" + channel
}

// redacted replaces a credential in a registry URL.
const redacted = "REDACTED"

// tokenPrefixes are the prefixes of access tokens that can be a path segment of a registry URL.
var tokenPrefixes = []string{"npm_", "ghp_", "gho_", "ghs_", "ghu_", "ghr_", "github_pat_", "glpat-", "npfd_"}

// redactURL removes the credentials from a registry URL, so that a report never shows or sends them: the user and
// password before the host, every query value, the fragment, the token of a conda "/t/<token>/" path, the first path
// segment on a Gemfury host, which is the token of "https://npm.fury.io/<token>/<account>/", and every path segment
// that looks like a secret.
func redactURL(raw string) string {
	scheme, rest, ok := strings.Cut(raw, "://")
	if !ok {
		return raw
	}
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	if at := strings.LastIndexByte(rest[:end], '@'); at >= 0 {
		rest = rest[at+1:]
	}

	fragment := ""
	if f := strings.IndexByte(rest, '#'); f >= 0 {
		rest, fragment = rest[:f], "#"+redacted
	}
	query := ""
	if q := strings.IndexByte(rest, '?'); q >= 0 {
		rest, query = rest[:q], rest[q+1:]
	}
	segments := strings.Split(rest, "/")
	for i := 1; i < len(segments); i++ {
		if secretLike(segments[i]) || (segments[i-1] == "t" && i > 1 && segments[i] != "") ||
			(i == 1 && gemfuryHost(segments[0]) && segments[i] != "") {
			segments[i] = redacted
		}
	}
	rest = strings.Join(segments, "/")
	if query == "" {
		return scheme + "://" + rest + fragment
	}
	params := strings.Split(query, "&")
	for i, param := range params {
		params[i] = redacted
		if name, _, ok := strings.Cut(param, "="); ok {
			params[i] = name + "=" + redacted
		}
	}
	return scheme + "://" + rest + "?" + strings.Join(params, "&") + fragment
}

// gemfuryHost reports whether a host, with or without a port, is fury.io or a host under it.
func gemfuryHost(host string) bool {
	if h, _, ok := strings.Cut(host, ":"); ok {
		host = h
	}
	host = strings.ToLower(host)
	return host == "fury.io" || strings.HasSuffix(host, ".fury.io")
}

// secretLike reports whether a path segment looks like a secret: it starts with a known token prefix, or it is a
// random-looking string of at least 16 letters and digits.
func secretLike(segment string) bool {
	for _, prefix := range tokenPrefixes {
		if strings.HasPrefix(segment, prefix) && len(segment) >= len(prefix)+16 {
			return true
		}
	}
	if len(segment) < 16 {
		return false
	}
	var letters, digits int
	counts := map[rune]int{}
	for _, r := range segment {
		switch {
		case r >= '0' && r <= '9':
			digits++
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
			letters++
		case strings.ContainsRune("-_.~", r):
		default:
			return false
		}
		counts[r]++
	}
	if letters < 2 || digits < 2 {
		return false
	}
	entropy := 0.0
	for _, n := range counts {
		p := float64(n) / float64(len(segment))
		entropy -= p * math.Log2(p)
	}
	return entropy >= 3
}

// RegistryHost returns the host of a registry URL, without a port.
func RegistryHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// Effective returns, for manager, the registries that the package manager uses: the main registry of the highest
// scope, and every extra index. With no setting it returns the public default. shadowed lists the lower-scope
// settings of the main registry that the effective one overrides.
func Effective(registries []Registry, manager string) (used []Registry, shadowed []Registry) {
	if manager == ManagerConda {
		return effectiveChannels(registries)
	}
	var main *Registry
	for i, r := range registries {
		if r.Manager != manager {
			continue
		}
		if r.Extra {
			used = append(used, r)
			continue
		}
		if main == nil || scopeRank[r.Scope] >= scopeRank[main.Scope] {
			if main != nil && main.URL != r.URL {
				shadowed = append(shadowed, *main)
			}
			main = &registries[i]
		} else if main.URL != r.URL {
			shadowed = append(shadowed, r)
		}
	}
	if main == nil {
		return append([]Registry{{Manager: manager, Source: "default", Scope: ScopeGlobal, URL: defaultRegistries[manager]}}, used...), shadowed
	}
	return append([]Registry{*main}, used...), shadowed
}

// effectiveChannels returns the conda channels of the highest scope that sets any, because conda uses every channel
// of that list, and the channels of lower scopes as shadowed.
func effectiveChannels(registries []Registry) (used []Registry, shadowed []Registry) {
	top := -1
	for _, r := range registries {
		if r.Manager == ManagerConda {
			top = max(top, scopeRank[r.Scope])
		}
	}
	if top < 0 {
		return []Registry{{Manager: ManagerConda, Source: "default", Scope: ScopeGlobal, URL: defaultRegistries[ManagerConda]}}, nil
	}
	for _, r := range registries {
		switch {
		case r.Manager != ManagerConda:
		case scopeRank[r.Scope] == top:
			used = append(used, r)
		default:
			shadowed = append(shadowed, r)
		}
	}
	return used, shadowed
}
