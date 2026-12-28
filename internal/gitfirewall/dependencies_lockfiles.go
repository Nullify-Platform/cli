package gitfirewall

import (
	"encoding/hex"
	"net/url"
	"path"
	"strings"

	"github.com/nullify-platform/cli/internal/scan/manifest"
	"github.com/pelletier/go-toml/v2"
	"golang.org/x/mod/modfile"
	"gopkg.in/yaml.v3"
)

var (
	pypiVersionRe = dependencyPattern(`^[0-9][0-9a-zA-Z._+!-]{0,127}$`)
	gemNameRe     = dependencyPattern(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	gemVersionRe  = dependencyPattern(`^[0-9][0-9A-Za-z._-]{0,127}$`)
	gemSpecLineRe = dependencyPattern(`^    ([A-Za-z0-9][A-Za-z0-9_.-]*) \(([^()\s]+)\)$`)
)

func validateSubresourceIntegrity(integrity string) bool {
	algorithm, digest, ok := strings.Cut(integrity, "-")
	if !ok {
		return false
	}
	size := map[string]int{"sha256": 32, "sha384": 48, "sha512": 64}[algorithm]
	return size > 0 && validDigest(digest, size)
}

func validateHexHash(hash string) bool {
	algo, digest, ok := strings.Cut(hash, ":")
	if !ok {
		return false
	}
	wantLen := map[string]int{"sha256": 64, "sha384": 96, "sha512": 128}[strings.ToLower(algo)]
	if wantLen == 0 || len(digest) != wantLen {
		return false
	}
	_, err := hex.DecodeString(digest)
	return err == nil
}

func normalizePyPIName(name string) string {
	return pipSeparator().ReplaceAllString(strings.ToLower(strings.TrimSpace(name)), "-")
}

func allowedNPMRegistryHost(rawURL, gateway string) (host string, ok bool) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" {
		return "", false
	}
	h := strings.ToLower(u.Hostname())
	switch {
	case h == "registry.npmjs.org" || h == "registry.yarnpkg.com":
		return h, true
	case gateway != "" && strings.EqualFold(h, gateway):
		return "", true
	default:
		return "", false
	}
}

func allowedPyPIRegistryURL(rawURL, gateway string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" {
		return false
	}
	h := strings.ToLower(u.Hostname())
	if h == "pypi.org" || h == "pypi.python.org" || h == "files.pythonhosted.org" || h == "download.pytorch.org" {
		return true
	}
	return gateway != "" && strings.EqualFold(h, gateway)
}

func allowedRubyGemsRemote(rawURL, gateway string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" {
		return false
	}
	h := strings.ToLower(u.Hostname())
	if h == "rubygems.org" {
		return true
	}
	return gateway != "" && strings.EqualFold(h, gateway)
}

// pnpmLock parses pnpm-lock.yaml (v5, v6, and v9).
func (d *dependencyFile) pnpmLock(data []byte, gateway string) {
	var doc struct {
		LockfileVersion any `yaml:"lockfileVersion"`
		Packages        map[string]struct {
			Name       string `yaml:"name"`
			Version    string `yaml:"version"`
			Resolution struct {
				Integrity string `yaml:"integrity"`
				Tarball   string `yaml:"tarball"`
				Directory string `yaml:"directory"`
				Type      string `yaml:"type"`
			} `yaml:"resolution"`
		} `yaml:"packages"`
	}
	if yaml.Unmarshal(data, &doc) != nil || doc.LockfileVersion == nil {
		d.incomplete = true
		return
	}
	for key, entry := range doc.Packages {
		if entry.Resolution.Directory != "" || entry.Resolution.Type == "directory" {
			continue
		}
		if entry.Resolution.Type == "git" || strings.HasPrefix(key, "git+") || strings.HasPrefix(key, "github:") {
			d.foreign = true
			continue
		}
		name, version, ok := parsePNPMKey(key, entry.Name, entry.Version)
		if !ok || !validNPMCoordinate(name, version) {
			d.incomplete = true
			continue
		}
		a := artifact{coordinate: coordinate{manifest.EcosystemNPM.String(), name, version}}
		if entry.Resolution.Tarball != "" {
			host, ok := allowedNPMRegistryHost(entry.Resolution.Tarball, gateway)
			if !ok {
				d.foreign = true
				continue
			}
			a.host = host
			a.resolved = entry.Resolution.Tarball
		} else {
			file := "/" + name + "/-/" + path.Base(name) + "-" + version + ".tgz"
			a.host = "registry.npmjs.org"
			a.resolved = "https://registry.npmjs.org" + file
		}
		if entry.Resolution.Integrity != "" {
			if validateSubresourceIntegrity(entry.Resolution.Integrity) {
				a.integrity = entry.Resolution.Integrity
			} else {
				d.incomplete = true
			}
		}
		d.packages[key] = a
	}
}

func parsePNPMKey(key, fallbackName, fallbackVersion string) (name, version string, ok bool) {
	s := strings.TrimPrefix(strings.TrimSpace(key), "/")
	// Strip peer dependency suffix, e.g. "pkg@1.2.3(react@18.2.0)" or "/pkg/1.2.3_react@18.2.0".
	if idx := strings.IndexByte(s, '('); idx >= 0 {
		s = s[:idx]
	}
	if idx := strings.IndexByte(s, '_'); idx >= 0 {
		// Only strip suffix after version separator in v5/v6 keys like "/a/1.0.0_b@2.0.0".
		slashOrAt := strings.LastIndexAny(s[:idx], "/@")
		if slashOrAt >= 0 && strings.Contains(s[idx+1:], "@") {
			s = s[:idx]
		}
	}
	if s == "" {
		return "", "", false
	}

	// v6/v9 form: "lodash@4.17.21" or "@scope/pkg@1.2.3"
	if at := strings.LastIndexByte(s, '@'); at > 0 {
		n, v := s[:at], s[at+1:]
		if validNPMCoordinate(n, v) {
			return n, v, true
		}
	}

	// v5 form: "lodash/4.17.21" or "@scope/pkg/1.2.3"
	if slash := strings.LastIndexByte(s, '/'); slash > 0 {
		n, v := s[:slash], s[slash+1:]
		if validNPMCoordinate(n, v) {
			return n, v, true
		}
	}

	if fallbackName != "" && fallbackVersion != "" && validNPMCoordinate(fallbackName, fallbackVersion) {
		return fallbackName, fallbackVersion, true
	}
	return "", "", false
}

// yarnLock parses both Yarn Classic (v1) and Yarn Berry (v2+/YAML) lockfiles.
func (d *dependencyFile) yarnLock(data []byte, gateway string) {
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	if strings.Contains(text, "\n__metadata:") || strings.HasPrefix(strings.TrimSpace(text), "__metadata:") {
		d.yarnBerryLock(data, gateway)
		return
	}
	d.yarnClassicLock(text, gateway)
}

func (d *dependencyFile) yarnBerryLock(data []byte, gateway string) {
	var raw map[string]yaml.Node
	if yaml.Unmarshal(data, &raw) != nil || len(raw) == 0 {
		d.incomplete = true
		return
	}
	foundMeta := false
	for key, node := range raw {
		if key == "__metadata" {
			foundMeta = true
			continue
		}
		var entry struct {
			Version    string `yaml:"version"`
			Resolution string `yaml:"resolution"`
			Checksum   string `yaml:"checksum"`
		}
		if node.Decode(&entry) != nil || entry.Resolution == "" {
			d.incomplete = true
			continue
		}
		if strings.Contains(entry.Resolution, "@workspace:") || strings.Contains(entry.Resolution, "@portal:") || strings.Contains(entry.Resolution, "@link:") {
			continue
		}
		if strings.Contains(entry.Resolution, "@git") || strings.Contains(entry.Resolution, "@https:") || strings.Contains(entry.Resolution, "@http:") {
			d.foreign = true
			continue
		}
		name, version, ok := parseYarnBerryResolution(entry.Resolution, entry.Version)
		if !ok || !validNPMCoordinate(name, version) {
			d.incomplete = true
			continue
		}
		a := artifact{
			coordinate: coordinate{manifest.EcosystemNPM.String(), name, version},
			host:       "registry.npmjs.org",
			resolved:   "https://registry.npmjs.org/" + name + "/-/" + path.Base(name) + "-" + version + ".tgz",
		}
		if entry.Checksum != "" {
			// Berry checksums are either "<cacheKey>/<hex>" or hex SHA-512.
			_, hexPart, hasSlash := strings.Cut(entry.Checksum, "/")
			if !hasSlash {
				hexPart = entry.Checksum
			}
			if len(hexPart) == 128 {
				if _, err := hex.DecodeString(hexPart); err == nil {
					a.integrity = "sha512:" + hexPart
				}
			} else if validateSubresourceIntegrity(entry.Checksum) {
				a.integrity = entry.Checksum
			}
		}
		d.packages[entry.Resolution] = a
	}
	if !foundMeta {
		d.incomplete = true
	}
}

func parseYarnBerryResolution(res, fallbackVersion string) (name, version string, ok bool) {
	// e.g. "lodash@npm:4.17.21" or "@scope/pkg@npm:1.2.3"
	idx := strings.Index(res, "@npm:")
	if idx <= 0 {
		return "", "", false
	}
	name = res[:idx]
	version = res[idx+len("@npm:"):]
	if version == "" {
		version = fallbackVersion
	}
	return name, version, validNPMCoordinate(name, version)
}

func (d *dependencyFile) yarnClassicLock(text, gateway string) {
	lines := strings.Split(text, "\n")
	var header, version, resolved, integrity string
	sawEntry := false

	flush := func() {
		if header == "" {
			return
		}
		defer func() { header, version, resolved, integrity = "", "", "", "" }()
		sawEntry = true
		name, ok := parseYarnClassicName(header)
		if !ok || !validNPMCoordinate(name, version) {
			d.incomplete = true
			return
		}
		a := artifact{coordinate: coordinate{manifest.EcosystemNPM.String(), name, version}}
		if resolved != "" {
			cleanResolved, _, _ := strings.Cut(resolved, "#")
			host, allowed := allowedNPMRegistryHost(cleanResolved, gateway)
			if !allowed {
				d.foreign = true
				return
			}
			a.host = host
			a.resolved = cleanResolved
		}
		if integrity != "" {
			if validateSubresourceIntegrity(integrity) {
				a.integrity = integrity
			} else {
				d.incomplete = true
			}
		}
		d.packages[name+"@"+version+"#"+resolved] = a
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
			} else {
				d.incomplete = true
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
			case "integrity":
				integrity = val
			}
		}
	}
	flush()
	if !sawEntry {
		d.incomplete = true
	}
}

func parseYarnClassicName(header string) (string, bool) {
	// Header may list multiple comma-separated descriptors: `"@scope/pkg@^1.0.0", "@scope/pkg@^1.2.0"`
	first, _, _ := strings.Cut(header, ",")
	first = strings.Trim(strings.TrimSpace(first), `"`)
	at := strings.LastIndexByte(first, '@')
	if at <= 0 {
		return "", false
	}
	name := first[:at]
	return name, npmName().MatchString(name)
}

// uvLock parses uv.lock (TOML).
func (d *dependencyFile) uvLock(data []byte, gateway string) {
	var lock struct {
		Version int `toml:"version"`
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
			Sdist struct {
				URL  string `toml:"url"`
				Hash string `toml:"hash"`
			} `toml:"sdist"`
			Wheels []struct {
				URL  string `toml:"url"`
				Hash string `toml:"hash"`
			} `toml:"wheels"`
		} `toml:"package"`
	}
	if toml.Unmarshal(data, &lock) != nil || lock.Version < 1 || len(lock.Package) == 0 {
		d.incomplete = true
		return
	}
	for _, entry := range lock.Package {
		if entry.Source.Virtual != "" || entry.Source.Editable != "" || entry.Source.Directory != "" {
			continue
		}
		if entry.Source.Git != "" || entry.Source.URL != "" || entry.Source.Path != "" {
			d.foreign = true
			continue
		}
		if entry.Source.Registry == "" {
			d.incomplete = true
			continue
		}
		if !allowedPyPIRegistryURL(entry.Source.Registry, gateway) {
			d.foreign = true
			continue
		}
		name := normalizePyPIName(entry.Name)
		if name == "" || !pypiVersionRe().MatchString(entry.Version) {
			d.incomplete = true
			continue
		}
		a := artifact{coordinate: coordinate{manifest.EcosystemPyPI.String(), name, entry.Version}}
		hash := entry.Sdist.Hash
		if hash == "" && len(entry.Wheels) > 0 {
			hash = entry.Wheels[0].Hash
		}
		if hash != "" {
			if validateHexHash(hash) {
				a.integrity = strings.ToLower(hash)
			} else {
				d.incomplete = true
			}
		}
		d.packages[name+"@"+entry.Version] = a
	}
}

// poetryLock parses poetry.lock (TOML, v1 & v2).
func (d *dependencyFile) poetryLock(data []byte, gateway string) {
	var lock struct {
		Package []struct {
			Name    string `toml:"name"`
			Version string `toml:"version"`
			Source  struct {
				Type string `toml:"type"`
				URL  string `toml:"url"`
			} `toml:"source"`
			Files []struct {
				File string `toml:"file"`
				Hash string `toml:"hash"`
			} `toml:"files"`
		} `toml:"package"`
		Metadata struct {
			LockVersion string `toml:"lock-version"`
			Files       map[string][]struct {
				File string `toml:"file"`
				Hash string `toml:"hash"`
			} `toml:"files"`
		} `toml:"metadata"`
	}
	if toml.Unmarshal(data, &lock) != nil || lock.Metadata.LockVersion == "" || len(lock.Package) == 0 {
		d.incomplete = true
		return
	}
	for _, entry := range lock.Package {
		switch strings.ToLower(entry.Source.Type) {
		case "":
		case "directory", "file":
			continue
		case "legacy":
			if !allowedPyPIRegistryURL(entry.Source.URL, gateway) {
				d.foreign = true
				continue
			}
		default:
			d.foreign = true
			continue
		}
		name := normalizePyPIName(entry.Name)
		if name == "" || !pypiVersionRe().MatchString(entry.Version) {
			d.incomplete = true
			continue
		}
		a := artifact{coordinate: coordinate{manifest.EcosystemPyPI.String(), name, entry.Version}}
		hash := ""
		if len(entry.Files) > 0 {
			hash = entry.Files[0].Hash
		} else if metaFiles := lock.Metadata.Files[entry.Name]; len(metaFiles) > 0 {
			hash = metaFiles[0].Hash
		}
		if hash != "" {
			if validateHexHash(hash) {
				a.integrity = strings.ToLower(hash)
			} else {
				d.incomplete = true
			}
		}
		d.packages[name+"@"+entry.Version] = a
	}
}

// goMod parses go.mod via golang.org/x/mod/modfile.
func (d *dependencyFile) goMod(data []byte) {
	file, err := modfile.Parse("go.mod", data, nil)
	if err != nil {
		d.incomplete = true
		return
	}
	for _, req := range file.Require {
		if !goModule().MatchString(req.Mod.Path) || strings.Contains(req.Mod.Path, "..") || !strings.HasPrefix(req.Mod.Version, "v") {
			d.incomplete = true
			continue
		}
		a := artifact{coordinate: coordinate{manifest.EcosystemGo.String(), req.Mod.Path, req.Mod.Version}}
		d.packages[req.Mod.Path+"@"+req.Mod.Version] = a
	}
	for _, repl := range file.Replace {
		if repl.New.Version == "" {
			// Local filesystem replace (e.g. "./submod") has no external package version.
			continue
		}
		if !goModule().MatchString(repl.New.Path) || strings.Contains(repl.New.Path, "..") || !strings.HasPrefix(repl.New.Version, "v") {
			d.incomplete = true
			continue
		}
		a := artifact{coordinate: coordinate{manifest.EcosystemGo.String(), repl.New.Path, repl.New.Version}}
		d.packages[repl.New.Path+"@"+repl.New.Version] = a
	}
}

// gemfileLock parses Bundler Gemfile.lock files.
func (d *dependencyFile) gemfileLock(data []byte, gateway string) {
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	section := ""
	inSpecs := false
	sawSection := false
	remoteOK := true

	for _, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			inSpecs = false
			continue
		}
		if !strings.HasPrefix(raw, " ") && !strings.HasPrefix(raw, "\t") {
			section = trimmed
			inSpecs = false
			sawSection = true
			remoteOK = true
			if section == "GIT" {
				d.foreign = true
			}
			continue
		}
		if section != "GEM" {
			continue
		}
		if strings.HasPrefix(raw, "  remote:") {
			remote := strings.TrimSpace(strings.TrimPrefix(raw, "  remote:"))
			if !allowedRubyGemsRemote(remote, gateway) {
				d.foreign = true
				remoteOK = false
			}
			continue
		}
		if raw == "  specs:" {
			inSpecs = true
			continue
		}
		if !inSpecs || !remoteOK {
			continue
		}
		// Sub-dependencies are indented 6+ spaces; top-level resolved gems are indented 4 spaces.
		if strings.HasPrefix(raw, "      ") {
			continue
		}
		m := gemSpecLineRe().FindStringSubmatch(raw)
		if m == nil {
			continue
		}
		name, rawVer := m[1], m[2]
		// Strip platform suffix if present, e.g. "1.16.5-arm64-darwin" -> "1.16.5".
		version := rawVer
		if dash := strings.IndexByte(rawVer, '-'); dash > 0 {
			base := rawVer[:dash]
			if gemVersionRe().MatchString(base) && isGemPlatform(rawVer[dash+1:]) {
				version = base
			}
		}
		if !gemNameRe().MatchString(name) || !gemVersionRe().MatchString(version) {
			d.incomplete = true
			continue
		}
		a := artifact{coordinate: coordinate{manifest.EcosystemRubyGems.String(), name, version}}
		d.packages[name+"@"+version] = a
	}
	if !sawSection {
		d.incomplete = true
	}
}

func isGemPlatform(suffix string) bool {
	lower := strings.ToLower(suffix)
	for _, plat := range []string{"darwin", "linux", "mingw", "mswin", "java", "x86", "arm64", "aarch64", "universal"} {
		if strings.Contains(lower, plat) {
			return true
		}
	}
	return false
}
