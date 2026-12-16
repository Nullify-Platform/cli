package gitfirewall

import (
	"bytes"
	"encoding/json"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/nullify-platform/cli/internal/pkgpolicy"
)

type npmLock struct {
	LockfileVersion int
	Packages        map[string]*npmEntry
}

type npmEntry struct {
	Name, Version, Resolved, Integrity                                                string
	Link, InBundle                                                                    bool
	Dependencies, DevDependencies, OptionalDependencies, PeerDependencies             map[string]string
	Overrides, Resolutions, BundleDependencies, BundledDependencies, Workspaces, PNPM json.RawMessage
}

func (p npmEntry) declarations() []map[string]string {
	return []map[string]string{p.Dependencies, p.DevDependencies, p.OptionalDependencies, p.PeerDependencies}
}

func (p npmEntry) unsupported() bool {
	return p.Overrides != nil || p.Resolutions != nil || p.BundleDependencies != nil || p.BundledDependencies != nil || p.Workspaces != nil || p.PNPM != nil
}

var (
	exactSemver = regexp.MustCompile("^(?:0|[1-9][0-9]{0,15})[.](?:0|[1-9][0-9]{0,15})[.](?:0|[1-9][0-9]{0,15})(?:-[0-9A-Za-z.-]{1,80})?(?:[+][0-9A-Za-z.-]{1,80})?$")
	npmName     = regexp.MustCompile("^(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$")
)

func npmLockName(base string) bool {
	return base == "package-lock.json" || base == "npm-shrinkwrap.json"
}

func decodeNPMLock(data []byte) npmLock {
	var lock npmLock
	if !dependencyJSON(data, &lock) || (lock.LockfileVersion != 2 && lock.LockfileVersion != 3) {
		return npmLock{}
	}
	return lock
}

func dependencyJSON(data []byte, target any) bool {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '{' || !utf8.Valid(data) || !json.Valid(data) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	return uniqueJSON(d, 0) && json.Unmarshal(data, target) == nil
}

func uniqueJSON(d *json.Decoder, depth int) bool {
	if depth > 100 {
		return false
	}
	t, err := d.Token()
	if err != nil {
		return false
	}
	if t != json.Delim('{') && t != json.Delim('[') {
		return true
	}
	keys := map[string]bool{}
	for d.More() {
		if t == json.Delim('{') {
			key, err := d.Token()
			name, ok := key.(string)
			name = strings.ToLower(name)
			if err != nil || !ok || keys[name] {
				return false
			}
			keys[name] = true
		}
		if !uniqueJSON(d, depth+1) {
			return false
		}
	}
	_, err = d.Token()
	return err == nil
}

func changedNPMManifest(c Change, lock npmLock, gateway string) dependencyFile {
	var old, cur npmEntry
	if !dependencyJSON(c.After, &cur) {
		return dependencyFile{incomplete: true}
	}
	d := dependencyFile{packages: map[string]artifact{}, incomplete: cur.unsupported()}
	if c.OldOID != "" && !dependencyJSON(c.Before, &old) {
		d.incomplete = true
		old = npmEntry{}
	}
	root := lock.Packages[""]
	for i, deps := range cur.declarations() {
		for name, spec := range deps {
			if previous, ok := old.declarations()[i][name]; ok && previous == spec {
				continue
			}
			key := "node_modules/" + name
			resolved := lock.Packages[key]
			if root != nil && len(spec) <= 512 && spec != "" && root.declarations()[i][name] == spec && resolved != nil && pkgpolicy.MatchesNPMVersion(spec, resolved.Version) {
				d.addNPM(key, name, resolved, gateway)
				continue
			}
			d.incomplete = true
			if validNPMCoordinate(name, spec) {
				d.packages[key+"@"+spec] = artifact{coordinate: coordinate{"npm", name, spec}}
			}
		}
	}
	return d
}

func lockedNPMArtifacts(lock npmLock, gateway string) dependencyFile {
	d := dependencyFile{packages: map[string]artifact{}, incomplete: lock.Packages[""] == nil}
	for key, entry := range lock.Packages {
		if len(key) > 2048 || entry == nil || entry.Link || entry.InBundle {
			d.incomplete = true
			continue
		}
		if key != "" {
			index := strings.LastIndex(key, "node_modules/")
			if index < 0 || (index != 0 && key[index-1] != '/') || path.Clean(key) != key || strings.HasPrefix(key, "../") || strings.HasPrefix(key, "/") {
				d.incomplete = true
				continue
			}
			d.addNPM(key, key[index+len("node_modules/"):], entry, gateway)
		}
		if entry.unsupported() {
			d.incomplete = true
		}
		for _, deps := range entry.declarations() {
			for name, spec := range deps {
				if !satisfiesLock(lock, key, name, spec) {
					d.incomplete = true
				}
			}
		}
	}
	return d
}

func satisfiesLock(lock npmLock, parent, name, spec string) bool {
	if !npmName.MatchString(name) || len(name) > 214 || len(spec) > 512 || spec == "" {
		return false
	}
	for {
		entry := lock.Packages[path.Join(parent, "node_modules", name)]
		if entry != nil {
			return pkgpolicy.MatchesNPMVersion(spec, entry.Version)
		}
		if parent == "" {
			return false
		}
		i := strings.LastIndex(parent, "node_modules/")
		if i < 0 {
			return false
		}
		parent = strings.TrimSuffix(parent[:i], "/")
	}
}

func validNPMCoordinate(name, version string) bool {
	return len(name) <= 214 && npmName.MatchString(name) && exactSemver.MatchString(version)
}

func (d *dependencyFile) addNPM(key, name string, entry *npmEntry, gateway string) {
	if !validNPMCoordinate(name, entry.Version) || entry.Name != "" && entry.Name != name {
		d.incomplete = true
		return
	}
	a := artifact{coordinate: coordinate{"npm", name, entry.Version}}
	file := "/" + name + "/-/" + path.Base(name) + "-" + entry.Version + ".tgz"
	switch {
	case entry.Resolved == "":
		d.incomplete = true
	case entry.Resolved == "https://registry.npmjs.org"+file:
		a.host = "registry.npmjs.org"
		a.resolved = entry.Resolved
	case gateway != "" && entry.Resolved == "https://"+gateway+"/npm"+file:
		a.resolved = entry.Resolved
	default:
		d.foreign = true
		return
	}
	if entry.Integrity != "" {
		algorithm, digest, _ := strings.Cut(entry.Integrity, "-")
		size := map[string]int{"sha256": 32, "sha384": 48, "sha512": 64}[algorithm]
		if size == 0 || !validDigest(digest, size) {
			d.incomplete = true
		} else {
			a.integrity = entry.Integrity
		}
	}
	d.packages[key] = a
}
