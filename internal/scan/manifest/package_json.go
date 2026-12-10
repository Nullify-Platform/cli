package manifest

// package.json parser. A manifest names version ranges, not the installed versions, so this parser is used only for
// a package.json whose lockfile did not change in the same commit range. It reads "dependencies",
// "devDependencies" and "optionalDependencies". A range that starts at one version, such as "1.2.3", "^1.2.3",
// "~1.2.3" or ">=1.2.3", gives that version. Any other range, such as "*", "latest" or a git URL, gives an entry
// with an empty version, so the caller can say that it cannot analyse it.

import (
	"encoding/json"
	"strings"
)

type PackageJSON struct{}

func NewPackageJSON() Parser { return &PackageJSON{} }

func (p *PackageJSON) Name() string { return "package.json" }

func (p *PackageJSON) Matches(path string) bool {
	return HasSuffixI(path, "package.json")
}

type packageJSONFile struct {
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
}

func (p *PackageJSON) Parse(data []byte, path string) ([]Entry, error) {
	var file packageJSONFile
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, err
	}
	out := []Entry{}
	for _, deps := range []map[string]string{file.Dependencies, file.DevDependencies, file.OptionalDependencies} {
		for name, spec := range deps {
			out = append(out, Entry{Ecosystem: EcosystemNPM, Name: name, Version: rangeStart(spec), File: path, Direct: true})
		}
	}
	return out, nil
}

// rangeStart returns the version that an npm range starts at, or "" when the range does not name one version.
func rangeStart(spec string) string {
	spec = strings.TrimSpace(spec)
	for _, prefix := range []string{">=", "^", "~", "=", "v"} {
		spec = strings.TrimPrefix(spec, prefix)
	}
	spec = strings.TrimSpace(spec)

	parts := strings.Split(spec, ".")
	if len(parts) != 3 {
		return ""
	}
	for i, part := range parts {
		if i == 2 {
			part, _, _ = strings.Cut(part, "-")
		}
		if part == "" || strings.Trim(part, "0123456789") != "" {
			return ""
		}
	}
	return spec
}

// IsManifest reports a manifest that names version ranges, as opposed to a lockfile that names installed versions.
func IsManifest(path string) bool {
	return HasSuffixI(path, "package.json")
}
