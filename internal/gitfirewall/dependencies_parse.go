package gitfirewall

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/nullify-platform/cli/internal/scan/manifest"
	"github.com/pelletier/go-toml/v2"
)

type dependencyFile struct {
	packages            map[string]artifact
	incomplete, foreign bool
}

type workspace struct {
	commit, dir string
}

const maxDependencyFile = 8 << 20

func changedArtifacts(ctx context.Context, changes []Change, policy Policy, gateway string) ([]occurrence, []Finding) {
	locks := make(map[workspace]npmLock)
	var items []occurrence
	var findings []Finding
	for _, c := range changes {
		if ctx.Err() != nil {
			return items, findings
		}
		name := strings.ToLower(path.Base(c.Path))
		if !npmLockName(name) || c.NewOID == "" || len(c.After) > maxDependencyFile {
			continue
		}
		k := workspace{c.Commit, path.Dir(c.Path)}
		if _, duplicate := locks[k]; duplicate {
			findings = append(findings, Finding{Rule: "incomplete", Message: dependencyLocation(c) + " has competing npm locks"})
		}
		locks[k] = decodeNPMLock(c.After)
	}
	for _, c := range changes {
		if ctx.Err() != nil {
			break
		}
		base := strings.ToLower(path.Base(c.Path))
		if !dependencyPath(c.Path, base) {
			continue
		}
		where := dependencyLocation(c)
		if c.NewOID == "" {
			findings = append(findings, Finding{Rule: "incomplete", Message: where + " removed dependency evidence"})
			continue
		}
		if c.After == nil || len(c.After) > maxDependencyFile || len(c.Before) > maxDependencyFile {
			findings = append(findings, Finding{Rule: "incomplete", Message: where + " has missing or oversized dependency evidence"})
			continue
		}
		lock := locks[workspace{c.Commit, path.Dir(c.Path)}]
		var before, after dependencyFile
		if base == "package.json" {
			after = changedNPMManifest(c, lock, gateway)
		} else {
			after = parseDependencyFile(base, c.After, lock, gateway)
			if c.OldOID != "" {
				before = parseDependencyFile(base, c.Before, npmLock{}, gateway)
			}
		}
		if before.incomplete || before.foreign || after.incomplete || len(before.packages) > 0 && len(after.packages) == 0 || c.OldOID != "" && c.Before == nil {
			findings = append(findings, Finding{Rule: "incomplete", Message: where + " has unsupported or unresolved dependencies. Check the manifest, lockfile and registry settings"})
		}
		if after.foreign {
			findings = append(findings, Finding{Rule: "incomplete", Message: where + " has an unverified package source"})
			if enabledDependencyRule(policy.Integrity) {
				findings = append(findings, Finding{Rule: "integrity", Message: where + " uses an unexpected artifact source"})
			}
		}
		for _, key := range slices.Sorted(maps.Keys(after.packages)) {
			a := after.packages[key]
			if before.packages[key] == a {
				continue
			}
			if len(items) >= 20000 {
				return items, append(findings, Finding{Rule: "incomplete", Message: "dependency changes exceed the push limit"})
			}
			items = append(items, occurrence{artifact: a, location: where})
		}
	}
	return items, findings
}

func dependencyPattern(pattern string) func() *regexp.Regexp {
	return sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(pattern) })
}

var safeDependencyPath = dependencyPattern("^[A-Za-z0-9_./-]{1,200}$")

func dependencyLocation(c Change) string {
	file := c.Path
	if !safeDependencyPath().MatchString(file) {
		file = "dependency file"
	}
	if objectID.MatchString(c.Commit) {
		return c.Commit[:12] + " " + file
	}
	return file
}

func dependencyPath(file, base string) bool {
	if pkgpolicy.IsManifest(file) || pkgpolicy.IsPackageConfig(file) || strings.HasSuffix(base, ".lock") || strings.HasSuffix(base, ".lockb") {
		return true
	}
	switch base {
	case "go.sum", "go.work", "go.work.sum", "pnpm-lock.yaml", "pnpm-workspace.yaml", "deno.json", "deno.jsonc", "setup.py", "setup.cfg", "composer.json", "pom.xml", "packages.lock.json", "packages.config", "nuget.config", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts", "gradle.lockfile", "libs.versions.toml", "mix.exs", "pubspec.yaml", "package.swift", "package.resolved", "podfile", "cartfile.resolved", "constraints.txt", "conda-lock.yml", "dockerfile", "containerfile":
		return true
	}
	return strings.HasPrefix(base, "dockerfile.") || strings.HasSuffix(base, ".dockerfile") || strings.HasSuffix(base, ".csproj") || strings.HasSuffix(base, ".fsproj") || strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".in")
}

func parseDependencyFile(name string, data []byte, lock npmLock, gateway string) dependencyFile {
	if npmLockName(name) {
		if lock.Packages == nil {
			lock = decodeNPMLock(data)
		}
		return lockedNPMArtifacts(lock, gateway)
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return dependencyFile{incomplete: true}
	}
	out := dependencyFile{packages: map[string]artifact{}}
	switch {
	case strings.HasPrefix(name, "requirements") && strings.HasSuffix(name, ".txt"), name == "constraints.txt":
		out.requirements(data)
	case name == "go.sum" || name == "go.work.sum":
		out.moduleSums(data)
	case name == "go.mod":
		out.goMod(data)
	case name == "cargo.lock":
		out.cargoLock(data)
	case name == "pnpm-lock.yaml":
		out.pnpmLock(data, gateway)
	case name == "yarn.lock":
		out.yarnLock(data, gateway)
	case name == "uv.lock":
		out.uvLock(data, gateway)
	case name == "poetry.lock":
		out.poetryLock(data, gateway)
	case name == "gemfile.lock":
		out.gemfileLock(data, gateway)
	default:
		out.incomplete = true
	}
	return out
}

var (
	pipPin       = dependencyPattern(`^([A-Za-z0-9][A-Za-z0-9._-]{0,199})[ \t]*==[ \t]*([0-9][0-9a-zA-Z._+!-]{0,127})(?:[ \t]+--hash=sha256:([a-fA-F0-9]{64}))?$`)
	pipSeparator = dependencyPattern("[-_.]+")
	goModule     = dependencyPattern("^[a-zA-Z0-9][a-zA-Z0-9._+~/-]{0,255}$")
	crateName    = dependencyPattern("^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
)

func (d *dependencyFile) requirements(data []byte) {
	for raw := range strings.SplitSeq(string(data), "\n") {
		line, _, _ := strings.Cut(raw, "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		m := pipPin().FindStringSubmatch(line)
		if m == nil {
			d.incomplete = true
			continue
		}
		name := pipSeparator().ReplaceAllString(strings.ToLower(m[1]), "-")
		a := artifact{coordinate: coordinate{manifest.EcosystemPyPI.String(), name, m[2]}}
		if m[3] != "" {
			a.integrity = "sha256:" + m[3]
		}
		d.packages[line] = a
	}
}

func validDigest(encoded string, size int) bool {
	if len(encoded) != base64.StdEncoding.EncodedLen(size) {
		return false
	}
	data, err := base64.StdEncoding.Strict().DecodeString(encoded)
	return err == nil && len(data) == size
}

func (d *dependencyFile) moduleSums(data []byte) {
	for line := range strings.SplitSeq(string(data), "\n") {
		parts := strings.Fields(line)
		if len(parts) == 0 {
			continue
		}
		if len(parts) != 3 || !goModule().MatchString(parts[0]) || strings.Contains(parts[0], "..") || !strings.HasPrefix(parts[2], "h1:") || !validDigest(parts[2][3:], 32) {
			d.incomplete = true
			continue
		}
		v, metadata := strings.CutSuffix(parts[1], "/go.mod")
		if !strings.HasPrefix(v, "v") || !exactSemver().MatchString(v[1:]) {
			d.incomplete = true
			continue
		}
		a := artifact{coordinate: coordinate{manifest.EcosystemGo.String(), parts[0], v}}
		if !metadata {
			a.integrity = parts[2]
		}
		d.packages[line] = a
	}
}

func (d *dependencyFile) cargoLock(data []byte) {
	var lock struct {
		Version int
		Package []struct{ Name, Version, Source, Checksum string }
	}
	if toml.Unmarshal(data, &lock) != nil || lock.Version < 3 || lock.Version > 4 || len(lock.Package) == 0 {
		d.incomplete = true
		return
	}
	for _, entry := range lock.Package {
		if entry.Source == "" {
			d.incomplete = true
			continue
		}
		if entry.Source != "registry+https://github.com/rust-lang/crates.io-index" {
			d.foreign = true
			continue
		}
		if !crateName().MatchString(entry.Name) || !exactSemver().MatchString(entry.Version) {
			d.incomplete = true
			continue
		}
		a := artifact{coordinate: coordinate{manifest.EcosystemCargo.String(), entry.Name, entry.Version}}
		if _, err := hex.DecodeString(entry.Checksum); err == nil && len(entry.Checksum) == 64 {
			a.integrity = "sha256:" + entry.Checksum
		} else {
			d.incomplete = true
		}
		d.packages[entry.Name+"@"+entry.Version+"#"+entry.Checksum] = a
	}
}
