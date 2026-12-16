package toolchain

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/managed"
)

// Policy sets the versions that an enrolled device can run.
type Policy struct {
	Mode             string   `json:"mode"`
	AutomaticInstall bool     `json:"automaticInstall"`
	DockerEnabled    bool     `json:"dockerEnabled"`
	Tools            []Rule   `json:"tools"`
	RevokedDigests   []string `json:"revokedDigests"`
}

// Rule sets the approved exact versions and major lines of a tool.
type Rule struct {
	Name           string   `json:"name"`
	Versions       []string `json:"versions"`
	DefaultVersion string   `json:"defaultVersion"`
}

var (
	ruleVersionPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	ruleMajorPattern   = regexp.MustCompile(`^(0|[1-9][0-9]*)\.x$`)
	ruleDigestPattern  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	ruleNames          = strings.Fields("apk apt apt-get brew bun bundle bunx cargo choco code composer conda deno dnf docker dotnet gem go gradle helm mamba micromamba mvn node npm npx nuget pdm pip pip3 pipenv pipx pixi pnpm pnpx poetry python terraform uv uvx volta winget yarn yum")
	errToolPolicy      = errors.New("invalid managed tool policy")
)

func (r Rule) matches(v string) bool {
	major, _, _ := strings.Cut(v, ".")
	return len(v) <= 64 && ruleVersionPattern.MatchString(v) && (slices.Contains(r.Versions, v) || slices.Contains(r.Versions, major+".x"))
}

// Validate checks policy limits, version selections and revocations.
func (p Policy) Validate() error {
	if p.Mode != "existing" && p.Mode != "managed" && p.Mode != "locked" || p.Mode == "existing" && p.AutomaticInstall || len(p.Tools) > len(ruleNames) || len(p.RevokedDigests) > 256 {
		return errToolPolicy
	}
	seen := map[string]bool{}
	for _, r := range p.Tools {
		if seen[r.Name] || !slices.Contains(ruleNames, r.Name) || len(r.Versions) == 0 || len(r.Versions) > 32 || !r.matches(r.DefaultVersion) {
			return errToolPolicy
		}
		seen[r.Name] = true
		for i, v := range r.Versions {
			if len(v) > 64 || (!ruleVersionPattern.MatchString(v) && !ruleMajorPattern.MatchString(v)) || slices.Contains(r.Versions[:i], v) {
				return errToolPolicy
			}
		}
	}
	for i, d := range p.RevokedDigests {
		if !ruleDigestPattern.MatchString(d) || slices.Contains(p.RevokedDigests[:i], d) {
			return errToolPolicy
		}
	}
	return nil
}

// Response binds device settings to a tenant policy revision.
type Response struct {
	Revision     int64  `json:"revision"`
	ManagedTools Policy `json:"managedTools"`
}

// Fetch reads the current policy from the trusted machine helper.
func Fetch(ctx context.Context, host string) (Response, error) {
	path, err := managed.PackageHelper()
	if err != nil {
		return Response{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "tool-policy", "--gateway", host)
	cmd.Dir = filepath.Dir(path)
	cmd.Env = helperEnvironment(os.Environ())
	out, err := cmd.StdoutPipe()
	if err != nil {
		return Response{}, err
	}
	if err = cmd.Start(); err != nil {
		return Response{}, err
	}
	const limit = 256 << 10
	b, err := io.ReadAll(io.LimitReader(out, limit+1))
	if err != nil || len(b) > limit {
		cancel()
	}
	if waitErr := cmd.Wait(); err != nil || waitErr != nil || len(b) > limit {
		return Response{}, errors.New("cannot verify managed tool policy. Check machine enrollment and gateway access")
	}
	return parseResponse(b)
}

func parseResponse(b []byte) (Response, error) {
	var resp Response
	if strictJSON(b, &resp) != nil || resp.Revision <= 0 || resp.ManagedTools.Validate() != nil {
		return Response{}, errToolPolicy
	}
	return resp, nil
}

// RuleFor returns the approved versions of a tool.
func (p Policy) RuleFor(name string) (Rule, bool) {
	for _, r := range p.Tools {
		if r.Name == name {
			return r, true
		}
	}
	return Rule{}, false
}

// Allows checks a catalogue entry against the approved versions and revoked digests.
func (p Policy) Allows(name, version, digest string) bool {
	r, ok := p.RuleFor(name)
	return ok && (p.Mode == "managed" || p.Mode == "locked") && (name != "docker" || p.DockerEnabled) && ruleDigestPattern.MatchString(digest) && !slices.Contains(p.RevokedDigests, digest) && r.matches(version)
}

// Names returns the tools supported by device policy.
func Names() []string { return slices.Clone(ruleNames) }

func helperEnvironment(env []string) []string {
	result := []string{}
	for _, entry := range env {
		key, _, _ := strings.Cut(entry, "=")
		switch strings.ToUpper(key) {
		case "HOME", "SYSTEMROOT", "USERPROFILE", "APPDATA", "LOCALAPPDATA":
			result = append(result, entry)
		}
	}
	return result
}
