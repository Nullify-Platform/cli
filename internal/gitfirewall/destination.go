package gitfirewall

import (
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/lib"
)

var errDestination = errors.New("cannot verify the Git push destinations")

type localGit struct {
	dir string
}

func (g localGit) read(ctx context.Context, args ...string) ([]byte, int, error) {
	return g.run(ctx, "", 1<<20, args...)
}

// run starts Git with the transports in protocols, which is empty for a command that must not use the network.
func (g localGit) run(ctx context.Context, protocols string, maxOutput int, args ...string) ([]byte, int, error) {
	opts := []string{"--no-pager", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=" + os.DevNull}
	cmd := exec.CommandContext(ctx, gitExecutable(ctx), append(opts, args...)...)
	cmd.Dir = g.dir
	env := slices.DeleteFunc(os.Environ(), func(v string) bool {
		key, _, _ := strings.Cut(v, "=")
		return strings.HasPrefix(strings.ToUpper(key), "NULLIFY_") || strings.EqualFold(key, "GIT_CONFIG")
	})
	cmd.Env = append(env, "GIT_ALLOW_PROTOCOL="+protocols, "GIT_NO_LAZY_FETCH=1", "GIT_TERMINAL_PROMPT=0", "GIT_OPTIONAL_LOCKS=0")
	r, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return nil, -1, errDestination
	}
	data, err := io.ReadAll(io.LimitReader(r, int64(maxOutput)+1))
	if err != nil || len(data) > maxOutput {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, -1, errDestination
	}
	if err := cmd.Wait(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return nil, exit.ExitCode(), errDestination
		}
		return nil, -1, errDestination
	}
	return data, 0, nil
}

const (
	remoteTransports = "https:http:ssh:git:file"
	remoteTimeout    = 30 * time.Second
)

// readable reports whether Git reads from the same place that it pushes to for an address that it already resolved. A
// configuration that names the address itself, or rewrites it again, can point the read at a different repository.
func (g localGit) readable(ctx context.Context, address string) bool {
	if address == "" || strings.HasPrefix(address, "-") || !strings.Contains(address, ":") && !LocalPath(address) {
		return false
	}
	cfg, err := g.settings(ctx)
	if err != nil {
		return false
	}
	return !slices.ContainsFunc(cfg.rewrites, func(r rewrite) bool { return !r.push && strings.HasPrefix(address, r.from) }) &&
		!slices.ContainsFunc(slices.Collect(maps.Keys(cfg.values)), func(key string) bool {
			return strings.HasPrefix(key, "remote."+address+".")
		})
}

// remoteRefs asks an address for its HEAD, its branches and its tags, and the object of each one. The name of a peeled
// tag ends in ^{}. Other refs, such as refs/pull/1/head, are left out because a person with no write access can set them.
func (g localGit) remoteRefs(ctx context.Context, address string) (map[string]string, error) {
	if !g.readable(ctx, address) {
		return nil, errDestination
	}
	ctx, cancel := context.WithTimeout(ctx, remoteTimeout)
	defer cancel()
	data, _, err := g.run(ctx, remoteTransports, maxMetadata, "ls-remote", "--quiet", "--", address)
	if err != nil {
		return nil, err
	}
	refs := map[string]string{}
	for line := range strings.Lines(string(data)) {
		oid, name, ok := strings.Cut(strings.TrimSuffix(line, "\n"), "\t")
		if !ok || !objectID.MatchString(oid) {
			return nil, errDestination
		}
		if name == "HEAD" || strings.HasPrefix(name, "refs/heads/") || strings.HasPrefix(name, "refs/tags/") {
			refs[name] = oid
		}
	}
	return refs, nil
}

// fetch gets the commits of a branch of an address and changes no ref.
func (g localGit) fetch(ctx context.Context, address, branch string) error {
	ctx, cancel := context.WithTimeout(ctx, remoteTimeout)
	defer cancel()
	args := []string{"fetch", "--quiet", "--no-tags", "--no-write-fetch-head", "--no-auto-maintenance", "--no-recurse-submodules", "--refmap=", "--", address, branch}
	_, _, err := g.run(ctx, remoteTransports, maxMetadata, args...)
	return err
}

type rewrite struct {
	push     bool
	from, to string
}

type pushConfig struct {
	values   map[string]string
	rewrites []rewrite
}

func (c *pushConfig) resolveURL(raw string) (string, error) {
	for _, push := range []bool{true, false} {
		longest := -1
		resolved := ""
		for _, rule := range c.rewrites {
			if rule.push != push || !strings.HasPrefix(raw, rule.from) || len(rule.from) < longest {
				continue
			}
			candidate := rule.to + strings.TrimPrefix(raw, rule.from)
			if len(rule.from) == longest && candidate != resolved {
				return "", errDestination
			}
			longest, resolved = len(rule.from), candidate
		}
		if longest >= 0 {
			return resolved, nil
		}
	}
	return raw, nil
}

func (g localGit) settings(ctx context.Context) (*pushConfig, error) {
	raw, code, err := g.read(ctx, "config", "--null", "--get-regexp", `^(branch\..*\.(pushremote|remote)|remote\.pushdefault|remote\..*\.(url|pushurl|vcs|receivepack|uploadpack)|url\..*\.(pushinsteadof|insteadof)|http\..*\.followredirects)$`)
	if err != nil && code != 1 {
		return nil, err
	}
	settings := &pushConfig{values: make(map[string]string)}
	for _, entry := range bytes.Split(raw, []byte{0}) {
		if len(entry) == 0 {
			continue
		}
		key, value, ok := strings.Cut(string(entry), "\n")
		if !ok || strings.ContainsAny(value, "\r\n") || strings.ContainsRune(key, '\r') {
			return nil, errDestination
		}
		if strings.HasPrefix(key, "url.") {
			base, ok := strings.CutSuffix(strings.TrimPrefix(key, "url."), ".pushinsteadof")
			if !ok {
				base = strings.TrimSuffix(strings.TrimPrefix(key, "url."), ".insteadof")
			}
			settings.rewrites = append(settings.rewrites, rewrite{push: ok, from: value, to: base})
		}
		settings.values[key] = value
	}
	return settings, nil
}

func (g localGit) defaultRemote(ctx context.Context, cfg map[string]string) (string, error) {
	raw, code, err := g.read(ctx, "symbolic-ref", "--quiet", "HEAD")
	if err != nil && code != 1 {
		return "", err
	}
	head := strings.TrimSuffix(string(raw), "\n")
	branch, attached := strings.CutPrefix(head, "refs/heads/")
	if attached {
		if value, ok := cfg["branch."+branch+".pushremote"]; ok {
			return value, nil
		}
	}
	if value, ok := cfg["remote.pushdefault"]; ok {
		return value, nil
	}
	if attached {
		if value, ok := cfg["branch."+branch+".remote"]; ok {
			return value, nil
		}
	}
	list, _, err := g.read(ctx, "remote")
	if err != nil {
		return "", err
	}
	remotes := strings.Split(strings.TrimSuffix(string(list), "\n"), "\n")
	if len(remotes) == 1 && remotes[0] != "" {
		return remotes[0], nil
	}
	return "origin", nil
}

func (g localGit) destinations(ctx context.Context, target string) ([]string, error) {
	cfg, err := g.settings(ctx)
	if err != nil {
		return nil, err
	}
	if target == "" {
		target, err = g.defaultRemote(ctx, cfg.values)
		if err != nil {
			return nil, err
		}
	}
	if target == "" || strings.HasPrefix(target, "-") || strings.ContainsAny(target, "\r\n\x00") {
		return nil, errDestination
	}
	for key, value := range cfg.values {
		if key == "remote."+target+".vcs" || key == "remote."+target+".receivepack" ||
			strings.HasPrefix(key, "http.") && strings.HasSuffix(key, ".followredirects") && value != "false" {
			return nil, errDestination
		}
	}
	_, configuredURL := cfg.values["remote."+target+".url"]
	_, configuredPush := cfg.values["remote."+target+".pushurl"]
	if !configuredURL && !configuredPush && strings.Contains(target, ":") {
		resolved, err := cfg.resolveURL(target)
		if err != nil {
			return nil, err
		}
		return []string{resolved}, nil
	}
	if strings.Contains(target, ":") {
		return nil, errDestination
	}
	raw, _, err := g.read(ctx, "remote", "get-url", "--push", "--all", "--", target)
	if err != nil || len(raw) == 0 || raw[len(raw)-1] != '\n' {
		return nil, errDestination
	}
	urls := strings.Split(string(raw[:len(raw)-1]), "\n")
	for _, u := range urls {
		if u == "" || strings.ContainsRune(u, '\r') {
			return nil, errDestination
		}
	}
	return urls, nil
}

// unreadAddress names only the host, because the address can hold a credential.
func unreadAddress(raw string) string {
	const message = "The push address has a form that Nullify does not read"
	remote, ok := lib.ParseRemote(raw)
	if !ok {
		return message + "."
	}
	return message + ": " + remote.Host
}

// LocalPath reports whether a push address is a folder on this computer.
func LocalPath(address string) bool {
	address = strings.TrimPrefix(address, "file://")
	return strings.HasPrefix(address, "./") || strings.HasPrefix(address, "../") ||
		filepath.IsAbs(address) && !strings.HasPrefix(filepath.ToSlash(address), "//")
}

// LocalDestination reports whether every push address of target is a folder on this computer.
func LocalDestination(ctx context.Context, dir, target string) bool {
	git := localGit{dir: dir}
	if LocalPath(target) {
		cfg, err := git.settings(ctx)
		if err != nil {
			return false
		}
		for key := range cfg.values {
			if strings.HasPrefix(key, "remote."+target+".") {
				return false
			}
		}
		address, err := cfg.resolveURL(target)
		return err == nil && LocalPath(address)
	}
	urls, err := git.destinations(ctx, target)
	return err == nil && len(urls) > 0 && !slices.ContainsFunc(urls, func(u string) bool { return !LocalPath(u) })
}

// CheckDestinations resolves all push URLs without starting a transport.
func (p Policy) CheckDestinations(ctx context.Context, dir, target string, single bool) Decision {
	if !p.Destination.Enabled() && !single {
		return Decision{}
	}
	urls, err := (localGit{dir: dir}).destinations(ctx, target)
	if single && (err != nil || len(urls) != 1 || Repository(urls[0]) == "") {
		return Decision{Blocked: true, Findings: []Finding{{"destination", "A Git approval requires one canonical push destination."}}, BlockedRules: []string{"destination"}}
	}
	if !p.Destination.Enabled() {
		return Decision{}
	}
	b := newDecisionBuilder(p, false)
	if err != nil {
		b.add(Finding{"destination", "Cannot verify every Git push destination."}, Off)
		return b.finish()
	}
	for _, raw := range urls {
		repo := Repository(raw)
		if repo == "" {
			b.add(Finding{"destination", unreadAddress(raw)}, Off)
			return b.finish()
		}
		if !approved(repo, p.Owners) {
			b.add(Finding{"destination", "The push destination is outside the approved repository owners."}, Off)
			return b.finish()
		}
	}
	return Decision{}
}
