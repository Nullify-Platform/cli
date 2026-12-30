package lsp

import (
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
)

const (
	packagesTimeout = time.Minute
	maxDependencies = 500
	maxBatch        = 200
	maxAdvisories   = 10
	verdictTTL      = 10 * time.Minute
	failureTTL      = time.Minute
)

// batchEcosystems maps an ecosystem to its name in the package lookup.
var batchEcosystems = map[pkgpolicy.Ecosystem]string{
	pkgpolicy.EcosystemNPM: "npm", pkgpolicy.EcosystemPyPI: "pypi", pkgpolicy.EcosystemGo: "go", pkgpolicy.EcosystemCargo: "crates.io",
}

// dependency is a direct dependency that a manifest adds or changes. line counts from 0.
type dependency struct {
	pkg pkgpolicy.Package
	// version is the exact version, or the lowest version of the range. It is empty when the manifest names none.
	version string
	line    int
}

// changedDependencies returns the dependencies of the manifest text that are new or changed since base. A nil base is
// a new file. It returns nil for a file that is no manifest, and for a manifest that cannot be read, such as a half
// typed one.
func changedDependencies(rel, text string, base *string) []dependency {
	switch strings.ToLower(path.Base(rel)) {
	case "package-lock.json", "npm-shrinkwrap.json":
		return nil
	}
	if !pkgpolicy.IsManifest(rel) || installedFolder(rel) {
		return nil
	}
	var before []byte
	if base != nil {
		before = []byte(*base)
	}
	pkgs, err := pkgpolicy.ManifestChanges(rel, before, []byte(text))
	if err != nil {
		return nil
	}

	lines := splitLines(text)
	var out []dependency
	for _, p := range pkgs {
		if p.Problem != "" || len(out) == maxDependencies {
			continue
		}
		if line := dependencyLine(lines, p.Name, p.Spec); line >= 0 {
			out = append(out, dependency{pkg: p, version: lowestVersion(p), line: line})
		}
	}
	return out
}

// installedFolder reports whether a manifest belongs to a package that a package manager installed.
func installedFolder(rel string) bool {
	return slices.ContainsFunc(strings.Split(rel, "/"), func(part string) bool {
		return part == "node_modules" || part == "vendor" || part == "site-packages"
	})
}

var separators = regexp.MustCompile(`[-_.]+`)

// dependencyLine returns the line that names the package, or -1. A line that also holds the version wins, because a
// manifest can use the name of a package for something else.
func dependencyLine(lines []string, name, spec string) int {
	parts := separators.Split(strings.ToLower(name), -1)
	for i, p := range parts {
		parts[i] = regexp.QuoteMeta(p)
	}
	word, err := regexp.Compile(`(?:^|[^a-z0-9_.@/-])` + strings.Join(parts, `[-_.]+`) + `(?:$|[^a-z0-9_./-])`)
	if err != nil {
		return -1
	}

	version := strings.ToLower(strings.TrimLeft(spec, "=^~<>! v"))
	first := -1
	for i, line := range lines {
		line = strings.ToLower(line)
		if trimmed := strings.TrimSpace(line); strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") || !word.MatchString(line) {
			continue
		}
		if strings.Contains(line, version) {
			return i
		}
		if first < 0 {
			first = i
		}
	}
	return first
}

var lowerBound = regexp.MustCompile(`^(?:\^|~=|~>|~|>=|==|=)?\s*v?(\d[0-9A-Za-z.+-]*)$`)

// lowestVersion returns the version that the manifest pins, or the lowest version that its range allows.
func lowestVersion(p pkgpolicy.Package) string {
	if p.Version != "" {
		return p.Version
	}
	for part := range strings.SplitSeq(p.Spec, ",") {
		m := lowerBound.FindStringSubmatch(strings.TrimSpace(part))
		if m == nil {
			continue
		}
		version := strings.TrimRight(strings.TrimSuffix(strings.TrimSuffix(m[1], ".x"), ".*"), ".")
		if p.Ecosystem == pkgpolicy.EcosystemNPM || p.Ecosystem == pkgpolicy.EcosystemCargo {
			for strings.Count(version, ".") < 2 && !strings.ContainsAny(version, "-+") {
				version += ".0"
			}
		}
		return version
	}
	return ""
}

func (d dependency) label() string {
	return oneLine(strings.TrimSpace(d.pkg.Name+" "+d.version), 200)
}

// key names the check of the dependency. A pinned version has its own key, because only it has a policy decision.
func (d dependency) key() string {
	return strings.Join([]string{string(d.pkg.Ecosystem), foldName(d.pkg.Ecosystem, d.pkg.Name), d.pkg.Spec, d.version}, "\x00")
}

func foldName(e pkgpolicy.Ecosystem, name string) string {
	if e == pkgpolicy.EcosystemPyPI {
		return separators.ReplaceAllString(strings.ToLower(name), "-")
	}
	return name
}

// verdict is what the user sees for a dependency. Level 0 means that there is nothing to show.
type verdict struct {
	level   int
	message string
	until   time.Time
}

// verdictCache keeps the answers for the dependencies of one organisation, so that typing in a manifest asks about
// each version once.
type verdictCache struct {
	mu   sync.Mutex
	byID map[string]verdict
}

func (c *verdictCache) get(owner string, d dependency) (verdict, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.byID[owner+"\x00"+d.key()]
	return v, ok
}

func (c *verdictCache) missing(owner string, deps []dependency) []dependency {
	return slices.DeleteFunc(slices.Clone(deps), func(d dependency) bool {
		v, ok := c.get(owner, d)
		return ok && time.Now().Before(v.until)
	})
}

func (c *verdictCache) put(owner string, d dependency, v verdict) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.byID == nil {
		c.byID = map[string]verdict{}
	}
	c.byID[owner+"\x00"+d.key()] = v
}

func (c *verdictCache) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.byID = nil
}

// checkPackages asks for the known problems and the policy decision of each dependency. An error is a failure to
// read one of them. The verdicts then say which packages were not checked, and are asked again soon.
func checkPackages(parent context.Context, session Session, deps []dependency) ([]verdict, error) {
	ctx, cancel := context.WithTimeout(parent, packagesTimeout)
	defer cancel()

	var (
		wg                 sync.WaitGroup
		known              map[string]models.EndpointsBatchQueryDependencyResult
		policy             map[string]pkgpolicy.Verdict
		readErr, policyErr error
	)
	wg.Go(func() { known, readErr = lookUp(ctx, session.Client, deps) })
	wg.Go(func() { policy, policyErr = policyVerdicts(ctx, session.Policy, deps) })
	wg.Wait()
	if err := parent.Err(); err != nil {
		return nil, err
	}

	err := errors.Join(readErr, policyErr)
	until := time.Now().Add(verdictTTL)
	if err != nil {
		until = time.Now().Add(failureTTL)
	}
	out := make([]verdict, len(deps))
	for i, d := range deps {
		out[i] = unchecked(d)
		if r, ok := known[lookUpKey(batchEcosystems[d.pkg.Ecosystem], d.pkg.Name, d.version)]; ok && d.version != "" {
			out[i] = intelligence(d, r)
		}
		if v, ok := policy[lookUpKey(string(d.pkg.Ecosystem), d.pkg.Name, d.pkg.Version)]; ok {
			out[i] = withPolicy(out[i], d, v)
		}
		out[i].until = until
	}
	return out, err
}

func lookUpKey(ecosystem, name, version string) string {
	if ecosystem == "pypi" {
		name = foldName(pkgpolicy.EcosystemPyPI, name)
	}
	return ecosystem + "\x00" + name + "\x00" + version
}

func lookUp(ctx context.Context, c *api.Client, deps []dependency) (map[string]models.EndpointsBatchQueryDependencyResult, error) {
	var packages []models.EndpointsBatchQueryDependencyPackage
	for _, d := range deps {
		if ecosystem, ok := batchEcosystems[d.pkg.Ecosystem]; ok && d.version != "" {
			packages = append(packages, models.EndpointsBatchQueryDependencyPackage{Ecosystem: ecosystem, Name: d.pkg.Name, Version: d.version})
		}
	}

	out := map[string]models.EndpointsBatchQueryDependencyResult{}
	for chunk := range slices.Chunk(packages, maxBatch) {
		answer, err := c.CreateScpmDependenciesQueryBatch(ctx, api.CreateScpmDependenciesQueryBatchInput{Packages: chunk})
		if err != nil {
			return out, err
		}
		for _, r := range answer.Results {
			out[lookUpKey(value(r.Ecosystem), value(r.Name), value(r.Version))] = r
		}
	}
	return out, nil
}

// policyVerdicts returns the policy decision of each pinned dependency.
func policyVerdicts(ctx context.Context, checker *pkgpolicy.Checker, deps []dependency) (map[string]pkgpolicy.Verdict, error) {
	var pinned []pkgpolicy.Package
	for _, d := range deps {
		if d.pkg.Version != "" {
			pinned = append(pinned, d.pkg)
		}
	}
	out := map[string]pkgpolicy.Verdict{}
	if checker == nil || len(pinned) == 0 {
		return out, nil
	}
	var err error
	for _, v := range checker.CheckBatch(ctx, pinned).Verdicts {
		if v.Status == pkgpolicy.StatusUnchecked {
			err = fmt.Errorf("%w: %s", pkgpolicy.ErrFirewall, v.Problem)
			continue
		}
		out[lookUpKey(string(v.Package.Ecosystem), v.Package.Name, v.Package.Version)] = v
	}
	return out, err
}

func value[T any](p *T) T {
	if p == nil {
		var zero T
		return zero
	}
	return *p
}

// withPolicy adds a policy decision that is not allow. It never names the rule.
func withPolicy(known verdict, d dependency, v pkgpolicy.Verdict) verdict {
	if v.Status != pkgpolicy.StatusBlocked {
		return known
	}
	level, action := levelError, "blocks"
	switch v.EnforcementTier {
	case pkgpolicy.TierWarn:
		level, action = levelWarning, "warns about"
	case pkgpolicy.TierAudit:
		level, action = levelInformation, "records the use of"
	}
	text := fmt.Sprintf("Your organisation's package firewall %s %s.", action, d.label())
	if v.Reason != "" {
		text += " " + strings.TrimSuffix(capitalize(oneLine(v.Reason, 300)), ".") + "."
	}
	if known.level > 0 && known.level <= levelWarning {
		level = min(level, known.level)
		text += " " + known.message
	}
	return verdict{level: level, message: text}
}

func unchecked(d dependency) verdict {
	why := "Nullify did not return a result for it"
	if d.version == "" {
		why = "the manifest names no version to check"
	}
	if batchEcosystems[d.pkg.Ecosystem] == "" {
		return verdict{}
	}
	return verdict{level: levelHint, message: fmt.Sprintf("Nullify could not check %s: %s.", d.label(), why)}
}

// intelligence turns the answer of the package lookup into what the user sees. Only a package with a complete
// analysis is clean.
func intelligence(d dependency, r models.EndpointsBatchQueryDependencyResult) verdict {
	name := d.label()
	if d.pkg.Version == "" {
		name += " (the lowest version the range allows)"
	}
	reason := ""
	if text := oneLine(value(r.AllowlistReason), 200); text != "" {
		reason = ": " + text
	}
	allowed := ""
	if value(r.Allowlisted) {
		allowed = " Your organisation allowlists it" + reason + "."
	}
	status := value(r.AnalysisStatus)

	switch {
	case value(r.IsMalicious):
		return verdict{level: levelError, message: fmt.Sprintf("Nullify flags %s as malicious. Do not install it.", name)}
	case value(r.IdentityMismatch):
		return verdict{level: levelWarning, message: fmt.Sprintf("The artifact of %s does not match what its registry publishes. Check where it comes from.", d.label())}
	case len(r.Vulnerabilities) > 0:
		return vulnerable(name, allowed, r.Vulnerabilities)
	case value(r.MalwareVerdict) == "suspicious":
		return verdict{level: levelWarning, message: fmt.Sprintf("Nullify flags %s as suspicious. Check it before you install it.%s", name, allowed)}
	case value(r.Allowlisted):
		return verdict{level: levelInformation, message: fmt.Sprintf("Your organisation allowlists %s%s.", d.label(), reason)}
	case !value(r.Found) || status == "" || status == "unknown" || status == "none":
		return verdict{level: levelInformation, message: fmt.Sprintf("Nullify has not analysed %s yet, so it is not known to be safe.", name)}
	case status != "complete":
		return verdict{level: levelInformation, message: fmt.Sprintf("Nullify is still analysing %s.", name)}
	case value(r.MalwareVerdict) == "inconclusive":
		return verdict{level: levelInformation, message: fmt.Sprintf("Nullify found signals in %s that nobody has reviewed yet, so it is not known to be safe.", name)}
	case value(r.AdvisoriesUnavailable):
		return verdict{level: levelInformation, message: fmt.Sprintf("Nullify found no malware in %s, but vulnerability data was not available.", name)}
	}
	return verdict{}
}

func vulnerable(name, allowed string, vulns []models.EndpointsBatchQueryVulnInfo) verdict {
	level := levelWarning
	var details strings.Builder
	for i, v := range vulns {
		severity := strings.ToUpper(oneLine(string(value(v.Severity)), 20))
		if value(v.IsKev) || severity == "CRITICAL" || severity == "HIGH" {
			level = levelError
		}
		if i >= maxAdvisories {
			continue
		}
		line := strings.TrimSpace(value(v.AdvisoryID) + " " + severity)
		if value(v.IsKev) {
			line += ", known exploited"
		}
		if fixed := value(v.FixedVersion); fixed != "" {
			line += ", fixed in " + fixed
		}
		details.WriteString("\n" + oneLine(line, 160))
	}
	word := "vulnerabilities"
	if len(vulns) == 1 {
		word = "vulnerability"
	}
	return verdict{level: level, message: fmt.Sprintf("%s has %d known %s.%s%s", name, len(vulns), word, allowed, details.String())}
}
