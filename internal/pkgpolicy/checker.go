package pkgpolicy

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/nullify-platform/cli/internal/chat"
	"golang.org/x/sync/errgroup"
)

// Default public registries.
const (
	DefaultNPMRegistry = "https://registry.npmjs.org"
	DefaultPyPI        = "https://pypi.org"
	DefaultConda       = "https://api.anaconda.org"
)

// checkTimeout bounds one check of all the packages of a command or manifest change.
const checkTimeout = 20 * time.Second

// policyProbeName and policyProbeVersion hit the backend canary fast path without loading full registry snapshots.
const (
	policyProbeName    = "nullify-pkgfirewall-canary"
	policyProbeVersion = "1.0.0"
)

// maxPackages bounds one launcher batch or one interactive check.
const maxPackages = 50

// gatewayBatches bounds the concurrent batches that this device asks its gateway about.
const gatewayBatches = 4

// batchConcurrency bounds concurrent explainer requests during lockfile batch audits.
const batchConcurrency = 8

// Config configures a Checker.
type Config struct {
	// Gateway pins package checks to the system enrollment.
	Gateway string
	// Explainer reads the organisation's policy. nil: every covered package is "could not check".
	Explainer Explainer
	// UserAgent is the User-Agent header of the registry requests.
	UserAgent string
	// RegistryClient reads the public registries. nil: a client with a 10 second timeout.
	RegistryClient *http.Client
	// NPMRegistry, PyPI and Conda opt into version resolution for the specified registries.
	NPMRegistry, PyPI, Conda string
	// DenyUnchecked refuses a package that could not be checked, as the organisation's managed settings
	// requiredGuardrails.packagePolicyUnavailable "deny" ask. False lets the user decide.
	DenyUnchecked bool
}

// Checker checks packages against the organisation's package policy. It is safe for concurrent use.
type Checker struct {
	gateway          string
	explicitRegistry map[Ecosystem]bool
	explainer        Explainer
	userAgent        string
	registry         *http.Client
	npmURL           string
	pypiURL          string
	condaURL         string
	// denyUnchecked refuses a package that could not be checked.
	denyUnchecked bool

	// noted is set after a report told the user that the organisation has no package policy.
	noted atomic.Bool
}

// NewChecker returns a Checker.
func NewChecker(cfg Config) *Checker {
	c := &Checker{
		gateway: cfg.Gateway,
		explicitRegistry: map[Ecosystem]bool{
			EcosystemNPM:   cfg.NPMRegistry != "",
			EcosystemPyPI:  cfg.PyPI != "",
			EcosystemConda: cfg.Conda != "",
		},
		explainer: cfg.Explainer, userAgent: cfg.UserAgent,
		registry: cfg.RegistryClient, npmURL: cfg.NPMRegistry, pypiURL: cfg.PyPI, condaURL: cfg.Conda,
		denyUnchecked: cfg.DenyUnchecked || cfg.Gateway != "",
	}
	if c.registry == nil {
		c.registry = &http.Client{Timeout: 10 * time.Second}
	}
	if c.npmURL == "" {
		c.npmURL = DefaultNPMRegistry
	}
	if c.pypiURL == "" {
		c.pypiURL = DefaultPyPI
	}
	if c.condaURL == "" {
		c.condaURL = DefaultConda
	}
	if c.userAgent == "" {
		c.userAgent = "Nullify-CLI"
	}
	c.npmURL, c.pypiURL, c.condaURL = strings.TrimRight(c.npmURL, "/"), strings.TrimRight(c.pypiURL, "/"), strings.TrimRight(c.condaURL, "/")
	return c
}

// Status is the result for one package.
type Status int

const (
	// StatusAllowed: the policy allows the version.
	StatusAllowed Status = iota
	// StatusNotCovered: the policy does not cover the ecosystem, such as jsr.
	StatusNotCovered
	// StatusNoPolicy: the organisation has no package policy.
	StatusNoPolicy
	// StatusUnchecked: the package could not be checked.
	StatusUnchecked
	// StatusUnverified: the package comes from a git host, a URL or an archive, which the policy cannot verify.
	StatusUnverified
	// StatusBlocked: the policy blocks or hides the version.
	StatusBlocked
)

// Verdict is the result for one package.
type Verdict struct {
	Package Package
	Status  Status
	// Resolved says where the version came from when the command or manifest did not pin it.
	Resolved        string
	Action          string
	Rule            string
	Reason          string
	RetryAfter      *time.Time
	Requestable     bool
	Overridable     bool
	EnforcementTier EnforcementTier
	OpenRequest     *OpenRequest
	// Problem is why the package could not be checked.
	Problem string
}

// Outcome is the result of a whole check.
type Outcome int

const (
	// OutcomeAllowed: nothing is blocked and every covered package was checked.
	OutcomeAllowed Outcome = iota
	// OutcomeUnchecked: a package could not be checked, so the user decides.
	OutcomeUnchecked
	// OutcomeBlocked: the policy blocks a package.
	OutcomeBlocked
)

// Report is the result of one check.
type Report struct {
	Verdicts []Verdict
	// NoPolicyNote is set on the first report of the Checker for an organisation with no package policy.
	NoPolicyNote bool
	// DenyUnchecked is set when the organisation refuses a package that could not be checked.
	DenyUnchecked bool
}

// Outcome returns what the chat does with the report. It follows Ruling: deny blocks, unknown asks the user, and
// warn and allow run. An unknown ruling blocks when DenyUnchecked is set.
func (r Report) Outcome() Outcome {
	switch r.Ruling() {
	case RulingDeny:
		return OutcomeBlocked
	case RulingWarn:
		if r.DenyUnchecked {
			return OutcomeBlocked
		}
	case RulingUnknown:
		if r.DenyUnchecked {
			return OutcomeBlocked
		}
		return OutcomeUnchecked
	}
	return OutcomeAllowed
}

// CheckCommand checks the packages that a shell command installs when it runs in the folder dir, as ParseCommandIn
// reads them. An empty dir is a folder that is not known. ok is false when the command installs no named package.
func (c *Checker) CheckCommand(ctx context.Context, command, dir string) (Report, bool) {
	pkgs, ok := InstallPackages(command, dir, false)
	if !ok {
		return Report{}, false
	}
	return c.Check(ctx, pkgs), true
}

// CheckManifest checks the dependencies that a change to a manifest adds or changes, and a change to the registry,
// index or channel of a manifest or of a package manager configuration file, such as .npmrc. before is nil for a new
// file. ok is false when path is neither, or the change adds and changes no dependency and no registry, index or
// channel.
func (c *Checker) CheckManifest(ctx context.Context, path string, before, after []byte) (Report, bool) {
	if !IsManifest(path) && !IsPackageConfig(path) {
		return Report{}, false
	}
	pkgs, err := ManifestChanges(path, before, after)
	if err != nil {
		return Report{DenyUnchecked: c.denyUnchecked, Verdicts: []Verdict{{Package: Package{Name: path}, Status: StatusUnchecked,
			Problem: err.Error()}}}, true
	}
	if len(pkgs) == 0 {
		return Report{}, false
	}
	if IsLockfile(path) && len(pkgs) > maxPackages {
		ctx, cancel := context.WithTimeout(ctx, checkTimeout)
		defer cancel()
		return c.CheckBatch(ctx, pkgs), true
	}
	return c.Check(ctx, pkgs), true
}

// Check checks the packages in one command or manifest change.
func (c *Checker) Check(ctx context.Context, pkgs []Package) Report {
	return c.CheckManager(ctx, pkgs, "")
}

// CheckBatch checks an arbitrarily large set of packages (such as a full lockfile audit),
// deduplicating entries, chunking batches larger than maxPackages, and bounding concurrency.
func (c *Checker) CheckBatch(ctx context.Context, pkgs []Package) Report {
	rep := Report{DenyUnchecked: c.denyUnchecked}
	if len(pkgs) == 0 {
		return rep
	}

	unique := dedupePackages(slices.Clone(pkgs))
	for i, p := range unique {
		unique[i] = c.preparePackage(p)
	}

	verdicts := make([]Verdict, len(unique))
	for start := 0; start < len(unique); start += maxPackages {
		end := min(start+maxPackages, len(unique))
		chunk := unique[start:end]

		chunkCtx, cancel := context.WithTimeout(ctx, checkTimeout)
		if c.gateway != "" {
			chunkVerdicts := c.deviceChecks(chunkCtx, chunk, "")
			copy(verdicts[start:end], chunkVerdicts)
		} else {
			g, gctx := errgroup.WithContext(chunkCtx)
			g.SetLimit(batchConcurrency)
			for i, p := range chunk {
				idx := start + i
				pkg := p
				g.Go(func() error {
					verdicts[idx] = c.checkOne(gctx, pkg)
					return nil
				})
			}
			_ = g.Wait()
		}
		cancel()
	}

	rep.Verdicts = verdicts
	if c.gateway == "" {
		c.markNoPolicy(ctx, rep.Verdicts)
	}
	sort.SliceStable(rep.Verdicts, func(i, j int) bool { return rep.Verdicts[i].Status > rep.Verdicts[j].Status })

	for _, v := range rep.Verdicts {
		if v.Status == StatusNoPolicy && c.noted.CompareAndSwap(false, true) {
			rep.NoPolicyNote = true
		}
	}
	return rep
}

// CheckManager checks packages and any device files required by the launcher. It checks each package once. All batches
// share one deadline.
func (c *Checker) CheckManager(ctx context.Context, pkgs []Package, manager string) Report {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()

	pkgs = slices.Clone(pkgs)
	for i, p := range pkgs {
		pkgs[i] = c.preparePackage(p)
	}
	pkgs = dedupePackages(pkgs)
	rep := Report{DenyUnchecked: c.denyUnchecked}
	if manager == "" && len(pkgs) > maxPackages {
		rep.Verdicts = append(rep.Verdicts, Verdict{Package: Package{Name: fmt.Sprintf("%d more packages", len(pkgs)-maxPackages)},
			Status: StatusUnchecked, Problem: fmt.Sprintf("a check reads at most %d packages", maxPackages)})
		pkgs = pkgs[:maxPackages]
	}

	verdicts := make([]Verdict, len(pkgs))
	var batches errgroup.Group
	batches.SetLimit(1)
	if c.gateway != "" {
		batches.SetLimit(gatewayBatches)
	}
	for start := 0; start < len(pkgs); start += maxPackages {
		end := min(start+maxPackages, len(pkgs))
		batches.Go(func() error {
			c.checkBatch(ctx, pkgs[start:end], verdicts[start:end], manager)
			return nil
		})
	}
	_ = batches.Wait()
	rep.Verdicts = append(verdicts, rep.Verdicts...)
	if c.gateway == "" && ctx.Err() == nil {
		c.markNoPolicy(ctx, rep.Verdicts)
	}
	sort.SliceStable(rep.Verdicts, func(i, j int) bool { return rep.Verdicts[i].Status > rep.Verdicts[j].Status })

	for _, v := range rep.Verdicts {
		if v.Status == StatusNoPolicy && c.noted.CompareAndSwap(false, true) {
			rep.NoPolicyNote = true
		}
	}
	return rep
}

// checkBatch writes the verdict of each package to verdicts. After the deadline, no package is checked.
func (c *Checker) checkBatch(ctx context.Context, pkgs []Package, verdicts []Verdict, manager string) {
	if ctx.Err() != nil {
		for i, p := range pkgs {
			verdicts[i] = Verdict{Package: p, Status: StatusUnchecked, Problem: ctx.Err().Error()}
		}
		return
	}
	if c.gateway != "" {
		copy(verdicts, c.deviceChecks(ctx, pkgs, manager))
		return
	}

	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(4)
	for i, p := range pkgs {
		g.Go(func() error {
			verdicts[i] = c.checkOne(gctx, p)
			return nil
		})
	}
	_ = g.Wait()
}

func (c *Checker) preparePackage(p Package) Package {
	if _, source, ok := strings.Cut(p.String(), "://"); ok && strings.ContainsAny(source, "@?#") {
		return Package{Ecosystem: p.Ecosystem, Name: "(private source)", Problem: problemNotRegistry}
	}
	if p.Problem == "" && p.Ecosystem.requiresPin() &&
		p.Version == "" && p.Name != "nullify-pkgfirewall-canary" {
		p.Problem = "pin an exact package version"
	}
	if p.gatewayHost != "" && p.gatewayHost == c.gateway && p.Problem == problemOtherSource {
		p.Problem = ""
	}
	return p
}

func (c *Checker) checkOne(ctx context.Context, p Package) Verdict {
	v := Verdict{Package: p}
	switch {
	case unverifiable(p.Problem):
		v.Status, v.Problem = StatusUnverified, p.Problem
		return v
	case p.Problem != "":
		v.Status, v.Problem = StatusUnchecked, p.Problem
		return v
	case !p.Ecosystem.Covered():
		v.Status = StatusNotCovered
		return v
	}

	if p.Version == "" && c.explicitRegistry[p.Ecosystem] {
		version, from, err := c.resolve(ctx, p)
		if err != nil {
			v.Status, v.Problem = StatusUnchecked, "no exact version: "+err.Error()
			return v
		}
		v.Package.Version, v.Resolved = version, from
	}

	d, err := c.explain(ctx, p.Ecosystem, p.Name, v.Package.Version)
	switch {
	case errors.Is(err, ErrNoPolicy):
		v.Status = StatusNoPolicy
		return v
	case err != nil:
		v.Status, v.Problem = StatusUnchecked, err.Error()
		return v
	}
	verdict := VerdictFromDecision(v.Package, d)
	verdict.Resolved = v.Resolved
	if verdict.Status == StatusAllowed && verdict.Package.Version == "" && p.Ecosystem != EcosystemBrew && c.denyUnchecked {
		verdict.Status = StatusUnchecked
		verdict.Problem = "pin an exact version or use the managed gateway to check the download"
	}
	return verdict
}

// VerdictFromDecision converts a policy Decision for pkg into a Verdict.
// Both Checker and packages explain share this mapping so verdicts stay consistent.
func VerdictFromDecision(pkg Package, d Decision) Verdict {
	if MandatoryBlockRule(d.Rule) {
		return Verdict{Package: pkg, Status: StatusBlocked, Action: "block", Rule: strings.ToLower(strings.TrimSpace(d.Rule)), Reason: chat.SafeLine(d.Reason), EnforcementTier: TierHardBlock}
	}
	v := Verdict{Package: pkg}
	if d.Rule == "cooldown_unknown" && d.Action == "allow" {
		v.Status = StatusUnchecked
		v.Action = d.Action
		v.Rule = chat.SafeLine(d.Rule)
		v.Reason = chat.SafeLine(d.Reason)
		v.EnforcementTier = d.EnforcementTier
		v.Problem = "release time unavailable. The gateway must check the download"
		return v
	}
	return decisionVerdict(v, d)
}

func decisionVerdict(v Verdict, d Decision) Verdict {
	v.Action, v.Rule, v.Reason = d.Action, chat.SafeLine(d.Rule), chat.SafeLine(d.Reason)
	v.RetryAfter, v.Requestable, v.OpenRequest = d.RetryAfter, d.Requestable, d.OpenRequest
	v.Overridable, v.EnforcementTier = d.Overridable, d.EnforcementTier
	if v.OpenRequest != nil {
		v.OpenRequest.URL, v.OpenRequest.State = chat.SafeLine(v.OpenRequest.URL), chat.SafeLine(v.OpenRequest.State)
	}
	v.Status = StatusAllowed
	switch d.Action {
	case "allow":
		v.Status = StatusAllowed
	case "audit":
		v.Status = StatusBlocked
		if v.EnforcementTier == "" {
			v.EnforcementTier = TierAudit
		}
	case "warn":
		v.Status = StatusBlocked
		if v.EnforcementTier == "" {
			v.EnforcementTier = TierWarn
		}
	case "block_with_override":
		v.Status = StatusBlocked
		if v.EnforcementTier == "" {
			v.EnforcementTier = TierBlockWithOverride
		}
		if CanOverrideRule(v.Rule, false) {
			v.Overridable = true
		}
	default:
		v.Status = StatusBlocked
	}
	return v
}

// CheckSpecs checks packages written as <ecosystem>:<name>[@version].
func (c *Checker) CheckSpecs(ctx context.Context, specs []string) (Report, error) {
	pkgs := make([]Package, 0, len(specs))
	for _, s := range specs {
		p, err := ParseSpec(s)
		if err != nil {
			return Report{}, err
		}
		pkgs = append(pkgs, p)
	}
	return c.Check(ctx, pkgs), nil
}

// Slash runs the /packages command: args are package specs, such as npm:lodash@4.17.21, or an install command,
// such as npm install lodash. It returns the report as text.
func (c *Checker) Slash(ctx context.Context, args string) (string, error) {
	fields := strings.Fields(args)
	if len(fields) == 0 {
		return "", fmt.Errorf("%w: write /packages npm:lodash@4.17.21 or /packages npm install lodash", ErrInvalidSpec)
	}
	if strings.Contains(fields[0], ":") {
		rep, err := c.CheckSpecs(ctx, fields)
		if err != nil {
			return "", err
		}
		return rep.Text(), nil
	}
	dir, _ := os.Getwd()
	rep, ok := c.CheckCommand(ctx, args, dir)
	if !ok {
		return "", ErrNotInstall
	}
	return rep.Text(), nil
}

// markNoPolicy turns the packages that could not be checked into "no policy" when the organisation has no package
// policy, because then there is nothing to check them against. When no package of the check reached the policy route,
// it asks the route once to learn whether a policy exists. When the organisation refuses packages that cannot be
// checked (denyUnchecked), only a package that the command names from the public registry becomes "no policy": a
// package from a git host, URL, archive, local path or another registry, and a command or manifest that could not be
// read, stay as they are, because no policy can vouch for them and the server may only lack the policy route.
func (c *Checker) markNoPolicy(ctx context.Context, verdicts []Verdict) {
	unchecked, asked := false, false
	for _, v := range verdicts {
		unchecked = unchecked || v.Status == StatusUnchecked || v.Status == StatusUnverified
		asked = asked || v.Status == StatusAllowed || v.Status == StatusBlocked || v.Status == StatusNoPolicy
	}
	if !unchecked {
		return
	}
	if asked {
		return
	}
	if _, err := c.explain(ctx, EcosystemNPM, policyProbeName, policyProbeVersion); !errors.Is(err, ErrNoPolicy) {
		return
	}
	for i, v := range verdicts {
		covered := v.Package.Ecosystem == "" || v.Package.Ecosystem.Covered()
		if c.denyUnchecked {
			covered = v.Package.Problem == "" && v.Package.Ecosystem.Covered()
		}
		if (v.Status == StatusUnchecked || v.Status == StatusUnverified) && covered {
			verdicts[i].Status, verdicts[i].Problem = StatusNoPolicy, ""
		}
	}
}

func (c *Checker) explain(ctx context.Context, e Ecosystem, name, version string) (Decision, error) {
	if c.explainer == nil {
		return Decision{}, fmt.Errorf("%w: sign in to Nullify to check packages", ErrFirewall)
	}
	d, err := c.explainer.Explain(ctx, e, name, version)
	if err != nil {
		return Decision{}, err
	}
	if e.requiresPin() &&
		(d.Ecosystem != string(e) || d.Name != name || d.PackageVersion != version) {
		return Decision{}, fmt.Errorf("%w: response does not match the requested package", ErrFirewall)
	}
	switch d.Action {
	case "allow", "hide", "block", "audit", "warn", "block_with_override":
		return d, nil
	}
	return Decision{}, fmt.Errorf("%w: unknown action %q", ErrFirewall, d.Action)
}

// Probe asks the policy route about a package that does not exist, to learn whether the package firewall answers.
// It returns nil when the route answers with a decision and ErrNoPolicy when the organisation has no package policy.
// Other errors wrap ErrFirewall, with ErrNoFirewall for a missing route and ErrAccessRefused for HTTP 401 or 403.
func (c *Checker) Probe(ctx context.Context) error {
	if c.gateway != "" {
		_, err := deviceDecisions(ctx, c.gateway, EcosystemNPM, "", nil)
		return err
	}
	_, err := c.explain(ctx, EcosystemNPM, policyProbeName, policyProbeVersion)
	return err
}
