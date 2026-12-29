package mcp

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
)

const (
	checkPackageTool     = "nullify_check_package"
	requestExceptionTool = "nullify_request_package_exception"
)

// maxVersionChecks is the most other versions that one refused package checks.
const maxVersionChecks = 5

var (
	errPackageRequired = errors.New("ecosystem and name are required")
	errExactVersion    = errors.New("pass one exact version, such as 4.17.21, not a range or a tag")
	errExceptionDays   = errors.New("days must be between 0 and 365")
)

// packageCheck is the result of nullify_check_package.
type packageCheck struct {
	Package string `json:"package"`
	// Verdict is allow, warn, unknown or deny.
	Verdict    string                 `json:"verdict"`
	Summary    string                 `json:"summary"`
	Action     string                 `json:"action,omitempty"`
	Rule       string                 `json:"rule,omitempty"`
	RetryAfter *time.Time             `json:"retryAfter,omitempty"`
	Request    *pkgpolicy.OpenRequest `json:"openRequest,omitempty"`
	// Requestable is true when a person can ask the security team for an exception.
	Requestable bool `json:"requestable"`
	// AllowedVersion is the nearest version that the policy allows, of the versions
	// that the organization already uses.
	AllowedVersion string   `json:"allowedVersion,omitempty"`
	NextStep       string   `json:"nextStep,omitempty"`
	NotRead        []string `json:"notRead,omitempty"`
}

func registerCheckPackageTool(s *server.MCPServer, c *api.Client) {
	s.AddTool(
		readOnlyTool(checkPackageTool,
			mcp.WithDescription("Call this before you add or upgrade an open-source package. It checks the package against the package policy of the organization. "+
				"A deny verdict names the rule, the nearest version that the policy allows among the versions the organization already uses, and the next step. "+
				"unknown means that the check could not run: tell the user, and do not read it as allowed."),
			mcp.WithString("ecosystem", mcp.Required(), mcp.Description("Package ecosystem (npm, pypi, pytorch, conda, go, cargo, gem, brew)")),
			mcp.WithString("name", mcp.Required(), mcp.Description("Package name")),
			mcp.WithString("version", mcp.Description("Exact package version. Go, Cargo and gem packages need one for a full check")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			pkg, err := packageArgument(req.GetArguments())
			if err != nil {
				return toolError(err), nil
			}
			return jsonResult(checkPackage(ctx, c, pkg, s.GetTool(requestExceptionTool) != nil))
		},
	)
}

func registerRequestPackageExceptionTool(s *server.MCPServer, c *api.Client) {
	s.AddTool(
		writeTool(requestExceptionTool,
			mcp.WithDescription("Ask the security team for an exception for a package that the package policy refuses. This sends a request to people in the organization, so ask the user first. Use it only after "+checkPackageTool+" returns deny with requestable true, and only when no allowed version works. A repeated call adds to the same open request."),
			mcp.WithString("ecosystem", mcp.Required(), mcp.Description("Package ecosystem (npm, pypi, pytorch, conda, go, cargo, gem, brew)")),
			mcp.WithString("name", mcp.Required(), mcp.Description("Package name")),
			mcp.WithString("version", mcp.Description("Exact package version (omit it to ask for every version)")),
			mcp.WithString("reason", mcp.Required(), mcp.Description("One line for the security team that says why the project needs the package (8 to 512 characters)")),
			mcp.WithNumber("days", mcp.Description("How many days the exception should last, 1 to 365 (default: the organization's own limit)")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := req.GetArguments()
			pkg, err := packageArgument(args)
			if err != nil {
				return toolError(err), nil
			}
			if err := checkSecretInput("reason", getStringArg(args, "reason")); err != nil {
				return toolError(err), nil
			}
			reason, err := pkgpolicy.ValidateOverrideReason(getStringArg(args, "reason"))
			if err != nil {
				return toolError(err), nil
			}
			days := getIntArg(args, "days", 0)
			if days < 0 || days > 365 {
				return toolError(errExceptionDays), nil
			}

			in := api.CreatePkgfirewallExceptionRequestsInput{
				Ecosystem: string(pkg.Ecosystem), Name: pkg.Name, Reason: &reason, Days: optionalPositive(days),
			}
			if pkg.Version != "" {
				in.PackageVersion = &pkg.Version
			}
			return wrapTyped(c.CreatePkgfirewallExceptionRequests(ctx, in))
		},
	)
}

// packageArgument reads the package of a call. It refuses a range, because the
// policy decides on one version and an answer about no version would mislead.
func packageArgument(args map[string]any) (pkgpolicy.Package, error) {
	ecosystem, name := strings.TrimSpace(getStringArg(args, "ecosystem")), strings.TrimSpace(getStringArg(args, "name"))
	version := strings.TrimSpace(getStringArg(args, "version"))
	if ecosystem == "" || name == "" {
		return pkgpolicy.Package{}, errPackageRequired
	}
	if err := errors.Join(checkSecretInput("name", name), checkSecretInput("version", version)); err != nil {
		return pkgpolicy.Package{}, err
	}

	spec := ecosystem + ":" + name
	if version != "" {
		spec += "@" + version
	}
	pkg, err := pkgpolicy.ParseSpec(spec)
	if err != nil {
		return pkgpolicy.Package{}, err
	}
	if version != "" && pkg.Version == "" {
		return pkgpolicy.Package{}, fmt.Errorf("%w: %s", errExactVersion, oneLine(version, 80))
	}
	return pkg, nil
}

func checkPackage(ctx context.Context, c *api.Client, pkg pkgpolicy.Package, canRequest bool) packageCheck {
	checker := pkgpolicy.NewChecker(pkgpolicy.Config{Explainer: pkgpolicy.APIExplainer{
		Client: func(context.Context) (*api.Client, error) { return c, nil },
	}})
	report := checker.Check(ctx, []pkgpolicy.Package{pkg})
	verdict := report.Verdicts[0]

	out := packageCheck{
		Package: oneLine(pkgpolicy.PackageCoordinate(pkg), 300), Verdict: string(verdict.Ruling()), Summary: oneLine(verdict.Line(), 600),
		Action: verdict.Action, Rule: verdict.Rule, RetryAfter: verdict.RetryAfter, Request: verdict.OpenRequest,
	}
	switch verdict.Ruling() {
	case pkgpolicy.RulingAllow:
		return out
	case pkgpolicy.RulingWarn:
		out.NextStep = "The policy says nothing about this package. Tell the user that it was not checked."
		return out
	case pkgpolicy.RulingUnknown:
		out.NextStep = "The check did not finish, and the summary says why. Correct that and check again, or tell the user and add the package only if they agree."
		return out
	}

	out.Requestable = verdict.Requestable
	out.AllowedVersion, out.NotRead = nearestAllowedVersion(ctx, c, checker, pkg)
	if report.EvaluateTier("", false).Allow {
		out.Verdict = string(pkgpolicy.RulingWarn)
		out.NextStep = "The policy reports this package and does not block it. Tell the user about the rule."
		if out.AllowedVersion != "" {
			out.NextStep = "The policy reports this version and does not block it. Prefer version " + out.AllowedVersion + ", which it allows."
		}
		return out
	}
	out.NextStep = deniedNextStep(pkg, out, canRequest)
	return out
}

func deniedNextStep(pkg pkgpolicy.Package, check packageCheck, canRequest bool) string {
	steps := []string{"Do not install it."}
	if check.AllowedVersion != "" {
		steps = append(steps, "Use version "+check.AllowedVersion+", which the policy allows.")
	} else {
		steps = append(steps, "Nullify found no allowed version among those the organization already uses. It has no list of every published version, so check another version with this tool, or use another package.")
	}
	if check.RetryAfter != nil {
		steps = append(steps, "The policy allows this version after "+check.RetryAfter.UTC().Format(time.RFC3339)+".")
	}

	switch {
	case check.Request != nil:
		steps = append(steps, "An exception request is already open.")
	case check.Requestable && canRequest:
		steps = append(steps, "If the project needs it, ask the user and then call "+requestExceptionTool+".")
	case check.Requestable:
		steps = append(steps, "If the project needs it, the user can run: "+pkgpolicy.ExceptionRequestHint(pkg))
	}
	return oneLine(strings.Join(steps, " "), 900)
}

// nearestAllowedVersion returns the version nearest to pkg that the policy
// allows. Nullify has no list of the published versions of a package, so the
// candidates are the versions in the repositories of the organization and those
// that the package firewall let through. The policy decides on each one again.
func nearestAllowedVersion(ctx context.Context, c *api.Client, checker *pkgpolicy.Checker, pkg pkgpolicy.Package) (version string, notRead []string) {
	var (
		wg                  sync.WaitGroup
		inUse, passed       []string
		inUseErr, passedErr error
	)
	wg.Go(func() { inUse, inUseErr = versionsInUse(ctx, c, pkg) })
	wg.Go(func() { passed, passedErr = versionsLetThrough(ctx, c, pkg) })
	wg.Wait()

	parts := partNotes{}
	parts.failed("versions in your repositories", inUseErr)
	parts.failed("versions the package firewall let through", passedErr)

	candidates := slices.DeleteFunc(append(inUse, passed...), func(v string) bool { return !isExactVersion(pkg, v) })
	nearest := pkgpolicy.NearestVersions(pkg.Version, candidates)
	for _, candidate := range nearest[:min(len(nearest), maxVersionChecks)] {
		other := pkgpolicy.Package{Ecosystem: pkg.Ecosystem, Name: pkg.Name, Version: candidate}
		verdict := checker.Check(ctx, []pkgpolicy.Package{other}).Verdicts[0]
		switch verdict.Ruling() {
		case pkgpolicy.RulingAllow:
			return candidate, parts.notRead
		case pkgpolicy.RulingUnknown:
			parts.failed("policy for version "+oneLine(candidate, 80), errors.New(cmp.Or(verdict.Problem, "no answer")))
		}
	}
	if len(nearest) > maxVersionChecks {
		parts.notRead = append(parts.notRead, fmt.Sprintf("policy for %d more versions: one call checks the nearest %d", len(nearest)-maxVersionChecks, maxVersionChecks))
	}
	return "", parts.notRead
}

// isExactVersion reports whether text from the API is one version and nothing
// more, because the answer tells an agent to install it.
func isExactVersion(pkg pkgpolicy.Package, text string) bool {
	parsed, err := pkgpolicy.ParseSpec(string(pkg.Ecosystem) + ":" + pkg.Name + "@" + text)
	return err == nil && parsed.Version == text && oneLine(text, 80) == text && !strings.Contains(text, " ")
}

// dependencyEcosystem returns the name that the dependency inventory uses.
func dependencyEcosystem(e pkgpolicy.Ecosystem) string {
	switch e {
	case pkgpolicy.EcosystemGem:
		return "rubygems"
	case pkgpolicy.EcosystemPyTorch:
		return string(pkgpolicy.EcosystemPyPI)
	default:
		return string(e)
	}
}

func versionsInUse(ctx context.Context, c *api.Client, pkg pkgpolicy.Package) ([]string, error) {
	ecosystem, size := dependencyEcosystem(pkg.Ecosystem), int32(100)
	out, err := c.ListContextDepsActive(ctx, api.ListContextDepsActiveInput{Ecosystem: &ecosystem, Name: &pkg.Name, PageSize: &size})
	if err != nil {
		return nil, err
	}
	var versions []string
	for _, d := range out.Dependencies {
		versions = append(versions, d.Version)
	}
	return versions, nil
}

func versionsLetThrough(ctx context.Context, c *api.Client, pkg pkgpolicy.Package) ([]string, error) {
	ecosystem, action, limit := string(pkg.Ecosystem), "allow", int32(100)
	out, err := c.ListPkgfirewallDownloads(ctx, api.ListPkgfirewallDownloadsInput{Ecosystem: &ecosystem, Name: &pkg.Name, Action: &action, Limit: &limit})
	if err != nil {
		return nil, err
	}
	var versions []string
	for _, d := range out.Downloads {
		if d.Version != nil {
			versions = append(versions, *d.Version)
		}
	}
	return versions, nil
}
