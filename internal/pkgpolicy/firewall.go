package pkgpolicy

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/apierror"
)

const disabledReason = "package_firewall_disabled"

const permissionGuidance = "Check the selected workspace and ask your administrator to verify your permissions and package firewall entitlement."

var errPackageForbidden = fmt.Errorf("%w (HTTP 403). %s", ErrAccessRefused, permissionGuidance)

// PackagePolicyProblem explains how to restore package checks without printing a server response.
func PackagePolicyProblem(err error) string {
	switch {
	case errors.Is(err, ErrNoPolicy):
		return "Package firewall is disabled for this workspace. Ask your Nullify administrator to check the package firewall entitlement."
	case errors.Is(err, ErrNoFirewall):
		return "The package firewall endpoint is unavailable on this server. Check the Nullify host and ask your administrator to verify the server version."
	case errors.Is(err, errPackageForbidden):
		return "Access to package checks was denied (HTTP 403). " + permissionGuidance
	case errors.Is(err, ErrAccessRefused):
		return "Access to package checks was denied. Run 'nullify auth login' for the correct workspace and ask your administrator to verify your permissions."
	default:
		return "Cannot read the package policy. Check workspace access and connectivity."
	}
}

// OpenRequest is the user's own open exception request for a package version.
type OpenRequest struct {
	RequestID string `json:"requestId"`
	State     string `json:"state"`
	URL       string `json:"url"`
}

// Explainer reads the organisation's policy decision for one package version. It returns ErrNoPolicy when the
// organisation has no package firewall. Other errors wrap ErrFirewall, and a missing route also wraps ErrNoFirewall.
type Explainer interface {
	Explain(ctx context.Context, e Ecosystem, name, version string) (Decision, error)
}

// BatchExplainer is an Explainer that reads the decisions for many packages at once. The answers keep the order of
// the packages. An error that wraps ErrNoFirewall means that the server gave no batch answer, so each
// package needs its own request.
type BatchExplainer interface {
	ExplainBatch(ctx context.Context, pkgs []Package) ([]BatchAnswer, error)
}

// BatchAnswer is the decision for one package of a batch, or the problem with the package.
type BatchAnswer struct {
	Decision Decision `json:"decision"`
	Problem  string   `json:"problem"`
}

// Decision is the policy decision for one package version.
type Decision struct {
	Ecosystem       string          `json:"ecosystem"`
	Name            string          `json:"name"`
	PackageVersion  string          `json:"packageVersion"`
	Action          string          `json:"action"`
	Rule            string          `json:"rule"`
	Reason          string          `json:"reason"`
	RetryAfter      *time.Time      `json:"retryAfter"`
	Requestable     bool            `json:"requestable"`
	Overridable     bool            `json:"overridable,omitempty"`
	Enforced        bool            `json:"enforced,omitempty"`
	EnforcementTier EnforcementTier `json:"enforcementTier,omitempty"`
	OpenRequest     *OpenRequest    `json:"openRequest"`
}

// APIExplainer reads the policy decision for one package version from GET /pkgfirewall/exception-requests/explain.
// Every member of the organisation can read this route (permission finding:read). The admin route GET
// /pkgfirewall/explain needs config:read, so the CLI does not use it.
type APIExplainer struct {
	// Client returns the API client of the organisation. Its HTTP client adds the bearer token.
	Client func(ctx context.Context) (*api.Client, error)
}

// Explain implements Explainer.
func (a APIExplainer) Explain(ctx context.Context, e Ecosystem, name, version string) (Decision, error) {
	if a.Client == nil {
		return Decision{}, fmt.Errorf("%w: sign in to Nullify to check packages", ErrFirewall)
	}
	c, err := a.Client(ctx)
	if err != nil {
		return Decision{}, fmt.Errorf("%w: %w", ErrFirewall, err)
	}
	ecosystem := string(e)
	out, err := c.ListPkgfirewallExceptionRequestsExplain(ctx, api.ListPkgfirewallExceptionRequestsExplainInput{
		Ecosystem: &ecosystem, Name: &name, Version: &version,
	})

	var apiErr *apierror.APIError
	switch {
	case errors.As(err, &apiErr) && apiErr.IsRouteMissing():
		return Decision{}, fmt.Errorf("%w: %w", ErrFirewall, ErrNoFirewall)
	case errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound &&
		apiErr.ContextReason() == disabledReason:
		return Decision{}, ErrNoPolicy
	case errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusForbidden:
		return Decision{}, fmt.Errorf("%w: Nullify %w", ErrFirewall, errPackageForbidden)
	case errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusUnauthorized:
		return Decision{}, fmt.Errorf("%w: Nullify %w (HTTP %d); check that you are signed in to the right organisation",
			ErrFirewall, ErrAccessRefused, apiErr.StatusCode)
	case errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusBadRequest:
		return Decision{}, fmt.Errorf("%w: Nullify did not accept the package: %s", ErrFirewall, apiErr.Message)
	case errors.As(err, &apiErr):
		return Decision{}, fmt.Errorf("%w: Nullify answered HTTP %d", ErrFirewall, apiErr.StatusCode)
	case err != nil:
		return Decision{}, fmt.Errorf("%w: Nullify is unreachable: %w", ErrFirewall, err)
	}
	return decisionOf(out)
}

// noBatchRoute holds the statuses with which a server without the batch route answers. After any other failure, a lookup
// for each package would only add to the load of a server that is in trouble.
var noBatchRoute = map[int]bool{http.StatusBadRequest: true, http.StatusForbidden: true, http.StatusNotFound: true, http.StatusMethodNotAllowed: true}

// ExplainBatch implements BatchExplainer with POST /pkgfirewall/exception-requests/explain-batch.
func (a APIExplainer) ExplainBatch(ctx context.Context, pkgs []Package) ([]BatchAnswer, error) {
	if a.Client == nil {
		return nil, fmt.Errorf("%w: sign in to Nullify to check packages", ErrFirewall)
	}
	c, err := a.Client(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFirewall, err)
	}

	type ref struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
		Version   string `json:"version,omitempty"`
	}
	var in struct {
		Packages []ref `json:"packages"`
	}
	for _, p := range pkgs {
		in.Packages = append(in.Packages, ref{Ecosystem: string(p.Ecosystem), Name: p.Name, Version: p.Version})
	}
	var out struct {
		Results []BatchAnswer `json:"results"`
	}
	post := func() error {
		return c.DoJSON(ctx, http.MethodPost, "/pkgfirewall/exception-requests/explain-batch", nil, in, &out)
	}
	err = post()
	var apiErr *apierror.APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode >= http.StatusInternalServerError {
		apiErr, err = nil, post()
	}

	switch {
	case errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound && apiErr.ContextReason() == disabledReason:
		return nil, ErrNoPolicy
	case errors.As(err, &apiErr) && noBatchRoute[apiErr.StatusCode]:
		return nil, fmt.Errorf("%w: %w: Nullify answered HTTP %d", ErrFirewall, ErrNoFirewall, apiErr.StatusCode)
	case errors.As(err, &apiErr):
		return nil, fmt.Errorf("%w: Nullify answered HTTP %d", ErrFirewall, apiErr.StatusCode)
	case err != nil:
		return nil, fmt.Errorf("%w: Nullify is unreachable: %w", ErrFirewall, err)
	case len(out.Results) != len(pkgs):
		return nil, fmt.Errorf("%w: the answer has %d packages instead of %d", ErrFirewall, len(out.Results), len(pkgs))
	}
	return out.Results, nil
}

// decisionOf converts the answer of the policy route.
func decisionOf(out *models.EndpointsExplainPkgFirewallRequestOutput) (Decision, error) {
	d := Decision{Ecosystem: out.Ecosystem, Name: out.Name, Action: out.Action}
	if out.PackageVersion != nil {
		d.PackageVersion = *out.PackageVersion
	}
	if out.Rule != nil {
		d.Rule = *out.Rule
	}
	if out.Reason != nil {
		d.Reason = *out.Reason
	}
	if out.Requestable != nil {
		d.Requestable = *out.Requestable
	}
	if out.Overridable != nil {
		d.Overridable = *out.Overridable
	}
	if out.Enforced != nil {
		d.Enforced = *out.Enforced
	}
	if out.EnforcementTier != nil && *out.EnforcementTier != "" {
		if tier, ok := ParseEnforcementTier(*out.EnforcementTier); ok {
			d.EnforcementTier = tier
		}
	}
	if out.RetryAfter != nil && *out.RetryAfter != "" {
		at, err := time.Parse(time.RFC3339, *out.RetryAfter)
		if err != nil {
			return Decision{}, fmt.Errorf("%w: the retry time %q is not valid: %w", ErrFirewall, *out.RetryAfter, err)
		}
		d.RetryAfter = &at
	}
	if r := out.OpenRequest; r != nil {
		d.OpenRequest = &OpenRequest{RequestID: r.RequestID, State: r.State, URL: r.URL}
	}
	return d, nil
}
