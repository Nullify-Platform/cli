package operator

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/spf13/cobra"
)

// Options configure the commands that New returns. The zero value is the
// public build: the licence check runs in the cluster, with the api image of
// the installed release.
type Options struct {
	// Use is the name of the command group. Empty uses "selfhosted".
	Use string
	// Aliases are the other names of the command group.
	Aliases []string
	// License verifies licences. Nil runs the license-verify Job in the
	// cluster (LicenseVerifyJob).
	License LicenseAuthority
	// Catalog is the catalog of models, features and platforms. Nil uses the
	// one of the chart that the command reads, else DefaultCatalog.
	Catalog *Catalog
	// TestInstall bootstraps and tests a test-profile release. Nil refuses
	// these commands on a test-profile release.
	TestInstall TestInstallRunner
	// CLIVersion is the version of the CLI, for the version skew checks.
	// Empty is a development build.
	CLIVersion string
	// API returns the API address and token of an install host for the
	// commands that read GET /admin/install. Nil uses https://<host> and
	// $NULLIFY_TOKEN.
	API APICredentials
	// Distribution changes how the commands reach the distribution service
	// and the registries. Nil uses the defaults.
	Distribution *DistributionOptions
	// Network makes the network checks of setup from this machine. Nil uses
	// the resolver and the network of this machine.
	Network NetworkProber
	// VendorClient calls Slack, Microsoft, Atlassian, GitLab, Linear and the
	// identity providers for the integrations. Nil uses a client with a 1
	// minute timeout.
	VendorClient *http.Client
	// RootFlags returns top-level --host and --output values from the parent
	// CLI so flags placed before the selfhosted subcommand are preserved.
	RootFlags func() (host, output string)
	// PrepareHost loads per-host transport configuration (such as a saved
	// sign-in CA bundle) once the selfhosted host is resolved.
	PrepareHost func(ctx context.Context, host string) error
}

// LicenseAuthority checks a signed licence against the trusted licence keys.
// The public build has no trusted keys: the api image of the release checks
// the licence in the cluster.
type LicenseAuthority interface {
	// Verify checks the signature and the fields of the licence, that it names
	// the install of req.InstallID, and what the licence allows for
	// req.Deployment. It returns ErrLicenseWrongInstall, ErrLicenseUntrusted
	// or ErrLicenseInvalid when the licence is not accepted.
	Verify(ctx context.Context, req LicenseRequest) (LicenseSummary, error)
}

// LicenseRequest is the licence to check. License is the signed licence
// document (the "license" member of a licence bundle). Secret names the
// Secret of the release namespace that holds the licence file under
// license.json, when the licence is in the cluster.
type LicenseRequest struct {
	License    []byte
	Secret     string
	InstallID  string
	Deployment Deployment
	// Admit also checks that the install accepts the licence now: the dates, the standing that Nullify signed,
	// and the newest licence that the install accepted.
	Admit bool
}

// Deployment is the configuration of the release that the licence must allow.
type Deployment struct {
	BillingMode string   `json:"billingMode,omitempty"`
	AIMode      string   `json:"aiMode,omitempty"`
	BillingURL  string   `json:"billingURL,omitempty"`
	Products    []string `json:"products,omitempty"`
	Tenants     int      `json:"tenants,omitempty"`
}

// LicenseSummary is what a verified licence allows. It holds no key and no
// credential.
type LicenseSummary struct {
	ID          string    `json:"id"`
	Customer    string    `json:"customer"`
	Plan        string    `json:"plan"`
	InstallID   string    `json:"installId"`
	NotBefore   time.Time `json:"notBefore"`
	ExpiresAt   time.Time `json:"expiresAt"`
	GraceEndsAt time.Time `json:"graceEndsAt"`
	Products    []string  `json:"products,omitempty"`
	// InstallPublicKey is the standard base64 of the Ed25519 public key of the
	// install that the licence names, or empty.
	InstallPublicKey string `json:"installPublicKey,omitempty"`
	// TenantLimit is the number of organizations the licence allows. Zero
	// is no limit.
	TenantLimit int `json:"tenantLimit,omitempty"`
	// SCMProviders are the source code providers that the licence allows. Empty allows every provider.
	SCMProviders []string       `json:"scmProviders,omitempty"`
	Profile      LicenseProfile `json:"profile"`
	// Problems are the settings of the Deployment that the licence does not
	// allow.
	Problems []LicenseProblem `json:"problems,omitempty"`
	// IntegrityChecked is true when the check read the licence state that the install stored.
	// IntegrityNote says why it did not, or why the install can still refuse new work.
	IntegrityChecked bool   `json:"integrityChecked,omitempty"`
	IntegrityNote    string `json:"integrityNote,omitempty"`
}

// LicenseProfile is the deployment profile that the licence sets. The install
// cannot change it.
type LicenseProfile struct {
	Connectivity string   `json:"connectivity,omitempty"`
	Region       string   `json:"region,omitempty"`
	AISource     string   `json:"aiSource,omitempty"`
	BillingModes []string `json:"billingModes,omitempty"`
	AIModes      []string `json:"aiModes,omitempty"`
	CloudURL     string   `json:"cloudURL,omitempty"`
}

// LicenseProblem is one setting of the release that the licence does not
// allow. Check is the doctor check that reports it, for example
// "license billing" for the billing mode, "license origin" for the billing
// URL, "license gateway" for the Nullify AI gateway or "license AI" for the AI
// mode. Detail tells the operator what to change.
type LicenseProblem struct {
	Check  string `json:"check"`
	Detail string `json:"detail"`
}

// UsageRequest selects the period and the Secrets of a usage export.
type UsageRequest struct {
	// From and To are days (YYYY-MM-DD). The release fills an empty one: the
	// first day of the installed licence, and today.
	From           string
	To             string
	LicenseSecret  string
	SigningSecret  string
	SigningKeyName string
}

// UsageSummary describes a signed usage report.
type UsageSummary struct {
	LicenseID string `json:"licenseId"`
	// From and To are the period of the report. To is exclusive.
	From      time.Time `json:"from"`
	To        time.Time `json:"to"`
	AILines   int       `json:"aiLines"`
	ScanLines int       `json:"scanLines"`
	// Microcredits is the credit use of the period in millionths of a credit.
	Microcredits int64 `json:"microcredits"`
}

// TestInstallRunner runs the bootstrap and the end-to-end tests of a
// test-profile release (install.testInstall).
type TestInstallRunner interface {
	Bootstrap(cmd *cobra.Command, kubeContext string, args []string) error
	Test(cmd *cobra.Command, kubeContext string, args []string) error
}

// Errors of a LicenseAuthority.
var (
	// ErrLicenseWrongInstall is returned for a licence of another install, or
	// a download licence that names no install.
	ErrLicenseWrongInstall = errors.New("the licence is for another install")
	// ErrLicenseUntrusted is returned when no trusted key signed the licence.
	ErrLicenseUntrusted = errors.New("no trusted licence key signed the licence")
	// ErrLicenseInvalid is returned for a licence file that is not a valid
	// licence.
	ErrLicenseInvalid = errors.New("the licence is not valid")
	// ErrLicenseInstallKey is returned when the licence names another install
	// public key than the usage signing key of the release.
	ErrLicenseInstallKey = errors.New("the licence names another install public key")
	// ErrLicenseRefused is returned for a valid licence of this install that
	// the install does not accept now.
	ErrLicenseRefused = errors.New("the install does not accept the licence")
)
