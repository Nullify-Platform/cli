package operator

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/spf13/cobra"
)

// Options configure the commands that New returns. The zero value is the
// public build: the licence check, the usage export and the object store
// probe run in the cluster, with the api image of the installed release.
type Options struct {
	// Use is the name of the command group. Empty uses "selfhosted".
	Use string
	// Aliases are the other names of the command group.
	Aliases []string
	// License verifies licences. Nil runs the license-verify Job in the
	// cluster (LicenseVerifyJob).
	License LicenseAuthority
	// Usage writes the signed usage report. Nil runs the usage-export Job
	// in the cluster (UsageExportJob).
	Usage UsageExporter
	// Blob probes the object store from this machine. Nil runs the
	// object store checks of k8s-preflight in a toolbox Pod of the release.
	Blob BlobProber
	// Catalog is the model catalog that values init and doctor use. Nil
	// uses DefaultCatalog.
	Catalog *Catalog
	// DefaultChart is the OCI chart that a command uses when no --chart is
	// given and the release records no chart source. Empty asks for --chart.
	DefaultChart string
	// TestInstall bootstraps and tests a test-profile release. Nil refuses
	// these commands on a test-profile release.
	TestInstall TestInstallRunner
	// Extra are more subcommands of the group.
	Extra []*cobra.Command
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
	License []byte
	// Revocations is the revocation list that the install will hold with License, or nil.
	Revocations []byte
	Secret      string
	InstallID   string
	Deployment  Deployment
	// Admit also checks that the install accepts the licence now: the revocation list, the dates, and the
	// newest licence that the install accepted.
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

// UsageExporter writes the signed usage report of an install.
type UsageExporter interface {
	// Export returns the signed nullify-usage/v2 report of [req.From,
	// req.To) and its summary.
	Export(ctx context.Context, req UsageRequest) ([]byte, UsageSummary, error)
}

// UsageRequest selects the period and the Secrets of a usage export.
type UsageRequest struct {
	From           time.Time
	To             time.Time
	LicenseSecret  string
	SigningSecret  string
	SigningKeyName string
}

// UsageSummary describes a signed usage report.
type UsageSummary struct {
	LicenseID string `json:"licenseId"`
	AILines   int    `json:"aiLines"`
	ScanLines int    `json:"scanLines"`
	// TotalUSDMicros is the AI cost in millionths of a US dollar.
	TotalUSDMicros int64 `json:"totalUsdMicros"`
	// PlatformMicrocredits is the charge in millionths of a platform credit,
	// for a licence with local credits.
	PlatformMicrocredits *int64 `json:"platformMicrocredits,omitempty"`
}

// BlobProber checks from this machine that an object store supports
// conditional writes and presigned URLs.
type BlobProber interface {
	Probe(ctx context.Context, target BlobTarget) error
}

// BlobTarget is the object store and the object that a probe writes.
type BlobTarget struct {
	Endpoint        string
	Region          string
	PathStyle       bool
	AccessKeyID     string
	SecretAccessKey string
	Bucket          string
	Object          string
	// HTTPClient reaches the endpoint, for example with the CA of an
	// in-cluster object store.
	HTTPClient *http.Client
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
