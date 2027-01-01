package operator

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/nullify-platform/cli/selfhosted/region"
)

// LicenseFileName is the name of the licence bundle that Nullify gives a
// customer.
const LicenseFileName = "nullify-license.json"

// LicenseBundle is the licence bundle file: the signed licence and the
// install credential that authenticates the install to Nullify. A renewal
// bundle can have no credential: the install then keeps the credential it has.
type LicenseBundle struct {
	License    json.RawMessage `json:"license"`
	Credential string          `json:"credential,omitempty"`
}

// signedLicense is the envelope of a signed licence document.
type signedLicense struct {
	Format    string `json:"format"`
	KeyID     string `json:"key_id"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

// LicenseClaims are the fields of a licence as the file states them. The CLI
// has no trusted licence keys, so the claims are not verified: the release
// verifies the licence in the cluster.
type LicenseClaims struct {
	ID        string `json:"license_id"`
	Customer  string `json:"customer"`
	InstallID string `json:"install_id"`
	// InstallPublicKey is the standard base64 Ed25519 public key of the
	// install key that the licence names.
	InstallPublicKey string    `json:"install_public_key,omitempty"`
	Plan             string    `json:"plan"`
	NotBefore        time.Time `json:"not_before"`
	ExpiresAt        time.Time `json:"expires_at"`
	GraceDays        int       `json:"grace_days"`
	// IssuedAt and then ID order the licences of one install. The install
	// refuses a licence that is older than the newest licence it accepted.
	IssuedAt time.Time `json:"issued_at"`
	Products []string  `json:"products"`
	// Limits are the ceilings of the licence (seats, repositories, monthly
	// AI spend and others) as the file states them. Zero or absent means no
	// limit.
	Limits       map[string]any `json:"limits,omitempty"`
	BillingModes []string       `json:"billing_modes,omitempty"`
	AIModes      []string       `json:"ai_modes,omitempty"`
	CloudURL     string         `json:"cloud_url,omitempty"`
	Connectivity string         `json:"connectivity,omitempty"`
	Region       string         `json:"region,omitempty"`
	AISource     string         `json:"ai_source,omitempty"`
	// LocalCredits are the signed credit prices that let local billing meter
	// the Nullify gateway. Only their presence matters to the CLI.
	LocalCredits json.RawMessage `json:"local_credits,omitempty"`
	// Deployment is the signed deployment profile of a licence v4. Its
	// fields win over the top-level fields of older licences.
	Deployment *LicenseDeployment `json:"deployment,omitempty"`
}

// LicenseDeployment is the deployment profile of a licence: connectivity,
// region, AI source and, for a Nullify test stack only, service URLs.
type LicenseDeployment struct {
	Connectivity string `json:"connectivity,omitempty"`
	Region       string `json:"region,omitempty"`
	AI           struct {
		Source        string `json:"source,omitempty"`
		GatewayRegion string `json:"gateway_region,omitempty"`
	} `json:"ai"`
	ServiceURLs *struct {
		Billing      string `json:"billing,omitempty"`
		Distribution string `json:"distribution,omitempty"`
		AIGateway    string `json:"ai_gateway,omitempty"`
	} `json:"service_urls,omitempty"`
	StaffTestStack bool `json:"staff_test_stack,omitempty"`
}

// ConnectivityValue returns the connectivity of the licence: connected,
// airgapped or empty.
func (c LicenseClaims) ConnectivityValue() string {
	if c.Deployment != nil && c.Deployment.Connectivity != "" {
		return c.Deployment.Connectivity
	}
	return c.Connectivity
}

// RegionValue returns the region of the licence: au, eu, us or empty.
func (c LicenseClaims) RegionValue() string {
	if c.Deployment != nil && c.Deployment.Region != "" {
		return c.Deployment.Region
	}
	return c.Region
}

// AISourceValue returns the AI source of the licence: byok, nullify-gateway
// or empty.
func (c LicenseClaims) AISourceValue() string {
	if c.Deployment != nil && c.Deployment.AI.Source != "" {
		return c.Deployment.AI.Source
	}
	return c.AISource
}

// serviceURL returns the service URL of a Nullify test stack licence.
func (c LicenseClaims) serviceURL(pick func(billing, distribution, gateway string) string) string {
	if c.Deployment == nil || c.Deployment.ServiceURLs == nil {
		return ""
	}
	u := c.Deployment.ServiceURLs
	return pick(u.Billing, u.Distribution, u.AIGateway)
}

// Endpoints returns the Nullify endpoints of the licence from its region and
// cloud URL claims, for the chart settings that the licence decides. It
// returns region.ErrNoRegion for a licence with neither. The distribution
// address is always that of the region table: the CLI sends the licence
// credential to it, so a licence field never sets it (see distributionURL).
func (c LicenseClaims) Endpoints() (region.Endpoints, error) {
	billing := firstNonEmpty(c.serviceURL(func(b, _, _ string) string { return b }), c.CloudURL)
	endpoints, err := region.Resolve(c.RegionValue(), billing)
	if err != nil {
		return region.Endpoints{}, err
	}
	if gateway := c.serviceURL(func(_, _, g string) string { return g }); gateway != "" {
		endpoints.GatewayURL = gateway
	}
	return endpoints, nil
}

// readLicenseBundle reads a licence bundle, or a signed licence document,
// which it returns as a bundle without a credential.
func readLicenseBundle(path string) (LicenseBundle, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return LicenseBundle{}, fmt.Errorf("read the licence file: %w", err)
	}
	return parseLicenseBundle(raw)
}

func parseLicenseBundle(raw []byte) (LicenseBundle, error) {
	var bundle LicenseBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return LicenseBundle{}, fmt.Errorf("%w: %w", ErrLicenseInvalid, err)
	}
	if len(bundle.License) == 0 {
		bundle = LicenseBundle{License: json.RawMessage(raw)}
	}
	if _, err := parseSignedLicense(bundle.License); err != nil {
		return LicenseBundle{}, err
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, bundle.License); err != nil {
		return LicenseBundle{}, fmt.Errorf("%w: %w", ErrLicenseInvalid, err)
	}
	bundle.License = compact.Bytes()
	if bundle.Credential != strings.TrimSpace(bundle.Credential) {
		return LicenseBundle{}, fmt.Errorf("%w: the credential has spaces", ErrLicenseInvalid)
	}
	return bundle, nil
}

// encode returns the bundle file.
func (b LicenseBundle) encode() ([]byte, error) {
	encoded, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode the licence bundle: %w", err)
	}
	return append(encoded, '\n'), nil
}

func parseSignedLicense(raw []byte) (signedLicense, error) {
	var doc signedLicense
	if err := json.Unmarshal(raw, &doc); err != nil {
		return signedLicense{}, fmt.Errorf("%w: %w", ErrLicenseInvalid, err)
	}
	if doc.Format == "" || doc.KeyID == "" || doc.Payload == "" || doc.Signature == "" {
		return signedLicense{}, fmt.Errorf("%w: format, key_id, payload and signature are required", ErrLicenseInvalid)
	}
	return doc, nil
}

// claims decodes the licence of the bundle without a check of its signature.
func (b LicenseBundle) claims() (LicenseClaims, error) {
	doc, err := parseSignedLicense(b.License)
	if err != nil {
		return LicenseClaims{}, err
	}
	body, err := base64.RawURLEncoding.DecodeString(doc.Payload)
	if err != nil {
		return LicenseClaims{}, fmt.Errorf("%w: payload: %w", ErrLicenseInvalid, err)
	}
	var claims LicenseClaims
	if err := json.Unmarshal(body, &claims); err != nil {
		return LicenseClaims{}, fmt.Errorf("%w: payload: %w", ErrLicenseInvalid, err)
	}
	return claims, nil
}

// licenseSecretData returns the data of the licence Secret of a release. With split the credential is under
// its own key, for a release whose chart reads it there (splitCredentialFact).
func (b LicenseBundle) licenseSecretData(split bool) (map[string][]byte, error) {
	if split && b.Credential != "" {
		return map[string][]byte{licenseSecretKey: append(slices.Clone(b.License), '\n'), licenseCredentialKey: []byte(b.Credential)}, nil
	}
	raw, err := b.encode()
	if err != nil {
		return nil, err
	}
	return map[string][]byte{licenseSecretKey: raw}, nil
}

// signedLicenseOf returns the signed licence document of a licence Secret
// value, which is a licence bundle or, on older installs, the document itself.
func signedLicenseOf(raw []byte) ([]byte, error) {
	bundle, err := parseLicenseBundle(raw)
	if err != nil {
		return nil, err
	}
	return bundle.License, nil
}

// licenseSetting is a chart value that the licence decides. same, when set,
// accepts a value of the values files that means the same as value.
type licenseSetting struct {
	path  []string
	value string
	same  func(string) bool
	// limitOnly is a setting that the licence only limits: value is the default
	// among the values that same accepts, and the release keeps its own.
	limitOnly bool
}

// aiModePath is the chart value of the AI source.
var aiModePath = []string{"ai", "mode"}

// conflicts reports whether value, from a values file or --set, differs from
// the value that the licence decides.
func (s licenseSetting) conflicts(value string) bool {
	if value == "" || value == s.value {
		return false
	}
	return s.same == nil || !s.same(value)
}

func (s licenseSetting) option() string {
	return strings.Join(s.path, ".")
}

// decides reports that a change of key changes the setting.
func (s licenseSetting) decides(key string) bool {
	option := s.option()
	return key == option || strings.HasPrefix(option, key+".") || strings.HasPrefix(key, option+".")
}

// licenseSettings returns the chart values that the claims decide: the
// billing mode, the billing region and origin, and the AI mode. The chart
// accepts billing.cloud.region or billing.cloud.url, not both: a licence
// whose billing URL is not the origin of its region (a Nullify test stack)
// sets the URL and clears the region.
func licenseSettings(claims LicenseClaims) ([]licenseSetting, error) {
	p := InstallProfileFromLicense(claims)

	var settings []licenseSetting
	if p.BillingMode != "" {
		settings = append(settings, licenseSetting{path: []string{"billing", "mode"}, value: string(p.BillingMode)})
	}

	endpoints, err := claims.Endpoints()
	switch {
	case errors.Is(err, region.ErrNoRegion):
	case err != nil:
		return nil, fmt.Errorf("%w: %w", ErrLicenseInvalid, err)
	default:
		regional, isRegional := region.Lookup(endpoints.Region)
		if isRegional && region.SameOrigin(endpoints.BillingURL, regional.BillingURL) {
			settings = append(settings,
				licenseSetting{path: []string{"billing", "cloud", "region"}, value: string(endpoints.Region)},
				licenseSetting{path: []string{"billing", "cloud", "url"}, value: "",
					same: func(v string) bool { return region.SameOrigin(v, regional.BillingURL) }})
		} else {
			url := endpoints.BillingURL
			if endpoints.Region != "" {
				settings = append(settings, licenseSetting{path: []string{"billing", "cloud", "region"}, value: ""})
			}
			settings = append(settings, licenseSetting{path: []string{"billing", "cloud", "url"}, value: url,
				same: func(v string) bool { return region.SameOrigin(v, url) }})
		}
	}

	switch {
	case p.AIMode != "":
		settings = append(settings, licenseSetting{path: aiModePath, value: string(p.AIMode)})
	case refusesNullifyGateway(claims):
		settings = append(settings, licenseSetting{path: aiModePath, value: string(AIModeBYO), limitOnly: true,
			same: func(mode string) bool { return mode != string(AIModeNullifyGateway) }})
	}
	return settings, nil
}

// refusesNullifyGateway reports a licence that takes the models only from the
// providers or the gateway of the customer.
func refusesNullifyGateway(claims LicenseClaims) bool {
	if source := claims.AISourceValue(); source != "" {
		return AISource(source) != AISourceNullifyGateway
	}
	return len(claims.AIModes) > 0 && !slices.Contains(claims.AIModes, string(AIModeNullifyGateway))
}

// licenseAIMode returns the ai.mode that the licence decides, or empty when
// the licence permits more than one mode.
func licenseAIMode(claims LicenseClaims) string {
	return string(InstallProfileFromLicense(claims).AIMode)
}

// licenseValues returns a values document with the settings that the licence decides.
func licenseValues(settings []licenseSetting) map[string]any {
	values := map[string]any{}
	for _, setting := range settings {
		if setting.limitOnly {
			continue
		}
		node := values
		for _, key := range setting.path[:len(setting.path)-1] {
			child, ok := node[key].(map[string]any)
			if !ok {
				child = map[string]any{}
				node[key] = child
			}
			node = child
		}
		node[setting.path[len(setting.path)-1]] = setting.value
	}
	return values
}

// checkLicenseSettings refuses values files and --set values that set a
// licence setting to another value. The licence decides these settings.
func checkLicenseSettings(settings []licenseSetting, files, set []string) error {
	var conflicts []string
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			return fmt.Errorf("read values file %s: %w", file, err)
		}
		var values map[string]any
		if err := yaml.Unmarshal(raw, &values); err != nil {
			return fmt.Errorf("read values file %s: %w", file, err)
		}
		for _, setting := range settings {
			if value, ok := lookupValue(values, setting.path); ok && setting.conflicts(value) {
				conflicts = append(conflicts, fmt.Sprintf("%s sets %s to %q", file, setting.option(), value))
			}
		}
	}
	for _, assignment := range set {
		key, value, _ := strings.Cut(assignment, "=")
		for _, setting := range settings {
			if key == setting.option() && setting.conflicts(value) {
				conflicts = append(conflicts, fmt.Sprintf("--set sets %s to %q", key, value))
			}
		}
	}
	if len(conflicts) > 0 {
		slices.Sort(conflicts)
		return fmt.Errorf("%w: the licence decides these settings: %s; remove them from the values", ErrLicenseConflict, strings.Join(conflicts, "; "))
	}
	return nil
}

func lookupValue(values map[string]any, path []string) (string, bool) {
	var node any = values
	for _, key := range path {
		object, ok := node.(map[string]any)
		if !ok {
			return "", false
		}
		if node, ok = object[key]; !ok {
			return "", false
		}
	}
	if node == nil {
		return "", false
	}
	return fmt.Sprint(node), true
}

// ErrLicenseConflict is returned when the values set a setting that the
// licence decides to another value.
var ErrLicenseConflict = errors.New("the values conflict with the licence")
