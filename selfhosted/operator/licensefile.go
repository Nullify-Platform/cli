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
	ID           string    `json:"license_id"`
	Customer     string    `json:"customer"`
	InstallID    string    `json:"install_id"`
	Plan         string    `json:"plan"`
	NotBefore    time.Time `json:"not_before"`
	ExpiresAt    time.Time `json:"expires_at"`
	GraceDays    int       `json:"grace_days"`
	Products     []string  `json:"products"`
	BillingModes []string  `json:"billing_modes,omitempty"`
	AIModes      []string  `json:"ai_modes,omitempty"`
	CloudURL     string    `json:"cloud_url,omitempty"`
	Connectivity string    `json:"connectivity,omitempty"`
	Region       string    `json:"region,omitempty"`
	AISource     string    `json:"ai_source,omitempty"`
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

// licenseSecretData returns the data of the licence Secret of a release.
func (b LicenseBundle) licenseSecretData() (map[string][]byte, error) {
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

// licenseSetting is a chart value that the licence decides.
type licenseSetting struct {
	path  []string
	value string
}

func (s licenseSetting) option() string {
	return strings.Join(s.path, ".")
}

// Values of the AI source claim.
const (
	aiSourceGateway = "nullify-gateway"
	aiSourceBYOK    = "byok"
)

// licenseSettings returns the chart values that the claims decide: the
// billing mode, the billing origin and the AI mode.
func licenseSettings(claims LicenseClaims) []licenseSetting {
	var settings []licenseSetting
	switch {
	case claims.Connectivity == "airgapped":
		settings = append(settings, licenseSetting{path: []string{"billing", "mode"}, value: "offline"})
	case len(claims.BillingModes) == 1:
		settings = append(settings, licenseSetting{path: []string{"billing", "mode"}, value: claims.BillingModes[0]})
	}
	if claims.CloudURL != "" {
		settings = append(settings, licenseSetting{path: []string{"billing", "cloud", "url"}, value: claims.CloudURL})
	}
	switch {
	case claims.AISource == aiSourceGateway:
		settings = append(settings, licenseSetting{path: []string{"ai", "mode"}, value: "nullifyGateway"})
	case claims.AISource == "" && len(claims.AIModes) == 1:
		settings = append(settings, licenseSetting{path: []string{"ai", "mode"}, value: claims.AIModes[0]})
	}
	return settings
}

// licenseValues returns a values document with the settings.
func licenseValues(settings []licenseSetting) map[string]any {
	values := map[string]any{}
	for _, setting := range settings {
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
			if value, ok := lookupValue(values, setting.path); ok && value != "" && value != setting.value {
				conflicts = append(conflicts, fmt.Sprintf("%s sets %s to %q", file, setting.option(), value))
			}
		}
	}
	for _, assignment := range set {
		key, value, _ := strings.Cut(assignment, "=")
		for _, setting := range settings {
			if key == setting.option() && value != "" && value != setting.value {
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
