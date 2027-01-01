package release

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/nullify-platform/cli/selfhosted/trust"
)

const (
	maxAnswerBytes = 4 << 20
	// MaxFileBytes is the size limit of one release file that Fetch reads into memory.
	MaxFileBytes = 256 << 20
)

// Artifact is a group of release files that a download request asks for.
type Artifact string

// Artifacts of the distribution service.
const (
	// ArtifactRelease is release.json, its signature, the signing public keys, the image values and the chart
	// of the Kubernetes collector.
	ArtifactRelease Artifact = "release"
	// ArtifactBundle is the offline bundle of each architecture, with its SHA-256 and its signature. It needs the air-gapped entitlement.
	ArtifactBundle Artifact = "bundle"
	// ArtifactVulnData is the newest signed vulnerability data bundle. It needs the air-gapped entitlement.
	ArtifactVulnData Artifact = "vuln-data"
	// ArtifactVulnDBSnapshot is the signed vulnerability database snapshot that a release pins.
	ArtifactVulnDBSnapshot Artifact = "vuln-db-snapshot"
	// ArtifactNotes is the release notes of a release (schema 3).
	ArtifactNotes Artifact = "notes"
	// ArtifactCatalog is the model and provider catalog of a release (schema 3).
	ArtifactCatalog Artifact = "catalog"
	// ArtifactMigrations is the database migrations bundle of a release (schema 3).
	ArtifactMigrations Artifact = "migrations"
	// ArtifactInfra is the archive of the Terraform modules of a release.
	ArtifactInfra Artifact = "infra"
	// ArtifactSBOM is the software bills of materials of a release and the scan report of its images.
	ArtifactSBOM Artifact = "sbom"
	// ArtifactNotices is the licence notices of the third-party software in a release.
	ArtifactNotices Artifact = "notices"
)

// Credentials is the content of the licence file (nullify-license.json): the signed licence document and the
// install credential that authenticates every call to Nullify.
type Credentials struct {
	License    json.RawMessage `json:"license"`
	Credential string          `json:"credential"`
}

// Client calls the distribution service with the licence file.
type Client struct {
	base  *url.URL
	creds Credentials
	http  *http.Client
	// PreferRegistryReplica requests the regional ECR replica even when the
	// distribution URL goes through a custom proxy or PrivateLink hostname.
	PreferRegistryReplica bool
	// DisableRegistryReplica forces requests to omit registry_replica even when
	// the distribution URL is regional (for example distribution.eu.nullify.ai)
	// so releases pinned to the primary ECR registry receive matching credentials.
	DisableRegistryReplica bool
	// stall and retryWait are the limits of FetchLargeFile.
	stall     time.Duration
	retryWait func(idle int) time.Duration
}

// NewClient returns a client of the distribution service at baseURL. The address comes from the licence
// region or the install profile; it must be HTTPS. A nil httpClient uses a client with a 5 minute timeout.
func NewClient(baseURL string, creds Credentials, httpClient *http.Client) (*Client, error) {
	if baseURL == "" {
		return nil, errors.New("the distribution service address is not set; set it in the install profile")
	}
	base, err := url.Parse(baseURL)
	if err != nil || base.Scheme != "https" || base.Host == "" {
		return nil, fmt.Errorf("the distribution service address %q must be an https:// URL", baseURL)
	}
	if creds.Credential == "" {
		return nil, errors.New("the licence file has no credential")
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 5 * time.Minute}
	}
	return &Client{base: base, creds: creds, http: httpClient, stall: stallTimeout, retryWait: retryWait}, nil
}

// SignedIndex is the answer of POST /v1/releases: the signed index of every release, the versions that the
// licence may use and the registry that serves them.
type SignedIndex struct {
	Index     []byte
	Signature []byte
	Entitled  []string
	Registry  string
}

type releasesAnswer struct {
	Index     string   `json:"index"`
	Signature string   `json:"signature"`
	Entitled  []string `json:"entitled"`
	Registry  string   `json:"registry"`
}

// Download is a link to one release file.
type Download struct {
	Name      string    `json:"name"`
	URL       string    `json:"url"`
	ExpiresAt time.Time `json:"expires_at"`
}

// RegistryToken is a registry login that expires.
type RegistryToken struct {
	Registry         string    `json:"registry"`
	Username         string    `json:"username"`
	Password         string    `json:"password"`
	ExpiresAt        time.Time `json:"expires_at"`
	DockerConfigJSON string    `json:"docker_config_json"`
	// NewerLicenseID names the current licence of the installation when the
	// licence that was sent is older.
	NewerLicenseID string `json:"newer_license_id,omitempty"`
}

// Releases calls POST /v1/releases.
func (c *Client) Releases(ctx context.Context) (SignedIndex, error) {
	var answer releasesAnswer
	body := map[string]any{"license": c.creds.License}
	if c.prefersRegistryReplica() {
		body["registry_replica"] = true
	}
	if err := c.call(ctx, "/v1/releases", body, &answer); err != nil {
		return SignedIndex{}, err
	}

	index, err := base64.StdEncoding.DecodeString(answer.Index)
	if err != nil || len(index) == 0 {
		return SignedIndex{}, fmt.Errorf("%w: the release index in the answer is not base64", ErrInvalidManifest)
	}
	if answer.Signature == "" {
		return SignedIndex{}, fmt.Errorf("%w: the answer has no index signature", trust.ErrBadSignature)
	}
	return SignedIndex{Index: index, Signature: []byte(answer.Signature), Entitled: answer.Entitled, Registry: answer.Registry}, nil
}

// Downloads calls POST /v1/downloads for the files of artifacts of release version.
func (c *Client) Downloads(ctx context.Context, version string, artifacts ...Artifact) ([]Download, error) {
	var answer struct {
		Downloads []Download `json:"downloads"`
	}
	body := map[string]any{"license": c.creds.License, "version": version, "artifacts": artifacts}
	if err := c.call(ctx, "/v1/downloads", body, &answer); err != nil {
		return nil, err
	}
	return answer.Downloads, nil
}

// RegistryToken calls POST /v1/registry/token.
func (c *Client) RegistryToken(ctx context.Context) (RegistryToken, error) {
	var token RegistryToken
	body := map[string]any{"license": c.creds.License}
	if c.prefersRegistryReplica() {
		body["registry_replica"] = true
	}
	if err := c.call(ctx, registryTokenPath, body, &token); err != nil {
		return RegistryToken{}, err
	}
	if token.Registry == "" || token.Username == "" || token.Password == "" {
		return RegistryToken{}, errors.New("the registry token answer is incomplete")
	}
	return token, nil
}

func (c *Client) prefersRegistryReplica() bool {
	if c.DisableRegistryReplica {
		return false
	}
	if c.PreferRegistryReplica {
		return true
	}
	host := strings.ToLower(c.base.Hostname())
	return strings.HasPrefix(host, "distribution.eu.") || strings.HasPrefix(host, "distribution.us.")
}

// Fetch reads a download link into memory, up to MaxFileBytes. The link is presigned, so the request
// carries no credential.
func (c *Client) Fetch(ctx context.Context, d Download) ([]byte, error) {
	var buf bytes.Buffer
	if _, err := c.FetchTo(ctx, d, &limitedWriter{w: &buf, left: MaxFileBytes}); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// FetchTo streams a download link to w and returns the SHA-256 of the content.
func (c *Client) FetchTo(ctx context.Context, d Download, w io.Writer) ([sha256.Size]byte, error) {
	var sum [sha256.Size]byte
	link, err := url.Parse(d.URL)
	if err != nil || link.Scheme != "https" {
		return sum, fmt.Errorf("the download link of %s is not an https:// URL", d.Name)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, link.String(), nil)
	if err != nil {
		return sum, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return sum, fmt.Errorf("download %s: %w", d.Name, withoutURL(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return sum, fmt.Errorf("download %s: HTTP %d", d.Name, resp.StatusCode)
	}

	hash := sha256.New()
	if _, err := io.Copy(io.MultiWriter(w, hash), resp.Body); err != nil {
		return sum, fmt.Errorf("download %s: %w", d.Name, err)
	}
	copy(sum[:], hash.Sum(nil))
	return sum, nil
}

// ServedReleaseKey is the answer of GET /v1/release-key: the release signing
// key that the distribution service publishes.
type ServedReleaseKey struct {
	// Fingerprint is the SHA-256 of the DER SubjectPublicKeyInfo, in lowercase hex.
	Fingerprint  string `json:"fingerprint"`
	PublicKeyPEM string `json:"publicKeyPem"`
	Algorithm    string `json:"algorithm"`
}

// ReleaseKey calls GET /v1/release-key, which needs no licence.
func (c *Client) ReleaseKey(ctx context.Context) (ServedReleaseKey, error) {
	const path = "/v1/release-key"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base.JoinPath(path).String(), nil)
	if err != nil {
		return ServedReleaseKey{}, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return ServedReleaseKey{}, fmt.Errorf("call %s: %w", path, err)
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswerBytes))
	if err != nil {
		return ServedReleaseKey{}, fmt.Errorf("read the answer of %s: %w", path, err)
	}

	if resp.StatusCode != http.StatusOK {
		return ServedReleaseKey{}, statusError(path, resp.StatusCode, answer)
	}
	var key ServedReleaseKey
	if err := json.Unmarshal(answer, &key); err != nil {
		return ServedReleaseKey{}, fmt.Errorf("decode the answer of %s: %w", path, err)
	}
	return key, nil
}

// call sends the licence and the credential to the distribution service. It
// follows no redirect, so they go to no other address.
func (c *Client) call(ctx context.Context, path string, body, out any) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	endpoint := c.base.JoinPath(path)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.creds.Credential)

	client := *c.http
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("call %s: %w", path, err)
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswerBytes))
	if err != nil {
		return fmt.Errorf("read the answer of %s: %w", path, err)
	}

	if resp.StatusCode != http.StatusOK {
		return statusError(path, resp.StatusCode, answer)
	}
	if err := json.Unmarshal(answer, out); err != nil {
		return fmt.Errorf("decode the answer of %s: %w", path, err)
	}
	return nil
}

func statusError(path string, code int, answer []byte) error {
	var body struct {
		Error string `json:"error"`
	}
	message := http.StatusText(code)
	if json.Unmarshal(answer, &body) == nil && body.Error != "" {
		message = body.Error
	}

	var sentinel error
	next := ""
	switch code {
	case http.StatusUnauthorized:
		sentinel, next = ErrUnauthorized, renewLicenseStep
	case http.StatusForbidden:
		sentinel, next = ErrForbidden, renewLicenseStep
	case http.StatusNotFound:
		sentinel = ErrNotPublished
	case http.StatusTooManyRequests:
		if body.Error == "" {
			return fmt.Errorf("%s: HTTP %d: %s: run the command again in a minute", path, code, message)
		}
		sentinel, next = ErrQuotaExceeded, quotaStep(path)
	default:
		return fmt.Errorf("%s: HTTP %d: %s", path, code, message)
	}
	return fmt.Errorf("%w: %s: %s%s", sentinel, path, message, next)
}

// registryTokenPath is the path that gives a registry login.
const registryTokenPath = "/v1/registry/token"

// quotaStep says what the daily limit of path counts, when it resets and what
// it means for the running install. An older release uses the same limits for
// its own requests.
func quotaStep(path string) string {
	counts, waits := "requests for release files", "the next update of the vulnerability data"
	if path == registryTokenPath {
		counts, waits = "registry logins", "the refresh of the image pull login"
	}
	return ". The limit counts the " + counts + " of the licence in one day, and it resets at 00:00 UTC. The install keeps running and scanning; only in an older release, " +
		waits + " can fail until then. Run the command again after the reset, or ask Nullify support to raise the limit"
}

// renewLicenseStep is the next step after the distribution service refuses
// the licence: an expired, revoked or replaced licence needs the newest one.
const renewLicenseStep = ". If the licence expired or Nullify sent a newer one, install the newest licence with " +
	"nullify selfhosted license install nullify-license.json --apply, then refresh the image pull Secrets with " +
	"nullify selfhosted registry pull-secret refresh --apply. Else ask Nullify support"

type limitedWriter struct {
	w    io.Writer
	left int64
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > l.left {
		return 0, fmt.Errorf("the file is larger than %d bytes", MaxFileBytes)
	}
	l.left -= int64(len(p))
	return l.w.Write(p)
}
