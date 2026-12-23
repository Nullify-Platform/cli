package operator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/nullify-platform/cli/selfhosted/region"
	"github.com/nullify-platform/cli/selfhosted/release"
	"github.com/nullify-platform/cli/selfhosted/trust"
)

// now returns the time of the release checks.
func (s *settings) now() time.Time {
	if d := s.opts.Distribution; d != nil && d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

// releaseKeys returns the trusted release signing keys.
func (s *settings) releaseKeys() (release.KeySet, error) {
	if d := s.opts.Distribution; d != nil && d.Keys != nil {
		return d.Keys, nil
	}
	if path := s.releaseKeyFile(); path != "" {
		return s.testReleaseKeys(path)
	}
	set, err := trust.ReleaseKeys()
	if err != nil {
		return nil, noReleaseKeyError(err, s.chart)
	}
	return releaseKeySet(set), nil
}

// EnvReleaseKeyFile is the environment variable of --release-key-file.
const EnvReleaseKeyFile = "NULLIFY_SELFHOSTED_RELEASE_KEY_FILE"

// ErrReleaseKeyMismatch is returned when the distribution service publishes a
// release key that is not in the key file of --release-key-file.
var ErrReleaseKeyMismatch = errors.New("the distribution service publishes another release key")

// releaseKeyFile is the key file of --release-key-file or its environment
// variable, or empty.
func (s *settings) releaseKeyFile() string {
	if d := s.opts.Distribution; d != nil && d.Keys != nil {
		return ""
	}
	return settingFromEnv(s.g.releaseKeyFile, EnvReleaseKeyFile, "")
}

// checkServedReleaseKey reads GET /v1/release-key of the distribution service
// and refuses when the key that it publishes is not in keys.
func (s *settings) checkServedReleaseKey(ctx context.Context, client *release.Client, keys release.KeySet) error {
	served, err := client.ReleaseKey(ctx)
	if err != nil {
		return fmt.Errorf("read the release key that the distribution service publishes, to check --release-key-file: %w", err)
	}
	for _, key := range keys.ReleaseKeys() {
		if strings.EqualFold(key.Fingerprint, served.Fingerprint) {
			if s.errOut != nil && s.warnedServedReleaseKey != served.Fingerprint {
				s.warnedServedReleaseKey = served.Fingerprint
				_, _ = fmt.Fprintf(s.errOut, "nullify selfhosted: the distribution service publishes release key %s, which the release key file holds\n", served.Fingerprint)
			}
			return nil
		}
	}
	return fmt.Errorf("%w: it publishes %s, and --release-key-file holds %s", ErrReleaseKeyMismatch, served.Fingerprint, strings.Join(fingerprints(keys), ", "))
}

func fingerprints(keys release.KeySet) []string {
	var out []string
	for _, key := range keys.ReleaseKeys() {
		out = append(out, key.Fingerprint)
	}
	return out
}

// testReleaseKeys returns the keys of the key file path (the format of
// release-keys.pem), which replace the keys of the build for a Nullify test
// install. It warns on every use. It refuses when the licence of the command
// is not a Nullify test licence (deployment.staff_test_stack). The CLI does
// not verify the licence signature, so this check stops mistakes, not an
// attacker; the cluster verifies the licence.
func (s *settings) testReleaseKeys(path string) (release.KeySet, error) {
	warn := s.errOut != nil && s.warnedReleaseKeyFile != path
	if warn {
		s.warnedReleaseKeyFile = path
		_, _ = fmt.Fprintf(s.errOut, "nullify selfhosted: WARNING: the release keys of %s replace the release keys of this CLI; use them only for a Nullify test install\n", path)
	}
	if s.g.license != "" {
		_, claims, err := s.licenseClaims()
		if err != nil {
			return nil, err
		}
		if err := s.checkReleaseKeyFileLicense(claims); err != nil {
			return nil, err
		}
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read the release key file: %w", err)
	}
	set, err := trust.ParseKeys(raw)
	if err != nil {
		return nil, err
	}
	if len(set) == 0 {
		return nil, fmt.Errorf("%w: %s has no PUBLIC KEY block", trust.ErrNoReleaseKeys, path)
	}
	if warn {
		for _, key := range set {
			_, _ = fmt.Fprintf(s.errOut, "nullify selfhosted: release key %s of %s\n", key.Fingerprint, path)
		}
	}
	return releaseKeySet(set), nil
}

// checkReleaseKeyFileLicense refuses --release-key-file with a licence that is
// not a Nullify test licence, also when the licence comes from the cluster.
func (s *settings) checkReleaseKeyFileLicense(claims LicenseClaims) error {
	if s.releaseKeyFile() == "" || (claims.Deployment != nil && claims.Deployment.StaffTestStack) {
		return nil
	}
	return fmt.Errorf("%w: --release-key-file (%s) is only for a Nullify test licence; licence %s is not one, so remove the option", ErrInvalidOption, EnvReleaseKeyFile, claims.ID)
}

func releaseKeySet(set trust.KeySet) release.KeySet {
	keys := make(release.Keys, 0, len(set))
	for _, key := range set {
		keys = append(keys, release.Key{PublicKey: key.PublicKey, Fingerprint: key.Fingerprint, NotBefore: key.NotBefore, NotAfter: key.NotAfter})
	}
	return keys
}

// noReleaseKeyError adds to err what the operator can do without a release
// signing key. It names no way around the signature check. --chart does not
// replace the signed release index, so a command that has --chart gets that
// reason too.
func noReleaseKeyError(err error, chart string) error {
	if chart != "" {
		return fmt.Errorf("%w; this command reads the signed release index, and --chart does not replace it", err)
	}
	return fmt.Errorf("%w. Self-hosted releases are not open yet when the newest CLI says this: a newer CLI, another flag or a retry does not help. Ask your Nullify contact when they open", err)
}

// releaseCache returns the release cache.
func (s *settings) releaseCache() (*release.Cache, error) {
	if d := s.opts.Distribution; d != nil && d.CacheDir != "" {
		return release.NewCache(d.CacheDir), nil
	}
	dir, err := release.DefaultCacheDir()
	if err != nil {
		return nil, err
	}
	return release.NewCache(dir), nil
}

// licenseClaims reads the licence file of --license or of the profile, or
// returns the licence that setup or install keeps (resolveInstallLicense).
func (s *settings) licenseClaims() (LicenseBundle, LicenseClaims, error) {
	if s.installLicense != nil {
		return s.installLicense.bundle, s.installLicense.claims, nil
	}
	if s.g.license == "" {
		return LicenseBundle{}, LicenseClaims{}, fmt.Errorf("%w: pass --license %s or add it to the install profile (nullify selfhosted install add)", ErrInvalidOption, LicenseFileName)
	}
	bundle, err := readLicenseBundle(s.g.license)
	if err != nil {
		return LicenseBundle{}, LicenseClaims{}, err
	}
	claims, err := bundle.claims()
	if err != nil {
		return LicenseBundle{}, LicenseClaims{}, err
	}
	return bundle, claims, nil
}

// distributionAddress is the address of the distribution service and what gave
// it.
type distributionAddress struct {
	url    string
	source string
	// region reports an address of the region table.
	region bool
}

func (a distributionAddress) String() string {
	return a.url + " (from " + a.source + ")"
}

// tokenServiceValue is the chart value with the address from which the release
// itself gets its registry logins.
const tokenServiceValue = "advanced.images.pullCredentials.tokenServiceURL"

// tokenServiceAddress is the form of tokenServiceValue that the chart accepts.
var tokenServiceAddress = regexp.MustCompile(`^https://[^/@?#\s]+(/[^?#\s]*)?$`)

// distributionURL is distributionFor without a release.
func (s *settings) distributionURL(claims LicenseClaims) (string, error) {
	address, err := s.distributionFor(claims, nil)
	return address.url, err
}

// distributionFor returns the address of the distribution service that gets
// the licence credential: --dist-url, else the profile's, else the one that
// the release of values uses, else the address of the region table for the
// licence region or the profile region. values is nil without a release. It
// never takes an address from a licence field: the CLI does not verify the
// licence signature, so a changed licence file must not send the credential to
// another host.
func (s *settings) distributionFor(claims LicenseClaims, values *chartValues) (distributionAddress, error) {
	if s.g.distURL != "" {
		return distributionAddress{url: s.g.distURL, source: "--dist-url"}, nil
	}
	if s.g.hasProfile && s.g.profile.DistURL != "" {
		return distributionAddress{url: s.g.profile.DistURL, source: "the install profile"}, nil
	}
	if values != nil && values.Advanced.Images.PullCredentials.TokenServiceURL != "" {
		url := values.Advanced.Images.PullCredentials.TokenServiceURL
		if !tokenServiceAddress.MatchString(url) {
			return distributionAddress{}, fmt.Errorf("%w: %s of the release is not an https address without a user, a query and a fragment; correct it, or give the address with --dist-url", ErrInvalidOption, tokenServiceValue)
		}
		return distributionAddress{url: url, source: tokenServiceValue + " of the release"}, nil
	}
	if name := claims.RegionValue(); name != "" {
		if _, err := region.Parse(name); err != nil {
			return distributionAddress{}, fmt.Errorf("%w: %w", ErrLicenseInvalid, err)
		}
	}
	if url := s.installProfileFor(claims).DistributionURL; url != "" {
		return distributionAddress{url: url, source: "the region of the licence or of the install profile", region: true}, nil
	}
	return distributionAddress{}, fmt.Errorf("%w: the licence names no region; pass --dist-url or set distURL in the install profile", ErrInvalidOption)
}

// channel returns the release channel of the licence. It refuses an
// air-gapped install profile or licence, which never calls Nullify.
func (s *settings) channel(ctx context.Context) (*release.Channel, LicenseClaims, error) {
	return s.channelWith(ctx, false)
}

// downloadChannel returns the release channel for a connected download command
// such as release download or vulndata download, which may fetch offline
// artifacts for an air-gapped licence from a connected machine. When --license
// and the install profile name no licence file, it falls back to the licence
// Secret of the release in the cluster.
func (s *settings) downloadChannel(ctx context.Context, cmd *cobra.Command) (*release.Channel, LicenseClaims, error) {
	bundle, claims, _, err := s.installLicenseForCommand(cmd)
	if err != nil {
		return nil, LicenseClaims{}, err
	}
	ch, err := s.channelForWith(ctx, bundle, claims, true)
	return ch, claims, err
}

func (s *settings) channelWith(ctx context.Context, allowConnectedDownload bool) (*release.Channel, LicenseClaims, error) {
	bundle, claims, err := s.licenseClaims()
	if err != nil {
		return nil, LicenseClaims{}, err
	}
	ch, err := s.channelForWith(ctx, bundle, claims, allowConnectedDownload)
	return ch, claims, err
}

// inheritClusterCredential copies the install credential from the cluster
// licence Secret into bundle when bundle has no credential and belongs to the
// same installation (or either licence names no install ID).
func inheritClusterCredential(ctx context.Context, k *kube, bundle *LicenseBundle, claims LicenseClaims) {
	if bundle.Credential != "" || k == nil {
		return
	}
	installed, err := licenseSecretBundle(ctx, k)
	if err != nil || installed.Credential == "" {
		return
	}
	installedClaims, err := installed.claims()
	if err != nil {
		return
	}
	if claims.InstallID != "" && installedClaims.InstallID != "" && claims.InstallID != installedClaims.InstallID {
		return
	}
	bundle.Credential = installed.Credential
}

// installedLicense returns the effective licence bundle, claims and install
// profile: --license (or the install profile licence) first, else the licence
// Secret of the release when k is not nil. When a local licence file is a
// renewal (no credential) for a connected profile and k is not nil, it
// inherits the credential of the cluster licence Secret without overriding a
// non-empty local credential.
func (s *settings) installedLicense(ctx context.Context, k *kube) (LicenseBundle, LicenseClaims, InstallProfile, error) {
	if s.installLicense != nil || s.g.license != "" {
		bundle, claims, err := s.licenseClaims()
		if err != nil {
			return LicenseBundle{}, LicenseClaims{}, InstallProfile{}, err
		}
		p := s.installProfileFor(claims)
		if bundle.Credential == "" && k != nil && p.CanCallDistribution() {
			inheritClusterCredential(ctx, k, &bundle, claims)
		}
		return bundle, claims, p, nil
	}
	if k == nil {
		return LicenseBundle{}, LicenseClaims{}, s.installProfile(), fmt.Errorf("%w: pass --license %s or add it to the install profile (nullify selfhosted install add)", ErrInvalidOption, LicenseFileName)
	}
	bundle, err := licenseSecretBundle(ctx, k)
	if err != nil {
		return LicenseBundle{}, LicenseClaims{}, s.installProfile(), err
	}
	claims, err := bundle.claims()
	if err != nil {
		return LicenseBundle{}, LicenseClaims{}, s.installProfile(), fmt.Errorf("read the licence in the licence Secret of the release: %w", err)
	}
	return bundle, claims, s.installProfileFor(claims), nil
}

// installLicenseForCommand resolves the effective licence bundle, claims and
// install profile for a command that may read the cluster licence Secret.
func (s *settings) installLicenseForCommand(cmd *cobra.Command) (LicenseBundle, LicenseClaims, InstallProfile, error) {
	if s.installLicense != nil || s.g.license != "" {
		bundle, claims, err := s.licenseClaims()
		if err != nil {
			return LicenseBundle{}, LicenseClaims{}, InstallProfile{}, err
		}
		p := s.installProfileFor(claims)
		if bundle.Credential == "" && p.CanCallDistribution() {
			if k, err := s.kube(cmd); err == nil {
				inheritClusterCredential(cmd.Context(), k, &bundle, claims)
			}
		}
		return bundle, claims, p, nil
	}

	k, err := s.kube(cmd)
	if err != nil {
		return LicenseBundle{}, LicenseClaims{}, s.installProfile(), fmt.Errorf("%w: pass --license %s, add it to the install profile (nullify selfhosted install add), or give the kube context of the install so that the CLI reads its licence Secret: %w", ErrInvalidOption, LicenseFileName, err)
	}
	bundle, claims, p, err := s.installedLicense(cmd.Context(), k)
	if err != nil {
		if errors.Is(err, ErrLicenseInvalid) {
			return LicenseBundle{}, LicenseClaims{}, p, err
		}
		return LicenseBundle{}, LicenseClaims{}, p, fmt.Errorf("%w: pass --license %s, add it to the install profile (nullify selfhosted install add), or give the kube context of the install so that the CLI reads its licence Secret: %w", ErrInvalidOption, LicenseFileName, err)
	}
	return bundle, claims, p, nil
}

// installChannel returns the release channel of the licence of --license or
// of the install profile, else of the licence Secret of the release, which
// the CLI reads with the kube access of the operator. An operator on a new
// machine then needs no local copy of the licence. A renewal file without a
// credential inherits the credential of the cluster licence Secret.
func (s *settings) installChannel(cmd *cobra.Command) (*release.Channel, error) {
	bundle, claims, _, err := s.installLicenseForCommand(cmd)
	if err != nil {
		return nil, err
	}
	return s.channelFor(cmd.Context(), bundle, claims)
}

// channelFor returns the release channel of a licence bundle. With
// --release-key-file, it checks that the distribution service publishes a key
// of that file.
func (s *settings) channelFor(ctx context.Context, bundle LicenseBundle, claims LicenseClaims) (*release.Channel, error) {
	return s.channelForWith(ctx, bundle, claims, false)
}

func (s *settings) channelForWith(ctx context.Context, bundle LicenseBundle, claims LicenseClaims, allowConnectedDownload bool) (*release.Channel, error) {
	if err := s.checkReleaseKeyFileLicense(claims); err != nil {
		return nil, err
	}
	client, err := s.distributionClientWith(bundle, claims, allowConnectedDownload)
	if err != nil {
		return nil, err
	}
	keys, err := s.releaseKeys()
	if err != nil {
		return nil, err
	}
	if s.releaseKeyFile() != "" {
		if err := s.checkServedReleaseKey(ctx, client, keys); err != nil {
			return nil, err
		}
	}
	cache, err := s.releaseCache()
	if err != nil {
		return nil, err
	}
	return &release.Channel{Client: client, Cache: cache, Keys: keys, Now: s.now, Registry: s.distributionOptions().Registry}, nil
}

// distributionClientWith returns a client of the distribution service that
// authenticates with the credential of the licence bundle.
func (s *settings) distributionClientWith(bundle LicenseBundle, claims LicenseClaims, allowConnectedDownload bool) (*release.Client, error) {
	return s.distributionClientFor(bundle, claims, nil, allowConnectedDownload)
}

// distributionClientFor is distributionClientWith for the release of values,
// or without one when values is nil.
func (s *settings) distributionClientFor(bundle LicenseBundle, claims LicenseClaims, values *chartValues, allowConnectedDownload bool) (*release.Client, error) {
	p := s.installProfileFor(claims)
	if allowConnectedDownload {
		if !p.CanDownloadOfflineArtifacts() {
			return nil, errAirgapped
		}
	} else if !p.CanCallDistribution() {
		return nil, errAirgapped
	}
	address, err := s.distributionFor(claims, values)
	if err != nil {
		return nil, err
	}
	if bundle.Credential == "" {
		return nil, fmt.Errorf("%w: %s has no credential. A renewal file has none: the credential of the first licence file of this installation stays valid, "+
			"and license install keeps it in the licence Secret. Pass that first file", ErrLicenseInvalid, firstNonEmpty(s.g.license, "the licence"))
	}
	return release.NewClient(address.url, release.Credentials{License: bundle.License, Credential: bundle.Credential}, s.distributionOptions().HTTPClient)
}

func (s *settings) distributionOptions() DistributionOptions {
	if s.opts.Distribution == nil {
		return DistributionOptions{}
	}
	return *s.opts.Distribution
}

// cachedRelease returns the cached and verified release.json of version, or
// of the newest cached release when version is empty.
func (s *settings) cachedRelease(version string) (*release.Manifest, *release.Cache, error) {
	keys, err := s.releaseKeys()
	if err != nil {
		return nil, nil, err
	}
	cache, err := s.releaseCache()
	if err != nil {
		return nil, nil, err
	}
	if version == "" {
		index, err := cache.Index(keys, s.now())
		if err != nil {
			return nil, nil, fmt.Errorf("read the cached release index (run nullify selfhosted update check or bundle import): %w", err)
		}
		latest, ok := index.Latest()
		if !ok {
			return nil, nil, fmt.Errorf("%w: the cached release index is empty", release.ErrNotCached)
		}
		version = latest.Version
	}
	m, err := cache.Manifest(keys, s.now(), version)
	if err != nil {
		return nil, nil, err
	}
	return m, cache, nil
}

// newInstallChart is licensedChart for a new install, which refuses a
// withdrawn release.
func (s *settings) newInstallChart(cmd *cobra.Command, lic *installLicenseFile) error {
	version, own := strings.TrimPrefix(s.version, "v"), s.chart != ""
	err := s.licensedChart(cmd, lic)
	if own || version == "" {
		return err
	}
	if withdrawn := s.cachedWithdrawal(version); withdrawn != nil {
		if s.removeChart != nil {
			s.removeChart()
			s.removeChart = nil
		}
		return withdrawn
	}
	return err
}

// cachedWithdrawal returns release.ErrWithdrawn when the cached release index
// withdraws version. Without a cached index that verifies, it returns nil.
func (s *settings) cachedWithdrawal(version string) error {
	keys, err := s.releaseKeys()
	if err != nil {
		return nil //nolint:nilerr // no key, so no index to read
	}
	cache, err := s.releaseCache()
	if err != nil {
		return nil //nolint:nilerr // no cache, so no index to read
	}
	index, err := cache.Index(keys, s.now())
	if err != nil {
		return nil //nolint:nilerr // no index that says something about version
	}
	return index.CheckNotWithdrawn(version)
}

// licensedChart sets --chart to the signed chart of the licence: pulled by
// digest from the registry with the licence credential, or from the release
// cache of an imported offline bundle on an air-gapped install. helm reads a
// private copy of the verified archive, which s.removeChart removes. A
// --chart that the user gives wins.
func (s *settings) licensedChart(cmd *cobra.Command, lic *installLicenseFile) error {
	stderr := cmd.ErrOrStderr()
	if s.chart != "" {
		_, _ = fmt.Fprintf(stderr, "nullify selfhosted: --chart %s is not checked against a signed release.json\n", s.chart)
		return nil
	}

	if err := s.checkReleaseKeyFileLicense(lic.claims); err != nil {
		return err
	}
	var path, version, sum string
	if s.installProfileFor(lic.claims).ReleaseSource() == ReleaseSourceOfflineBundle {
		var err error
		if path, version, sum, err = s.cachedChart(s.version); err != nil {
			return fmt.Errorf("find the chart of the air-gapped install (import the offline bundle with nullify selfhosted bundle import, or pass --chart): %w", err)
		}
	} else {
		var err error
		if path, version, sum, err = s.pullChart(cmd.Context(), lic, s.version); err != nil {
			return err
		}
	}
	return s.useSignedChart(stderr, path, version, sum)
}

// useSignedChart sets --chart to a private copy of the verified archive at
// path, which s.removeChart removes.
func (s *settings) useSignedChart(stderr io.Writer, path, version, sum string) error {
	private, _, remove, err := privateChart(path, sum)
	if err != nil {
		return err
	}
	s.removeChart = remove

	_, _ = fmt.Fprintf(stderr, "nullify selfhosted: chart %s, signed release %s\n", private, version)
	s.chart, s.version, s.signedChart = private, "", true
	return nil
}

// cachedChart returns the chart archive, the version and the archive sha256
// of a release in the cache of this machine. It checks the signature of
// release.json and the archive again.
func (s *settings) cachedChart(version string) (string, string, string, error) {
	m, cache, err := s.cachedRelease(version)
	if err != nil {
		return "", "", "", err
	}
	if err := s.checkOperable(m); err != nil {
		return "", "", "", err
	}
	archive, err := cache.ReadFile(m.Version, release.ChartArchiveName(m.Version))
	if err != nil {
		return "", "", "", err
	}
	if err := release.CheckChartArchive(m, archive); err != nil {
		return "", "", "", err
	}
	dir, err := cache.Dir(m.Version)
	if err != nil {
		return "", "", "", err
	}
	return filepath.Join(dir, release.ChartArchiveName(m.Version)), m.Version, m.Chart.ArchiveSHA256, nil
}

// checkOperable returns nil when this CLI can operate the release of m: it
// is at least the CLI version that m needs and reads the facts schema of the
// chart.
func (s *settings) checkOperable(m *release.Manifest) error {
	if err := m.CheckCLI(s.opts.CLIVersion); err != nil {
		return err
	}
	return m.CheckFactsSchema(supportedFactsSchemas...)
}

// pullChart downloads release.json of version (default the newest release
// that lic allows), checks it, checks that this CLI can operate the
// release, and pulls its chart by digest. A release that the licence still
// allows and that the cache of this machine holds is not downloaded again:
// the licence has a daily download limit. It returns the chart archive, the
// version and the archive sha256 that release.json pins.
func (s *settings) pullChart(ctx context.Context, lic *installLicenseFile, version string) (string, string, string, error) {
	ch, err := s.channelFor(ctx, lic.bundle, lic.claims)
	if err != nil {
		return "", "", "", err
	}
	releases, err := ch.Check(ctx)
	if err != nil {
		return "", "", "", err
	}
	if version == "" {
		latest, ok := releases.Index.Latest()
		if !ok {
			return "", "", "", fmt.Errorf("%w: the licence allows no release", release.ErrNotEntitled)
		}
		version = latest.Version
	}
	if _, ok := releases.Index.Entry(version); ok {
		if path, cached, sum, err := s.cachedChart(version); err == nil {
			return path, cached, sum, nil
		}
	}

	downloaded, err := ch.Download(ctx, version)
	if err != nil {
		return "", "", "", err
	}
	if err := s.checkOperable(downloaded.Manifest); err != nil {
		return "", "", "", err
	}
	path, err := ch.FetchChart(ctx, downloaded.Manifest)
	if err != nil {
		return "", "", "", err
	}
	return path, version, downloaded.Manifest.Chart.ArchiveSHA256, nil
}
