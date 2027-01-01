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
func (s *settings) releaseKeys() (trust.KeySet, error) {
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
	return set, nil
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
// and refuses when the key that it publishes is not a release key of keys.
func (s *settings) checkServedReleaseKey(ctx context.Context, client *release.Client, keys trust.KeySet) error {
	served, err := client.ReleaseKey(ctx)
	if err != nil {
		return fmt.Errorf("read the release key that the distribution service publishes, to check --release-key-file: %w", err)
	}
	keys = keys.For(trust.PurposeRelease)
	for _, key := range keys {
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

func fingerprints(keys trust.KeySet) []string {
	var out []string
	for _, key := range keys {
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
func (s *settings) testReleaseKeys(path string) (trust.KeySet, error) {
	warn := s.errOut != nil && s.warnedReleaseKeyFile != path
	if warn {
		s.warnedReleaseKeyFile = path
		_, _ = fmt.Fprintf(s.errOut, "nullify selfhosted: WARNING: the release keys of %s replace the release keys of this CLI; use them only for a Nullify test install\n", path)
	}
	if s.g.license != "" {
		lic, err := s.localLicense()
		if err != nil {
			return nil, err
		}
		if err := s.checkReleaseKeyFileLicense(lic.claims); err != nil {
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
	if len(set.For(trust.PurposeRelease)) == 0 {
		return nil, fmt.Errorf("%w: %s has no PUBLIC KEY block with the header %s: %s", trust.ErrNoReleaseKeys, path, trust.HeaderPurpose, trust.PurposeRelease)
	}
	if warn {
		for _, key := range set {
			_, _ = fmt.Fprintf(s.errOut, "nullify selfhosted: %s key %s of %s\n", key.Purpose, key.Fingerprint, path)
		}
	}
	return set, nil
}

// checkReleaseKeyFileLicense refuses --release-key-file with a licence that is
// not a Nullify test licence, also when the licence comes from the cluster.
func (s *settings) checkReleaseKeyFileLicense(claims LicenseClaims) error {
	if s.releaseKeyFile() == "" || (claims.Deployment != nil && claims.Deployment.StaffTestStack) {
		return nil
	}
	return fmt.Errorf("%w: --release-key-file (%s) is only for a Nullify test licence; licence %s is not one, so remove the option", ErrInvalidOption, EnvReleaseKeyFile, claims.ID)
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

// parsedLicense is a licence bundle with the claims of its licence.
type parsedLicense struct {
	bundle LicenseBundle
	claims LicenseClaims
}

func newParsedLicense(bundle LicenseBundle) (parsedLicense, error) {
	claims, err := bundle.claims()
	if err != nil {
		return parsedLicense{}, err
	}
	return parsedLicense{bundle: bundle, claims: claims}, nil
}

// newerThan reports whether l is a later licence of the install of other.
func (l parsedLicense) newerThan(other parsedLicense) bool {
	return l.claims.InstallID == other.claims.InstallID && olderLicense(other.claims, l.claims)
}

// hasLocalLicense reports whether the command needs no cluster to find its
// licence.
func (s *settings) hasLocalLicense() bool {
	return s.installLicense != nil || s.g.license != ""
}

// localLicense reads the licence file of --license or of the profile, or
// returns the licence that setup or install keeps (resolveInstallLicense).
func (s *settings) localLicense() (parsedLicense, error) {
	if s.installLicense != nil {
		return s.installLicense.parsedLicense, nil
	}
	if s.g.license == "" {
		return parsedLicense{}, fmt.Errorf("%w: pass --license %s or add it to the install profile (nullify selfhosted install add)", ErrInvalidOption, LicenseFileName)
	}
	bundle, err := readLicenseBundle(s.g.license)
	if err != nil {
		return parsedLicense{}, err
	}
	return newParsedLicense(bundle)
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

// licensePurpose is what a command does with the release channel of a licence.
type licensePurpose int

const (
	// forOperation refuses an air-gapped install profile or licence, which
	// never calls Nullify.
	forOperation licensePurpose = iota
	// forDownload lets a connected machine download the offline artifacts of an
	// air-gapped licence.
	forDownload
)

// inheritClusterCredential returns lic with the install credential of the
// cluster licence Secret when lic has none and belongs to the same
// installation (or either licence names no install ID).
func inheritClusterCredential(ctx context.Context, k *kube, lic parsedLicense) parsedLicense {
	installed, err := clusterLicense(ctx, k)
	if err != nil || installed.bundle.Credential == "" {
		return lic
	}
	if lic.claims.InstallID != "" && installed.claims.InstallID != "" && lic.claims.InstallID != installed.claims.InstallID {
		return lic
	}
	lic.bundle.Credential = installed.bundle.Credential
	return lic
}

// clusterLicense reads the licence of the licence Secret of the release.
func clusterLicense(ctx context.Context, k *kube) (parsedLicense, error) {
	bundle, err := licenseSecretBundle(ctx, k)
	if err != nil {
		return parsedLicense{}, err
	}
	lic, err := newParsedLicense(bundle)
	if err != nil {
		return parsedLicense{}, fmt.Errorf("read the licence in the licence Secret of the release: %w", err)
	}
	return lic, nil
}

// resolveLicense returns the licence of a command: --license (or the licence
// of the install profile) first, else the licence Secret of the release. A
// renewal file has no credential, so on a connected install it gets the
// credential of the licence Secret. It calls cluster only when it needs the
// licence Secret.
func (s *settings) resolveLicense(ctx context.Context, cluster func() (*kube, error)) (parsedLicense, error) {
	if s.hasLocalLicense() {
		lic, err := s.localLicense()
		if err != nil {
			if s.g.licenseFromProfile && s.installLicense == nil && errors.Is(err, os.ErrNotExist) {
				if k, kErr := cluster(); kErr == nil {
					if installed, cErr := clusterLicense(ctx, k); cErr == nil {
						return installed, nil
					}
				}
			}
			return lic, err
		}
		if s.g.licenseFromProfile && s.installLicense == nil {
			if k, kErr := cluster(); kErr == nil {
				if installed, cErr := clusterLicense(ctx, k); cErr == nil {
					if installed.newerThan(lic) || !s.installProfileFor(installed.claims).CanCallDistribution() {
						return installed, nil
					}
				}
			}
		}
		if lic.bundle.Credential != "" || !s.installProfileFor(lic.claims).CanCallDistribution() {
			return lic, nil
		}
		if k, err := cluster(); err == nil {
			lic = inheritClusterCredential(ctx, k, lic)
		}
		return lic, nil
	}

	k, err := cluster()
	if err != nil {
		return parsedLicense{}, err
	}
	return clusterLicense(ctx, k)
}

// installedLicense is resolveLicense for a command that has the client of the
// cluster. k is nil for a command that reads no cluster.
func (s *settings) installedLicense(ctx context.Context, k *kube) (parsedLicense, error) {
	return s.resolveLicense(ctx, func() (*kube, error) {
		if k == nil {
			return nil, fmt.Errorf("%w: pass --license %s or add it to the install profile (nullify selfhosted install add)", ErrInvalidOption, LicenseFileName)
		}
		return k, nil
	})
}

// commandChannel returns the release channel of the licence that
// resolveLicense finds for cmd. An operator on a new machine then needs no
// local copy of the licence.
func (s *settings) commandChannel(ctx context.Context, cmd *cobra.Command, purpose licensePurpose) (*release.Channel, error) {
	lic, err := s.resolveLicense(ctx, func() (*kube, error) { return s.kube(cmd) })
	if err != nil {
		return nil, s.licenseNeeded(err)
	}
	return s.channel(ctx, lic, purpose)
}

// licenseNeeded names the sources of a licence in the error of a command that
// found none.
func (s *settings) licenseNeeded(err error) error {
	if s.hasLocalLicense() || errors.Is(err, ErrLicenseInvalid) {
		return err
	}
	return fmt.Errorf("%w: pass --license %s, add it to the install profile (nullify selfhosted install add), or give the kube context of the install so that the CLI reads its licence Secret: %w", ErrInvalidOption, LicenseFileName, err)
}

// channel returns the release channel of a licence. With --release-key-file,
// it checks that the distribution service publishes a key of that file.
func (s *settings) channel(ctx context.Context, lic parsedLicense, purpose licensePurpose) (*release.Channel, error) {
	if err := s.checkReleaseKeyFileLicense(lic.claims); err != nil {
		return nil, err
	}
	client, err := s.distributionClient(lic, nil, purpose)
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

// distributionClient returns a client of the distribution service that
// authenticates with the credential of the licence. values is nil without a
// release.
func (s *settings) distributionClient(lic parsedLicense, values *chartValues, purpose licensePurpose) (*release.Client, error) {
	p := s.installProfileFor(lic.claims)
	allowed := p.CanCallDistribution()
	if purpose == forDownload {
		allowed = p.CanDownloadOfflineArtifacts()
	}
	if !allowed {
		return nil, errAirgapped
	}
	address, err := s.distributionFor(lic.claims, values)
	if err != nil {
		return nil, err
	}
	if lic.bundle.Credential == "" {
		return nil, fmt.Errorf("%w: %s has no credential. A renewal file has none: the credential of the first licence file of this installation stays valid, "+
			"and license install keeps it in the licence Secret. Pass that first file", ErrLicenseInvalid, firstNonEmpty(s.g.license, "the licence"))
	}
	client, err := release.NewClient(address.url, release.Credentials{License: lic.bundle.License, Credential: lic.bundle.Credential}, s.distributionOptions().HTTPClient)
	if err != nil {
		return nil, err
	}
	preferReplica := preferRegistryReplica(lic.claims, values)
	client.PreferRegistryReplica = preferReplica
	client.DisableRegistryReplica = !preferReplica
	return client, nil
}

// preferRegistryReplica reports whether distribution should mint credentials
// for the regional ECR replica (eu-central-1 or us-east-1) instead of the
// primary AU registry (ap-southeast-2). When the release values already pin a
// managed pull registry, match its ECR region so Helm/GitOps releases using
// the chart default registry do not fail ExpectedRegistry validation.
func preferRegistryReplica(claims LicenseClaims, values *chartValues) bool {
	if values != nil {
		if expected := strings.TrimSpace(values.managedPullRegistry()); expected != "" {
			if match := ecrRegistry.FindStringSubmatch(strings.ToLower(expected)); match != nil {
				return match[1] == "eu-central-1" || match[1] == "us-east-1"
			}
			return false
		}
	}
	region := strings.ToLower(strings.TrimSpace(claims.RegionValue()))
	return region == "eu" || region == "us"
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
func (s *settings) newInstallChart(cmd *cobra.Command, lic parsedLicense) (chartSource, func(), error) {
	chart, cleanup, err := s.licensedChart(cmd, lic)
	version := strings.TrimPrefix(s.version, "v")
	if s.chart != "" || version == "" {
		return chart, cleanup, err
	}
	if withdrawn := s.cachedWithdrawal(version); withdrawn != nil {
		if err == nil {
			cleanup()
		}
		return chartSource{}, nil, withdrawn
	}
	return chart, cleanup, err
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

// licensedChart returns the chart of --chart, else the signed chart of
// --version, or of the newest release that the licence allows. cleanup removes
// the private chart copy.
func (s *settings) licensedChart(cmd *cobra.Command, lic parsedLicense) (chartSource, func(), error) {
	if s.chart != "" {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "nullify selfhosted: --chart %s is not checked against a signed release.json\n", s.chart)
		return chartSource{ref: s.chart, version: s.version}, func() {}, nil
	}
	return s.signedChart(cmd, lic, s.version)
}

// signedChart returns the signed chart of version for the licence: pulled by
// digest from the registry with the licence credential, or from the release
// cache of an imported offline bundle on an air-gapped install. helm reads a
// private copy of the verified archive, which cleanup removes.
func (s *settings) signedChart(cmd *cobra.Command, lic parsedLicense, version string) (chartSource, func(), error) {
	if err := s.checkReleaseKeyFileLicense(lic.claims); err != nil {
		return chartSource{}, nil, err
	}
	var path, found, sum string
	var err error
	if s.installProfileFor(lic.claims).ReleaseSource() == ReleaseSourceOfflineBundle {
		if path, found, sum, err = s.cachedChart(version); err != nil {
			return chartSource{}, nil, fmt.Errorf("find the chart of the air-gapped install (import the offline bundle with nullify selfhosted bundle import, or pass --chart): %w", err)
		}
	} else if path, found, sum, err = s.pullChart(cmd.Context(), lic, version); err != nil {
		return chartSource{}, nil, err
	}
	return privateSignedChart(cmd.ErrOrStderr(), path, found, sum)
}

// privateSignedChart returns a private copy of the verified archive at path,
// which cleanup removes, and prints the release that it comes from.
func privateSignedChart(stderr io.Writer, path, version, sum string) (chartSource, func(), error) {
	private, _, cleanup, err := privateChart(path, sum)
	if err != nil {
		return chartSource{}, nil, err
	}
	_, _ = fmt.Fprintf(stderr, "nullify selfhosted: chart %s, signed release %s\n", private, version)
	return chartSource{ref: private}, cleanup, nil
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
func (s *settings) pullChart(ctx context.Context, lic parsedLicense, version string) (string, string, string, error) {
	ch, err := s.channel(ctx, lic, forOperation)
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
