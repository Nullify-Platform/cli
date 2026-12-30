package release

import "errors"

// OutdatedCLIError is returned when a release needs a newer CLI. It wraps ErrCLITooOld or ErrUnsupportedSchema.
type OutdatedCLIError struct {
	// Version is the release.
	Version string
	err     error
}

func (e *OutdatedCLIError) Error() string { return e.err.Error() }

func (e *OutdatedCLIError) Unwrap() error { return e.err }

// TooNewCLIError is returned when this CLI no longer reads the facts schema of an older release. It wraps
// ErrUnsupportedSchema.
type TooNewCLIError struct {
	// Version is the release.
	Version string
	// CLIVersion is a CLI version that operates the release. It is empty when the release names none.
	CLIVersion string
	err        error
}

func (e *TooNewCLIError) Error() string { return e.err.Error() }

func (e *TooNewCLIError) Unwrap() error { return e.err }

var (
	// ErrKeyMismatch is returned when release.json names a signing key that is not the key that verified it.
	ErrKeyMismatch = errors.New("release.json names a signing key other than the key that verified it")
	// ErrUnsupportedSchema is returned for a release.json or index.json schema that this CLI cannot read.
	ErrUnsupportedSchema = errors.New("unsupported schema version")
	// ErrInvalidManifest is returned when release.json or index.json has a missing or malformed field.
	ErrInvalidManifest = errors.New("invalid release manifest")
	// ErrIndexReplayed is returned when a release index is older than the index in the local cache.
	ErrIndexReplayed = errors.New("the release index is older than the cached index")
	// ErrDigestMismatch is returned when downloaded content has a digest other than the release pins.
	ErrDigestMismatch = errors.New("digest mismatch")
	// ErrCLITooOld is returned when the release needs a newer CLI.
	ErrCLITooOld = errors.New("the release needs a newer CLI")
	// ErrUpgradePath is returned when the release cannot upgrade from, or roll back to, the installed version.
	ErrUpgradePath = errors.New("unsupported upgrade path")
	// ErrNotEntitled is returned when the releases that the licence can read do not include a version: it is
	// not published, or the licence gives no access to it.
	ErrNotEntitled = errors.New("the release is not published, or the licence does not include it")
	// ErrWithdrawn is returned when Nullify withdrew the release.
	ErrWithdrawn = errors.New("the release is withdrawn")
	// ErrUnauthorized is returned when the distribution service does not accept the licence credential.
	ErrUnauthorized = errors.New("the distribution service does not accept the licence")
	// ErrForbidden is returned when the distribution service refuses the licence access.
	ErrForbidden = errors.New("the distribution service refused access")
	// ErrNotPublished is returned when a release or file is not published.
	ErrNotPublished = errors.New("the release or file is not published")
	// ErrQuotaExceeded is returned when the daily request limit of the licence is reached.
	ErrQuotaExceeded = errors.New("the daily request limit of the licence is reached")
	// ErrArchitecture is returned for an offline bundle without the name of a known architecture.
	ErrArchitecture = errors.New("name the architecture of the bundle")
	// ErrDownloadInUse is returned when another process writes the same files.
	ErrDownloadInUse = errors.New("another download or import runs")
	// ErrForeignFile is returned when the name of a partial download is a link or a file of another user.
	ErrForeignFile = errors.New("not a file that this user owns; remove it, or use another directory")
	// ErrNoSpace is returned when a file does not fit on the disk.
	ErrNoSpace = errors.New("not enough disk space")
	// ErrOtherRegistry is returned when the distribution service names a registry that the signed release.json
	// does not list.
	ErrOtherRegistry = errors.New("the release does not name this registry")
	// ErrNotCached is returned when the local cache has no copy of an item.
	ErrNotCached = errors.New("not in the local release cache")
)
