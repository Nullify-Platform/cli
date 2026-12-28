// Package selfupdate installs Nullify CLI releases from GitHub over the
// running binary. It installs an archive only when the release's
// checksums.txt carries a valid signature of the release workflow and lists
// the archive's SHA-256.
package selfupdate

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	maxChecksumsBytes = 1 << 20
	maxArchiveBytes   = 256 << 20
	maxBinaryBytes    = 512 << 20
	maxVersionBytes   = 4096
	verifyTimeout     = 30 * time.Second
)

var (
	// ErrNoBuild means the release has no build for the platform.
	ErrNoBuild = errors.New("no release build for this platform")
	// ErrSignature means checksums.txt has no valid signature of the release
	// workflow.
	ErrSignature = errors.New("release signature is not valid")
	// ErrChecksum means a download does not match the release's checksums.txt.
	ErrChecksum = errors.New("checksum mismatch")
	// ErrNotWritable means the directory of the binary cannot be written, so
	// the binary cannot be replaced without other permissions.
	ErrNotWritable = errors.New("cannot write to the directory of the nullify binary")
	// ErrBadRelease means the release, or a binary in it, is not usable.
	ErrBadRelease = errors.New("release is not usable")

	errNotFound = errors.New("not found")
)

// releaseTag is a tag that is safe to put in a download URL.
var releaseTag = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

// Tag returns the release tag of version, which can lack the leading v.
func Tag(version string) (string, error) {
	tag := "v" + strings.TrimPrefix(version, "v")
	if !releaseTag.MatchString(tag) {
		return "", fmt.Errorf("%w: %q is not a version such as v1.2.3", ErrBadRelease, version)
	}
	return tag, nil
}

// Source is where releases come from.
type Source struct {
	HTTP *http.Client
	// LatestURL returns the latest release in the GitHub API format.
	LatestURL string
	// DownloadURL is the base URL of release assets, to which
	// /<tag>/<asset> is added.
	DownloadURL string
	// Verifier checks the signature of checksums.txt.
	Verifier Verifier
}

// GitHub returns the source of the public Nullify CLI releases.
func GitHub() Source {
	return Source{
		HTTP:        &http.Client{Timeout: 5 * time.Minute},
		LatestURL:   "https://api.github.com/repos/Nullify-Platform/cli/releases/latest",
		DownloadURL: "https://github.com/Nullify-Platform/cli/releases/download",
		Verifier:    releaseSigner(),
	}
}

// LatestTag returns the tag of the latest release, such as v1.2.3. GitHub
// does not count pre-releases as the latest release.
func (s Source) LatestTag(ctx context.Context) (string, error) {
	body, err := s.get(ctx, s.LatestURL, maxChecksumsBytes)
	if err != nil {
		return "", err
	}

	var release struct {
		TagName    string `json:"tag_name"`
		Draft      bool   `json:"draft"`
		Prerelease bool   `json:"prerelease"`
	}
	if err := json.Unmarshal(body, &release); err != nil {
		return "", fmt.Errorf("read the latest release: %w", err)
	}
	if release.Draft || release.Prerelease || !releaseTag.MatchString(release.TagName) {
		return "", fmt.Errorf("%w: the latest release has the tag %q", ErrBadRelease, release.TagName)
	}
	return release.TagName, nil
}

// AssetName returns the release archive for goos/goarch.
func AssetName(goos, goarch string) (string, error) {
	switch {
	case goarch != "amd64" && goarch != "arm64":
		return "", fmt.Errorf("%w: %s/%s", ErrNoBuild, goos, goarch)
	case goos == "windows":
		return "nullify_windows_" + goarch + ".zip", nil
	case goos == "darwin" || goos == "linux":
		return "nullify_" + goos + "_" + goarch + ".tar.gz", nil
	}
	return "", fmt.Errorf("%w: %s/%s", ErrNoBuild, goos, goarch)
}

// Install downloads the release tag for goos/goarch, checks the signature
// of the release tag and checksum manifest, then checks the archive against
// the manifest and probes the binary's version before replacing exe. The
// destination must still match the identity captured before taking the lock.
func (s Source) Install(ctx context.Context, tag, goos, goarch, exe string, expected os.FileInfo) error {
	if !releaseTag.MatchString(tag) {
		return fmt.Errorf("%w: unexpected tag %q", ErrBadRelease, tag)
	}
	asset, err := AssetName(goos, goarch)
	if err != nil {
		return err
	}

	target, err := InspectExecutable(exe)
	if err != nil {
		return fmt.Errorf("inspect executable: %w", err)
	}

	if expected == nil || !os.SameFile(expected, target) || expected.Mode() != target.Mode() {
		return fmt.Errorf("%w: executable changed during update", ErrBadRelease)
	}

	sums, err := s.get(ctx, s.DownloadURL+"/"+tag+"/checksums.txt", maxChecksumsBytes)
	if err != nil {
		return err
	}
	signature, err := s.get(ctx, s.DownloadURL+"/"+tag+"/checksums.txt.release.sigstore.json", maxChecksumsBytes)
	if errors.Is(err, errNotFound) {
		return fmt.Errorf("%w: %s has no checksums.txt.release.sigstore.json", ErrSignature, tag)
	}
	if err != nil {
		return err
	}
	if err := s.Verifier.Verify(ctx, append([]byte(tag+"\n"), sums...), signature); err != nil {
		return err
	}
	want, err := checksumFor(sums, asset)
	if err != nil {
		return err
	}
	archive, err := s.get(ctx, s.DownloadURL+"/"+tag+"/"+asset, maxArchiveBytes)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(archive)
	if got := hex.EncodeToString(sum[:]); got != want {
		return fmt.Errorf("%w: %s has SHA-256 %s, checksums.txt says %s", ErrChecksum, asset, got, want)
	}

	binary, err := extractBinary(archive, asset, binaryName(goos))
	if err != nil {
		return err
	}
	return replaceExecutable(ctx, exe, target, binary, strings.TrimPrefix(tag, "v"))
}

// InspectExecutable captures the identity of a regular replacement target.
func InspectExecutable(exe string) (os.FileInfo, error) {
	info, err := os.Lstat(exe)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: executable is not a regular file", ErrBadRelease)
	}
	// On Windows, SameFile lazily reads the file ID from the path.
	// Capture it now so a later comparison cannot read both IDs after a swap.
	if !os.SameFile(info, info) {
		return nil, fmt.Errorf("%w: cannot identify the executable", ErrBadRelease)
	}
	return info, nil
}

func (s Source) get(ctx context.Context, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")

	resp, err := s.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("download %s: %w", url, errNotFound)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download %s: %s", url, resp.Status)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", url, err)
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("%w: %s is larger than %d bytes", ErrBadRelease, url, limit)
	}
	return body, nil
}

func binaryName(goos string) string {
	if goos == "windows" {
		return "nullify.exe"
	}
	return "nullify"
}

// checksumFor returns the SHA-256 that checksums.txt lists for asset. An
// asset missing from it is an error, so nothing unverified is installed.
func checksumFor(sums []byte, asset string) (string, error) {
	var want string
	for _, line := range strings.Split(string(sums), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[1] != asset {
			continue
		}
		digest, err := hex.DecodeString(fields[0])
		if len(fields) != 2 || want != "" || err != nil || len(digest) != sha256.Size {
			return "", fmt.Errorf("%w: invalid or ambiguous SHA-256 for %s", ErrChecksum, asset)
		}
		want = strings.ToLower(fields[0])
	}
	if want == "" {
		return "", fmt.Errorf("%w: checksums.txt has no SHA-256 for %s", ErrChecksum, asset)
	}
	return want, nil
}

// extractBinary returns the regular file name at the root of the archive.
func extractBinary(archive []byte, asset, name string) ([]byte, error) {
	if strings.HasSuffix(asset, ".zip") {
		return extractZip(archive, asset, name)
	}
	return extractTarGz(archive, asset, name)
}

func extractTarGz(archive []byte, asset, name string) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, fmt.Errorf("%w: read %s: %v", ErrBadRelease, asset, err)
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	for {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%w: %s has no %s", ErrBadRelease, asset, name)
		}
		if err != nil {
			return nil, fmt.Errorf("%w: read %s: %v", ErrBadRelease, asset, err)
		}
		if header.Typeflag == tar.TypeReg && strings.TrimPrefix(header.Name, "./") == name {
			return readBinary(tr, asset)
		}
	}
}

func extractZip(archive []byte, asset, name string) ([]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, fmt.Errorf("%w: read %s: %v", ErrBadRelease, asset, err)
	}
	for _, file := range zr.File {
		if !file.Mode().IsRegular() || strings.TrimPrefix(file.Name, "./") != name {
			continue
		}
		rc, err := file.Open()
		if err != nil {
			return nil, fmt.Errorf("%w: read %s: %v", ErrBadRelease, asset, err)
		}
		defer func() { _ = rc.Close() }()
		return readBinary(rc, asset)
	}
	return nil, fmt.Errorf("%w: %s has no %s", ErrBadRelease, asset, name)
}

func readBinary(r io.Reader, asset string) ([]byte, error) {
	binary, err := io.ReadAll(io.LimitReader(r, maxBinaryBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read %s: %v", ErrBadRelease, asset, err)
	}
	if len(binary) > maxBinaryBytes {
		return nil, fmt.Errorf("%w: the binary in %s is larger than %d bytes", ErrBadRelease, asset, maxBinaryBytes)
	}
	return binary, nil
}

// replaceExecutable writes binary next to exe, checks that it runs and
// reports version, and then moves it into the place of exe.
func replaceExecutable(ctx context.Context, exe string, target os.FileInfo, binary []byte, version string) error {
	dir := filepath.Dir(exe)
	stage, err := os.MkdirTemp(dir, ".nullify-update-*")
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrNotWritable, dir, err)
	}
	defer func() { _ = os.RemoveAll(stage) }()

	tmpPath := filepath.Join(stage, filepath.Base(exe))
	tmp, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("stage executable: %w", err)
	}
	_, writeErr := tmp.Write(binary)
	chmodErr := tmp.Chmod(target.Mode().Perm() & 0o755)
	syncErr := tmp.Sync()
	closeErr := tmp.Close()
	if err := errors.Join(writeErr, chmodErr, syncErr, closeErr); err != nil {
		return fmt.Errorf("stage executable: %w", err)
	}

	if err := verifyVersion(ctx, tmpPath, version); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	current, err := InspectExecutable(exe)
	if err != nil {
		return fmt.Errorf("recheck executable: %w", err)
	}
	if !os.SameFile(target, current) || target.Mode() != current.Mode() {
		return fmt.Errorf("%w: executable changed during update", ErrBadRelease)
	}
	return swapExecutable(tmpPath, exe)
}

// verifyVersion runs the new binary with --version. Cobra answers the flag
// before any command runs, so the binary starts no update of its own.
func verifyVersion(ctx context.Context, binary, version string) error {
	ctx, cancel := context.WithTimeout(ctx, verifyTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, binary, "--version")
	cmd.Dir = filepath.Dir(binary)
	cmd.Env = append(os.Environ(), DisableEnv+"=1")
	cmd.WaitDelay = time.Second
	out := versionOutput{}
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%w: run the new binary: %v", ErrBadRelease, err)
	}
	if want := "nullify version " + version; strings.TrimSpace(out.buffer.String()) != want {
		return fmt.Errorf("%w: the new binary reports %q, not %q", ErrBadRelease, strings.TrimSpace(out.buffer.String()), want)
	}
	return nil
}

type versionOutput struct {
	buffer bytes.Buffer
}

func (out *versionOutput) Write(p []byte) (int, error) {
	if len(p) > maxVersionBytes-out.buffer.Len() {
		return 0, errors.New("version output exceeds size limit")
	}
	return out.buffer.Write(p)
}
