package release

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	// stallTimeout ends an attempt of a large download that receives no data.
	stallTimeout = time.Minute
	// maxIdleAttempts is the number of attempts in a row that may end without new data.
	maxIdleAttempts = 10
	maxRetryWait    = time.Minute
)

// LargeFile is a release file that is too large to start again after a fault.
type LargeFile struct {
	// Version identifies the release of the file.
	Version string
	// Partial is the path of the partial download. Empty means the path of the file with the suffix .part.
	Partial string
	// SHA256 is the expected digest of the whole file.
	SHA256 [sha256.Size]byte
	// Link returns a download link. FetchLargeFile calls it again when the link expires.
	Link func(ctx context.Context) (Download, error)
}

// partState is the side file of a partial download. It never holds the link, which is a credential.
type partState struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
	ETag    string `json:"etag"`
	// Size is the size of the whole file, or -1 when the server did not give it.
	Size int64 `json:"size"`
}

// partFile is a download in progress: the data in <path>.part and its state in <path>.part.json.
type partFile struct {
	file  *os.File
	path  string
	state partState
	size  int64
}

// linkError is a refusal of the link itself, so the next attempt needs a new one.
type linkError struct{ status int }

func (e linkError) Error() string { return fmt.Sprintf("HTTP %d", e.status) }

// localError is a fault of this machine, which another attempt does not repair.
type localError struct{ err error }

func (e localError) Error() string { return e.err.Error() }
func (e localError) Unwrap() error { return e.err }

// FetchLargeFile downloads f to path. It keeps the received data in <path>.part, so it continues at the same
// byte after a fault, after the link expires and in a second run. It renames the file to path only after the
// SHA-256 of the whole file matches; a file with another SHA-256 is removed. When path has the file already,
// it downloads nothing.
func (c *Client) FetchLargeFile(ctx context.Context, path string, f LargeFile) error {
	if there, err := hasSHA256(ctx, path, f.SHA256); there || err != nil {
		return err
	}
	partial := f.Partial
	if partial == "" {
		partial = path + ".part"
	}
	part, err := openPart(partial, partState{Version: f.Version, SHA256: fmt.Sprintf("%x", f.SHA256)})
	if err != nil {
		return err
	}
	defer part.file.Close()

	if err := c.receive(ctx, part, f.Link); err != nil {
		return fmt.Errorf("download %s: %w. %s; run the same command again to continue", filepath.Base(path), err, part.received())
	}

	sum, err := part.digest()
	if err != nil {
		return err
	}
	if sum != f.SHA256 {
		err := fmt.Errorf("%w: %s sha256 %x, the release says %x. The download was removed: run the command again", ErrDigestMismatch, filepath.Base(path), sum, f.SHA256)
		return errors.Join(err, part.remove())
	}
	return part.finish(path)
}

// hasSHA256 reports a regular file at path with the SHA-256 want. It stops when ctx ends.
func hasSHA256(ctx context.Context, path string, want [sha256.Size]byte) (bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return false, nil
	}
	file, err := os.Open(path)
	if err != nil {
		return false, fmt.Errorf("read %s: %w", path, err)
	}
	defer file.Close()
	stop := context.AfterFunc(ctx, func() { _ = file.Close() })
	defer stop()

	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return false, fmt.Errorf("read %s: %w", path, cmp.Or(context.Cause(ctx), err))
	}
	return bytes.Equal(hash.Sum(nil), want[:]), nil
}

// receive runs attempts until the part is complete. Only new data resets the count of failed attempts, so a
// server that always starts again from zero does not keep it running.
func (c *Client) receive(ctx context.Context, part *partFile, newLink func(context.Context) (Download, error)) error {
	var link *Download
	most := part.size
	for idle := 0; ; {
		if part.state.Size > 0 && part.size == part.state.Size {
			return nil
		}
		err := func() error {
			if link == nil || (!link.ExpiresAt.IsZero() && !time.Now().Before(link.ExpiresAt)) {
				fresh, err := newLink(ctx)
				if err != nil {
					return err
				}
				link = &fresh
			}
			return c.receiveOnce(ctx, part, *link)
		}()
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		var local localError
		if errors.As(err, &local) || refused(err) {
			return err
		}
		var expired linkError
		if errors.As(err, &expired) {
			link = nil
		}

		idle++
		if part.size > most {
			most, idle = part.size, 0
		}
		if idle >= maxIdleAttempts {
			return err
		}
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-time.After(c.retryWait(idle)):
		}
	}
}

// refused reports an answer of the distribution service that another attempt does not change.
func refused(err error) bool {
	for _, sentinel := range []error{ErrUnauthorized, ErrForbidden, ErrNotPublished, ErrQuotaExceeded} {
		if errors.Is(err, sentinel) {
			return true
		}
	}
	return false
}

func retryWait(idle int) time.Duration {
	return min(time.Second<<min(idle, 10), maxRetryWait)
}

// receiveOnce requests the missing bytes of the part and appends them. It returns nil when the part is complete.
func (c *Client) receiveOnce(ctx context.Context, part *partFile, link Download) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	stall := time.AfterFunc(c.stall, func() { cancel(fmt.Errorf("no data for %s", c.stall)) })
	defer stall.Stop()

	target, err := url.Parse(link.URL)
	if err != nil || target.Scheme != "https" {
		return localError{fmt.Errorf("the download link of %s is not an https:// URL", link.Name)}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return localError{withoutURL(err)}
	}
	if part.size > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", part.size))
		if part.state.ETag != "" {
			req.Header.Set("If-Range", part.state.ETag)
		}
	}
	req.Header.Set("Accept-Encoding", "identity")

	// The timeout of the client covers the whole body, which takes hours here. The stall timer replaces it.
	client := *c.http
	client.Timeout = 0
	resp, err := client.Do(req)
	if err != nil {
		return attemptError(ctx, err)
	}
	defer resp.Body.Close()
	if done, err := part.accept(resp); done || err != nil {
		return err
	}

	buf := make([]byte, 1<<20)
	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			stall.Reset(c.stall)
			if _, err := part.file.WriteAt(buf[:n], part.size); err != nil {
				return localError{err}
			}
			part.size += int64(n)
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return attemptError(ctx, readErr)
		}
	}
	if part.state.Size >= 0 && part.size != part.state.Size {
		return io.ErrUnexpectedEOF
	}
	return nil
}

func attemptError(ctx context.Context, err error) error {
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	return withoutURL(err)
}

// withoutURL removes the URL from an error of the HTTP client: the URL is a signed link.
func withoutURL(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err
	}
	return err
}

// openPart opens and locks the partial download name. It keeps the data of an earlier run only when that
// run was for the same file.
func openPart(name string, want partState) (*partFile, error) {
	file, err := openOwnFile(name, os.O_RDWR|os.O_CREATE)
	if err != nil {
		return nil, err
	}
	part := &partFile{file: file, path: name, state: want}
	if err := part.claim(); err != nil {
		return nil, errors.Join(err, file.Close())
	}
	return part, nil
}

func (p *partFile) claim() error {
	if err := lockFile(p.file); err != nil {
		return fmt.Errorf("lock %s: %w", p.path, err)
	}
	opened, err := p.file.Stat()
	if err != nil {
		return err
	}
	// Another run can finish and rename the file between the open and the lock.
	if named, err := os.Stat(p.path); err != nil || !os.SameFile(opened, named) {
		return fmt.Errorf("%w: %s", ErrDownloadInUse, p.path)
	}

	var saved partState
	raw, err := p.readState()
	if err != nil {
		return err
	}
	if json.Unmarshal(raw, &saved) == nil && saved.ETag != "" &&
		saved.Version == p.state.Version && saved.SHA256 == p.state.SHA256 {
		p.state, p.size = saved, opened.Size()
		return nil
	}
	return p.restart("", -1)
}

func (p *partFile) statePath() string { return p.path + ".json" }

// restart empties the part and records the ETag and the size of the new content.
func (p *partFile) restart(etag string, size int64) error {
	if err := p.file.Truncate(0); err != nil {
		return localError{err}
	}
	p.size, p.state.ETag, p.state.Size = 0, etag, size
	raw, err := json.Marshal(p.state)
	if err != nil {
		return localError{err}
	}
	if err := p.writeState(raw); err != nil {
		return localError{err}
	}
	return nil
}

// readState returns the content of the side file, or nothing when there is none.
func (p *partFile) readState() ([]byte, error) {
	file, err := openOwnFile(p.statePath(), os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(io.LimitReader(file, maxAnswerBytes))
}

func (p *partFile) writeState(raw []byte) error {
	file, err := openOwnFile(p.statePath(), os.O_WRONLY|os.O_CREATE)
	if err != nil {
		return err
	}
	err = file.Truncate(0)
	if err == nil {
		_, err = file.Write(raw)
	}
	return errors.Join(err, file.Close())
}

// openOwnFile opens a regular file of this user. The names of a partial download are predictable, so another
// user of the directory can put a link or their own file there: both are refused.
func openOwnFile(name string, flag int) (*os.File, error) {
	info, err := os.Lstat(name)
	if err == nil && !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s", ErrForeignFile, name)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	file, err := os.OpenFile(name, flag|openNoFollow, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", name, err)
	}
	info, err = file.Stat()
	if err == nil && (!info.Mode().IsRegular() || !ownFile(filepath.Dir(name), info)) {
		err = fmt.Errorf("%w: %s", ErrForeignFile, name)
	}
	if err != nil {
		return nil, errors.Join(err, file.Close())
	}
	return file, nil
}

// accept checks that the answer continues the part, or starts the part again. It reports true when the part
// already has every byte.
func (p *partFile) accept(resp *http.Response) (bool, error) {
	etag := resp.Header.Get("ETag")
	if strings.HasPrefix(etag, "W/") {
		etag = ""
	}

	switch resp.StatusCode {
	case http.StatusOK:
		if err := p.restart(etag, resp.ContentLength); err != nil {
			return false, err
		}
	case http.StatusPartialContent:
		start, total, ok := parseContentRange(resp.Header.Get("Content-Range"))
		if !ok || start != p.size || etag != p.state.ETag || total != p.state.Size {
			return false, errors.Join(errors.New("the server sent another part of the file"), p.restart("", -1))
		}
	case http.StatusRequestedRangeNotSatisfiable:
		total, err := strconv.ParseInt(strings.TrimPrefix(resp.Header.Get("Content-Range"), "bytes */"), 10, 64)
		if err == nil && total == p.size {
			return true, nil
		}
		return false, errors.Join(linkError{resp.StatusCode}, p.restart("", -1))
	case http.StatusForbidden, http.StatusUnauthorized, http.StatusNotFound, http.StatusGone:
		return false, linkError{resp.StatusCode}
	default:
		return false, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	if err := CheckFreeSpace(filepath.Dir(p.path), p.state.Size-p.size); err != nil {
		return false, localError{err}
	}
	return false, nil
}

// CheckFreeSpace returns ErrNoSpace when the file system of dir has less than need bytes free. A file system
// that does not say how much it has free passes.
func CheckFreeSpace(dir string, need int64) error {
	free, err := FreeBytes(dir)
	if err != nil || need <= 0 || uint64(need) <= free {
		return nil //nolint:nilerr // see above
	}
	return fmt.Errorf("%w: %s needs %s more and has %s free", ErrNoSpace, dir, gib(need), gib(int64(min(free, 1<<62))))
}

// parseContentRange reads "bytes <start>-<end>/<total>" of a range that goes to the end of the file.
func parseContentRange(header string) (start, total int64, ok bool) {
	var end int64
	if n, err := fmt.Sscanf(header, "bytes %d-%d/%d", &start, &end, &total); err != nil || n != 3 {
		return 0, 0, false
	}
	return start, total, end == total-1
}

func (p *partFile) digest() ([sha256.Size]byte, error) {
	var sum [sha256.Size]byte
	hash := sha256.New()
	if _, err := io.Copy(hash, io.NewSectionReader(p.file, 0, p.size)); err != nil {
		return sum, fmt.Errorf("read %s: %w", p.path, err)
	}
	copy(sum[:], hash.Sum(nil))
	return sum, nil
}

// finish moves the complete part to path. The lock stays until after the rename, except on Windows, which
// does not rename an open file.
func (p *partFile) finish(path string) error {
	err := p.file.Sync()
	if err == nil && runtime.GOOS == "windows" {
		err = p.file.Close()
	}
	if err == nil {
		err = os.Rename(p.path, path)
	}
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return os.Remove(p.statePath())
}

func (p *partFile) remove() error {
	if runtime.GOOS == "windows" {
		_ = p.file.Close()
	}
	return errors.Join(os.Remove(p.path), os.Remove(p.statePath()))
}

func (p *partFile) received() string {
	if p.state.Size < 0 {
		return "Received " + gib(p.size)
	}
	return fmt.Sprintf("Received %s of %s", gib(p.size), gib(p.state.Size))
}

func gib(n int64) string {
	return fmt.Sprintf("%.2f GiB (%d bytes)", float64(n)/(1<<30), n)
}
