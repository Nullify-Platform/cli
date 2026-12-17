package release

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const linkSecret = "Signature=do-not-print"

// fakeFiles serves one file. answer handles a request first, and reports whether it did.
type fakeFiles struct {
	content []byte
	etag    string
	answer  func(n int, w http.ResponseWriter, r *http.Request) bool
	ranges  []string
	links   int
	server  *httptest.Server
	client  *Client
}

func newFakeFiles(t *testing.T) *fakeFiles {
	t.Helper()
	f := &fakeFiles{content: bytes.Repeat([]byte("0123456789abcdef"), 1<<14), etag: `"v1"`}
	f.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.ranges = append(f.ranges, r.Header.Get("Range"))
		if f.answer != nil && f.answer(len(f.ranges), w, r) {
			return
		}
		w.Header().Set("ETag", f.etag)
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(f.content))
	}))
	t.Cleanup(f.server.Close)
	client, err := NewClient(f.server.URL, Credentials{Credential: "c"}, f.server.Client())
	require.NoError(t, err)
	client.retryWait = func(int) time.Duration { return 0 }
	f.client = client
	return f
}

func (f *fakeFiles) file() LargeFile {
	return LargeFile{Version: "1.3.0", SHA256: sha256.Sum256(f.content), Link: func(context.Context) (Download, error) {
		f.links++
		return Download{Name: "bundle.tar", URL: f.server.URL + "/bundle.tar?" + linkSecret, ExpiresAt: time.Now().Add(time.Hour)}, nil
	}}
}

// cut sends n bytes of the file from start and then breaks the connection.
func (f *fakeFiles) cut(w http.ResponseWriter, start, n int) bool {
	w.Header().Set("ETag", f.etag)
	w.Header().Set("Content-Length", fmt.Sprint(len(f.content)-start))
	if start > 0 {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, len(f.content)-1, len(f.content)))
		w.WriteHeader(http.StatusPartialContent)
	}
	_, _ = w.Write(f.content[start : start+n])
	_ = http.NewResponseController(w).Flush()
	panic(http.ErrAbortHandler)
}

func TestFetchLargeFile(t *testing.T) {
	tests := []struct {
		name       string
		answer     func(f *fakeFiles) func(n int, w http.ResponseWriter, r *http.Request) bool
		wantRanges []string
		wantLinks  int
	}{
		{name: "one request", wantRanges: []string{""}, wantLinks: 1},
		{
			name: "a broken connection continues at the same byte",
			answer: func(f *fakeFiles) func(int, http.ResponseWriter, *http.Request) bool {
				return func(n int, w http.ResponseWriter, _ *http.Request) bool {
					switch n {
					case 1:
						return f.cut(w, 0, 1000)
					case 2:
						return f.cut(w, 1000, 500)
					}
					return false
				}
			},
			wantRanges: []string{"", "bytes=1000-", "bytes=1500-"}, wantLinks: 1,
		},
		{
			name: "an expired link gets a new one and continues",
			answer: func(f *fakeFiles) func(int, http.ResponseWriter, *http.Request) bool {
				return func(n int, w http.ResponseWriter, _ *http.Request) bool {
					if n == 1 {
						return f.cut(w, 0, 1000)
					}
					if n == 2 {
						w.WriteHeader(http.StatusForbidden)
					}
					return n == 2
				}
			},
			wantRanges: []string{"", "bytes=1000-", "bytes=1000-"}, wantLinks: 2,
		},
		{
			name: "a changed file starts again from zero",
			answer: func(f *fakeFiles) func(int, http.ResponseWriter, *http.Request) bool {
				return func(n int, w http.ResponseWriter, _ *http.Request) bool {
					if n == 1 {
						defer func() { f.etag = `"v2"` }()
						return f.cut(w, 0, 1000)
					}
					return false
				}
			},
			wantRanges: []string{"", "bytes=1000-"}, wantLinks: 1,
		},
		{
			name: "a range of another version starts again from zero",
			answer: func(f *fakeFiles) func(int, http.ResponseWriter, *http.Request) bool {
				return func(n int, w http.ResponseWriter, r *http.Request) bool {
					if n == 1 {
						return f.cut(w, 0, 1000)
					}
					if n == 2 {
						f.etag = `"v2"`
						r.Header.Del("If-Range")
					}
					return false
				}
			},
			wantRanges: []string{"", "bytes=1000-", ""}, wantLinks: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeFiles(t)
			if tt.answer != nil {
				f.answer = tt.answer(f)
			}
			path := filepath.Join(t.TempDir(), "bundle.tar")

			require.NoError(t, f.client.FetchLargeFile(t.Context(), path, f.file()))

			got, err := os.ReadFile(path)
			require.NoError(t, err)
			require.True(t, bytes.Equal(f.content, got))
			require.Equal(t, tt.wantRanges, f.ranges)
			require.Equal(t, tt.wantLinks, f.links)
			require.Equal(t, []string{"bundle.tar"}, fileNames(t, filepath.Dir(path)))
		})
	}
}

func TestFetchLargeFileContinuesInASecondRun(t *testing.T) {
	f := newFakeFiles(t)
	path := filepath.Join(t.TempDir(), "bundle.tar")
	ctx, stop := context.WithCancel(t.Context())
	f.answer = func(n int, w http.ResponseWriter, r *http.Request) bool {
		if n == 1 {
			return f.cut(w, 0, 1000)
		}
		stop()
		<-r.Context().Done()
		return true
	}

	err := f.client.FetchLargeFile(ctx, path, f.file())

	require.ErrorIs(t, err, context.Canceled)
	require.ErrorContains(t, err, fmt.Sprintf("(1000 bytes) of 0.00 GiB (%d bytes); run the same command again to continue", len(f.content)))
	state, readErr := os.ReadFile(path + ".part.json")
	require.NoError(t, readErr)
	for _, text := range []string{err.Error(), string(state)} {
		require.NotContains(t, text, linkSecret)
	}

	f.answer, f.ranges = nil, nil
	require.NoError(t, f.client.FetchLargeFile(t.Context(), path, f.file()))
	require.Equal(t, []string{"bytes=1000-"}, f.ranges)
}

func TestFetchLargeFileOfAnotherReleaseStartsAgain(t *testing.T) {
	f := newFakeFiles(t)
	path := filepath.Join(t.TempDir(), "bundle.tar")
	require.NoError(t, os.WriteFile(path+".part", []byte("old data"), 0o600))
	require.NoError(t, os.WriteFile(path+".part.json", []byte(`{"version":"1.2.0","sha256":"00","etag":"\"v1\"","size":100}`), 0o600))

	require.NoError(t, f.client.FetchLargeFile(t.Context(), path, f.file()))

	require.Equal(t, []string{""}, f.ranges)
}

func TestFetchLargeFileWithEveryByteNeedsNoRequest(t *testing.T) {
	f := newFakeFiles(t)
	path := filepath.Join(t.TempDir(), "bundle.tar")
	require.NoError(t, os.WriteFile(path+".part", f.content, 0o600))
	state := fmt.Sprintf(`{"version":"1.3.0","sha256":"%x","etag":"\"v1\"","size":%d}`, sha256.Sum256(f.content), len(f.content))
	require.NoError(t, os.WriteFile(path+".part.json", []byte(state), 0o600))

	require.NoError(t, f.client.FetchLargeFile(t.Context(), path, f.file()))

	require.Empty(t, f.ranges)
}

func TestFetchLargeFileErrors(t *testing.T) {
	t.Run("another SHA-256 removes the partial file", func(t *testing.T) {
		f := newFakeFiles(t)
		dir := t.TempDir()
		file := f.file()
		file.SHA256[0]++

		require.ErrorIs(t, f.client.FetchLargeFile(t.Context(), filepath.Join(dir, "bundle.tar"), file), ErrDigestMismatch)
		require.Empty(t, fileNames(t, dir))
	})

	t.Run("attempts without data end", func(t *testing.T) {
		f := newFakeFiles(t)
		f.answer = func(_ int, w http.ResponseWriter, _ *http.Request) bool {
			w.WriteHeader(http.StatusServiceUnavailable)
			return true
		}

		require.ErrorContains(t, f.client.FetchLargeFile(t.Context(), filepath.Join(t.TempDir(), "bundle.tar"), f.file()), "HTTP 503")
		require.Len(t, f.ranges, maxIdleAttempts)
	})

	t.Run("a connection error does not print the link", func(t *testing.T) {
		f := newFakeFiles(t)
		f.server.Close()

		err := f.client.FetchLargeFile(t.Context(), filepath.Join(t.TempDir(), "bundle.tar"), f.file())
		require.Error(t, err)
		require.NotContains(t, err.Error(), linkSecret)
		_, err = f.client.Fetch(t.Context(), Download{Name: "bundle.tar.sig", URL: f.server.URL + "/?" + linkSecret})
		require.Error(t, err)
		require.NotContains(t, err.Error(), linkSecret)
	})

	t.Run("a connection without data ends", func(t *testing.T) {
		f := newFakeFiles(t)
		f.client.stall = 200 * time.Millisecond
		f.answer = func(n int, _ http.ResponseWriter, r *http.Request) bool {
			if n == 1 {
				<-r.Context().Done()
			}
			return n == 1
		}

		require.NoError(t, f.client.FetchLargeFile(t.Context(), filepath.Join(t.TempDir(), "bundle.tar"), f.file()))
		require.GreaterOrEqual(t, len(f.ranges), 2)
	})

	t.Run("a refused licence ends at once", func(t *testing.T) {
		f := newFakeFiles(t)
		file := f.file()
		file.Link = func(context.Context) (Download, error) {
			f.links++
			return Download{}, fmt.Errorf("%w: revoked", ErrForbidden)
		}

		require.ErrorIs(t, f.client.FetchLargeFile(t.Context(), filepath.Join(t.TempDir(), "bundle.tar"), file), ErrForbidden)
		require.Equal(t, 1, f.links)
	})

	t.Run("a second run at the same time is refused", func(t *testing.T) {
		f := newFakeFiles(t)
		path := filepath.Join(t.TempDir(), "bundle.tar")
		part, err := openPart(path+".part", partState{})
		require.NoError(t, err)
		defer part.file.Close()

		require.ErrorIs(t, f.client.FetchLargeFile(t.Context(), path, f.file()), ErrDownloadInUse)
	})
}

func TestFetchLargeFileDoesNotFollowLinks(t *testing.T) {
	for _, suffix := range []string{".part", ".part.json"} {
		for name, link := range map[string]func(string, string) error{"symbolic link": os.Symlink, "hard link": os.Link} {
			t.Run(name+" at "+suffix, func(t *testing.T) {
				f := newFakeFiles(t)
				dir := t.TempDir()
				other := filepath.Join(dir, "other")
				require.NoError(t, os.WriteFile(other, []byte("keep me"), 0o600))
				path := filepath.Join(dir, "bundle.tar")
				require.NoError(t, link(other, path+suffix))

				require.ErrorIs(t, f.client.FetchLargeFile(t.Context(), path, f.file()), ErrForeignFile)

				got, err := os.ReadFile(other)
				require.NoError(t, err)
				require.Equal(t, "keep me", string(got))
			})
		}
	}
}

func TestPartNeedsDiskSpace(t *testing.T) {
	part, err := openPart(filepath.Join(t.TempDir(), "bundle.tar.part"), partState{})
	require.NoError(t, err)
	defer part.file.Close()

	_, err = part.accept(&http.Response{StatusCode: http.StatusOK, ContentLength: 1 << 60, Header: http.Header{}})

	require.ErrorIs(t, err, ErrNoSpace)
	var local localError
	require.True(t, errors.As(err, &local))
}

func fileNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}
