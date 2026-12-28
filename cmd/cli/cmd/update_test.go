package cmd

import (
	"bytes"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/nullify-platform/cli/internal/apierror"
	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/client"
	"github.com/nullify-platform/cli/internal/logger"
	"github.com/nullify-platform/cli/internal/selfupdate"
	"github.com/stretchr/testify/require"
)

func TestManualUpdateRejectsReplacementDuringReleaseLookup(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	exe := filepath.Join(dir, "nullify.exe")
	replacement := filepath.Join(dir, "replacement.exe")
	require.NoError(t, os.WriteFile(exe, []byte("running"), 0o700))
	require.NoError(t, os.WriteFile(replacement, []byte("replacement"), 0o700))

	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) != 1 || r.URL.Path != "/latest" {
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		if err := os.Rename(exe, exe+".old"); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if err := os.Rename(replacement, exe); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, `{"tag_name":"v1.2.0"}`)
	}))
	t.Cleanup(server.Close)

	source := selfupdate.Source{
		HTTP: server.Client(), LatestURL: server.URL + "/latest",
		DownloadURL: server.URL,
	}
	err := runManualUpdate(t.Context(), io.Discard, source, hostUpdateTarget(source, ""),
		func() (string, error) { return exe, nil }, "1.1.0", true)
	require.ErrorContains(t, err, "the nullify binary changed during the update")
	require.EqualValues(t, 1, requests.Load())
	data, err := os.ReadFile(exe)
	require.NoError(t, err)
	require.Equal(t, "replacement", string(data))
}

// installationServer serves the API of three self-hosted installations: /ships names its CLI, /unnamed does not, and
// /missing has no such route. The default transport trusts it.
func installationServer(t *testing.T) string {
	t.Helper()
	installation := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answers := map[string]string{
			"/ships/api/auth/cli/config":   `{"auth_host":"nullify.example.com","cli_version":"1.42.1"}`,
			"/unnamed/api/auth/cli/config": `{"auth_host":"nullify.example.com"}`,
		}
		answer, ok := answers[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, answer)
	}))
	t.Cleanup(installation.Close)
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: installation.Certificate().Raw}), 0o600))
	require.NoError(t, client.TrustCABundle(caFile))

	return installation.URL
}

func TestUpdateTarget(t *testing.T) {
	releases := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"tag_name":"v1.50.0"}`)
	}))
	t.Cleanup(releases.Close)
	installation := installationServer(t)
	ships, unnamed, missing := installation+"/ships/api", installation+"/unnamed/api", installation+"/missing/api"
	tests := []struct {
		name        string
		host        string
		version     string
		current     string
		wantTag     string
		wantApplies bool
		wantErr     error
	}{
		{name: "Cloud takes the newest release", host: "acme.nullify.ai", current: "1.42.0", wantTag: "v1.50.0", wantApplies: true},
		{name: "installation with a newer CLI", host: ships, current: "1.42.0", wantTag: "v1.42.1", wantApplies: true},
		{name: "installation with the same CLI", host: ships, current: "1.42.1", wantTag: "v1.42.1"},
		{name: "installation with an older CLI", host: ships, current: "1.45.0", wantTag: "v1.42.1"},
		{name: "installation that names no CLI", host: unnamed, current: "1.42.0", wantErr: selfupdate.ErrBadRelease},
		{name: "installation without the route", host: missing, current: "1.42.0", wantErr: auth.ErrNoServerInfo},
		{name: "requested older release", host: ships, version: "1.41.0", current: "1.42.0", wantTag: "v1.41.0", wantApplies: true},
		{name: "requested release that runs already", host: ships, version: "v1.42.0", current: "1.42.0", wantTag: "v1.42.0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("NULLIFY_HOST", tt.host)
			source := selfupdate.Source{HTTP: releases.Client(), LatestURL: releases.URL}

			target, err := requestedUpdateTarget(t.Context(), source, tt.version)
			require.NoError(t, err)
			tag, err := target.tag(t.Context())

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantTag, tag)
			require.Equal(t, tt.wantApplies, target.applies(tt.current, tag))
		})
	}
}

func TestOlderServerHint(t *testing.T) {
	installation := installationServer(t)
	missingRoute := &apierror.APIError{StatusCode: http.StatusNotFound, Message: "404 page not found"}
	tests := []struct {
		name    string
		host    string
		running string
		err     error
		want    string
	}{
		{name: "CLI newer than the installation", host: installation + "/ships/api", running: "1.45.0", err: fmt.Errorf("read: %w", missingRoute),
			want: "Install the CLI of this installation: nullify update --version v1.42.1"},
		{name: "CLI of the installation", host: installation + "/ships/api", running: "1.42.1", err: missingRoute},
		{name: "installation that names no CLI", host: installation + "/unnamed/api", running: "1.45.0", err: missingRoute},
		{name: "Cloud", host: "acme.nullify.ai", running: "1.45.0", err: missingRoute},
		{name: "another error", host: installation + "/ships/api", running: "1.45.0", err: &apierror.APIError{StatusCode: http.StatusForbidden}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("NULLIFY_HOST", tt.host)
			running := logger.Version
			t.Cleanup(func() { logger.Version = running })
			logger.Version = tt.running

			require.Equal(t, tt.want, olderServerHint(t.Context(), tt.err))
		})
	}
}

func TestUpdateRefusesAVersionThatIsNoRelease(t *testing.T) {
	_, err := requestedUpdateTarget(t.Context(), selfupdate.Source{}, "v1.42.0-rc.1")
	require.ErrorIs(t, err, selfupdate.ErrBadRelease)
	require.Equal(t, ExitUsageError, ExitCodeForError(err))
}

func TestCompareSemver(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{a: "1.2.3", b: "1.2.3", want: 0},
		{a: "v1.2.3", b: "1.2.3", want: 0},
		{a: "1.2.3", b: "1.2.4", want: -1},
		{a: "1.10.0", b: "1.9.0", want: 1},
		{a: "2.0.0", b: "1.99.99", want: 1},
		{a: "1.3.0-rc.1", b: "1.3.0", want: -1},
		{a: "1.3.0-rc.2", b: "1.3.0-rc.10", want: -1},
		{a: "1.3.0-alpha", b: "1.3.0-alpha.1", want: -1},
		{a: "1.3.0-alpha.beta", b: "1.3.0-alpha.1", want: 1},
		{a: "1.3.0+build.5", b: "1.3.0", want: 0},
		{a: "1.2.4-0.20261119042408-3bd1e8c97fa3+dirty", b: "1.2.4", want: -1},
		{a: "1.2.4-0.20261119042408-3bd1e8c97fa3+dirty", b: "1.2.3", want: 1},
	}
	for _, tt := range tests {
		t.Run(tt.a+" vs "+tt.b, func(t *testing.T) {
			a, ok := parseSemver(tt.a)
			require.True(t, ok)
			b, ok := parseSemver(tt.b)
			require.True(t, ok)
			require.Equal(t, tt.want, compareSemver(a, b))
		})
	}
}

func TestParseSemverRejectsNonReleases(t *testing.T) {
	for _, v := range []string{"", "dev", "unknown", "1.2", "1.2.3.4", "01.2.3", "1.2.3-", "1.2.3-rc..1", "3bd1e8c97fa3", "v1.2.x"} {
		t.Run(v, func(t *testing.T) {
			_, ok := parseSemver(v)
			require.False(t, ok)
		})
	}
}

func TestWriteUpdateAdvice(t *testing.T) {
	const oneLiner = "curl -sSfL https://raw.githubusercontent.com/Nullify-Platform/cli/main/install.sh | sh -s -- --version v1.3.0"

	tests := []struct {
		name        string
		current     string
		latestTag   string
		goos        string
		goarch      string
		contains    []string
		notContains []string
	}{
		{
			name: "same version", current: "1.3.0", latestTag: "v1.3.0", goos: "darwin", goarch: "arm64",
			contains:    []string{"You are running the latest release (1.3.0)"},
			notContains: []string{"new version", "curl"},
		},
		{
			name: "older on macOS", current: "1.2.3", latestTag: "v1.3.0", goos: "darwin", goarch: "arm64",
			contains:    []string{"A new version is available: 1.3.0 (current: 1.2.3)", oneLiner},
			notContains: []string{"brew", "tar xz"},
		},
		{
			name: "older on Linux", current: "1.2.3", latestTag: "v1.3.0", goos: "linux", goarch: "amd64",
			contains:    []string{"A new version is available", oneLiner, "~/.local/bin"},
			notContains: []string{"brew", "tar xz"},
		},
		{
			name: "older on Windows", current: "1.2.3", latestTag: "v1.3.0", goos: "windows", goarch: "amd64",
			contains: []string{
				"https://github.com/Nullify-Platform/cli/releases/download/v1.3.0/nullify_windows_amd64.zip",
				"Expand-Archive",
				"nullify.exe",
				"checksums.txt",
				oneLiner,
			},
			notContains: []string{".tar.gz", "brew"},
		},
		{
			name: "Windows on Arm uses the native build", current: "1.2.3", latestTag: "v1.3.0", goos: "windows", goarch: "arm64",
			contains:    []string{"nullify_windows_arm64.zip"},
			notContains: []string{"nullify_windows_amd64"},
		},
		{
			name: "string inequality is not a new version", current: "1.10.0", latestTag: "v1.9.0", goos: "linux", goarch: "amd64",
			contains:    []string{"1.10.0", "newer than the latest release (1.9.0)"},
			notContains: []string{"new version is available", "curl"},
		},
		{
			name: "release candidate of the latest release", current: "1.3.0-rc.1", latestTag: "v1.3.0", goos: "linux", goarch: "amd64",
			contains: []string{"A new version is available: 1.3.0 (current: 1.3.0-rc.1)"},
		},
		{
			name: "dev build", current: "dev", latestTag: "v1.3.0", goos: "linux", goarch: "amd64",
			contains:    []string{"development build (dev)", "latest release is 1.3.0", oneLiner},
			notContains: []string{"latest release (dev)"},
		},
		{
			name: "make build stamped with a commit", current: "3bd1e8c97fa3-tainted", latestTag: "v1.3.0", goos: "darwin", goarch: "arm64",
			contains: []string{"development build (3bd1e8c97fa3-tainted)"},
		},
		{
			name: "no version", current: "", latestTag: "v1.3.0", goos: "darwin", goarch: "arm64",
			contains: []string{"development build (unknown)"},
		},
		{
			name: "other OS", current: "1.2.3", latestTag: "v1.3.0", goos: "freebsd", goarch: "amd64",
			contains:    []string{"no release build for freebsd/amd64", "https://github.com/Nullify-Platform/cli/releases/tag/v1.3.0"},
			notContains: []string{"install.sh"},
		},
		{
			name: "other architecture", current: "1.2.3", latestTag: "v1.3.0", goos: "linux", goarch: "386",
			contains:    []string{"no release build for linux/386"},
			notContains: []string{"install.sh"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			require.NoError(t, writeUpdateAdvice(&out, updateTarget{name: "the latest release"}, tt.current, tt.latestTag, tt.goos, tt.goarch))
			for _, s := range tt.contains {
				require.Contains(t, out.String(), s)
			}
			for _, s := range tt.notContains {
				require.NotContains(t, out.String(), s)
			}
		})
	}
}

func TestWriteUpdateAdviceRejectsAnUnexpectedTag(t *testing.T) {
	var out bytes.Buffer
	err := writeUpdateAdvice(&out, updateTarget{name: "the latest release"}, "1.2.3", "nightly", "linux", "amd64")
	require.ErrorContains(t, err, `"nightly"`)
	require.Empty(t, out.String())
}
