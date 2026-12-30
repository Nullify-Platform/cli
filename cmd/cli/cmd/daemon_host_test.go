package cmd

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/daemon"
)

func TestDaemonChecksNameEachProblem(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	root := t.TempDir()
	enrolled := []agentlink.Enrolment{{Instance: "https://api.example.com", ExpiresAt: now.Add(time.Hour)}}
	allowed := agentlink.Config{AllowedRoots: []string{root}, SyncLevel: agentwire.SyncFull}
	healthy := func() daemonState {
		return daemonState{
			DaemonStatus: daemon.DaemonStatus{Running: true, PID: 7},
			Host:         &daemon.HostStatus{Version: "3.2.0", Browser: "/usr/bin/chromium", Backends: []string{"nullify", "codex"}},
			Links:        []agentlink.State{{Instance: "https://api.example.com", Phase: agentlink.PhaseConnected}},
		}
	}
	host := func(change func(*daemonState)) daemonState {
		st := healthy()
		change(&st)
		return st
	}
	tests := []struct {
		name       string
		state      daemonState
		enrolments []agentlink.Enrolment
		cfg        agentlink.Config
		want       []string
	}{
		{name: "all works", state: healthy(), enrolments: enrolled, cfg: allowed},
		{name: "a new machine", want: []string{"enrolment", "roots", "daemon"}},
		{name: "the token expired", state: healthy(), enrolments: []agentlink.Enrolment{{ExpiresAt: now}}, cfg: allowed, want: []string{"host token"}},
		{name: "a root is gone", state: healthy(), enrolments: enrolled, cfg: agentlink.Config{AllowedRoots: []string{filepath.Join(root, "gone")}}, want: []string{"roots"}},
		{name: "only metadata leaves the machine", state: healthy(), enrolments: enrolled, cfg: agentlink.Config{AllowedRoots: []string{root}, SyncLevel: agentwire.SyncMetadata}, want: []string{"sync"}},
		{name: "an old daemon", state: host(func(st *daemonState) { st.Host.Version = "3.1.0" }), enrolments: enrolled, cfg: allowed, want: []string{"version"}},
		{name: "the link is down", state: host(func(st *daemonState) { st.Links[0].Phase = agentlink.PhaseBackoff }), enrolments: enrolled, cfg: allowed, want: []string{"link"}},
		{name: "no agent and no browser", state: host(func(st *daemonState) { st.Host.Backends, st.Host.Browser = []string{"nullify"}, "" }), enrolments: enrolled, cfg: allowed, want: []string{"agents", "browser"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var failed []string
			for _, check := range daemonChecks(tt.state, tt.enrolments, tt.cfg, "3.2.0", now) {
				failed = append(failed, map[bool][]string{false: {check.Name}}[check.OK]...)
				require.NotEmpty(t, check.Detail, check.Name)
			}
			require.Equal(t, tt.want, failed)
		})
	}
}

func TestAllowedRoot(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	file, link := filepath.Join(dir, "file"), filepath.Join(dir, "link")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	require.NoError(t, os.Symlink(dir, link))
	tests := []struct {
		name, dir, want string
		wantErr         error
	}{
		{name: "a folder", dir: dir, want: dir},
		{name: "a link to a folder", dir: link, want: dir},
		{name: "a file", dir: file, wantErr: errNoRoot},
		{name: "nothing", dir: filepath.Join(dir, "none"), wantErr: os.ErrNotExist},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := allowedRoot(tt.dir)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}
