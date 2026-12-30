//go:build !windows

package daemon

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func writeBinary(t *testing.T, path, script string) {
	t.Helper()
	next := path + ".new"
	require.NoError(t, os.WriteFile(next, []byte("#!/bin/sh\n"+script+"\n"), 0o755))
	require.NoError(t, os.Rename(next, path))
}

func TestADaemonRestartsOnlyWhenNoSessionRuns(t *testing.T) {
	tests := []struct {
		name    string
		trigger func(t *testing.T, s *Server, exe string)
	}{
		{name: "a person asks for it", trigger: func(t *testing.T, s *Server, _ string) {
			res, err := s.RequestRestart(t.Context(), RestartRequest{})
			require.NoError(t, err)
			require.Equal(t, RestartResponse{WaitsFor: []string{"work-1"}}, res)
		}},
		{name: "a new version is installed", trigger: func(t *testing.T, _ *Server, exe string) {
			writeBinary(t, exe, "echo new")
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeClaude(t)
			srv, err := NewServer(ServerOptions{BaseDir: shortTempDir(t)})
			require.NoError(t, err)
			require.NoError(t, srv.Start())
			t.Cleanup(func() { _ = srv.Stop() })
			startAgentSession(t, srv, "work-1")
			exe := filepath.Join(t.TempDir(), "nullify")
			writeBinary(t, exe, "echo old")
			due := make(chan bool, 1)
			go func() { due <- srv.AwaitRestart(t.Context(), exe) }()

			time.Sleep(restartLook / 2)
			tt.trigger(t, srv, exe)
			require.Eventually(t, func() bool { return srv.HostStatus().Restart != "" }, 5*restartLook, 20*time.Millisecond)
			require.Never(t, func() bool { return len(due) > 0 }, 2*restartLook, 50*time.Millisecond)
			require.NoError(t, srv.StopSession("work-1", true))

			require.Eventually(t, func() bool { return len(due) > 0 }, 5*restartLook, 20*time.Millisecond)
			require.True(t, <-due)
			_, err = srv.CreateSession(CreateSessionRequest{ID: "work-2", Agent: "claude-code", WorkDir: t.TempDir()})
			require.ErrorIs(t, err, ErrRestarting)
		})
	}
}

func TestADaemonKeepsItsVersionWhenTheNewOneDoesNotWork(t *testing.T) {
	srv, err := NewServer(ServerOptions{BaseDir: shortTempDir(t)})
	require.NoError(t, err)
	exe := filepath.Join(t.TempDir(), "nullify")
	writeBinary(t, exe, "echo old")
	ctx, cancel := context.WithTimeout(t.Context(), 4*restartLook)
	defer cancel()
	time.AfterFunc(restartLook/2, func() { writeBinary(t, exe, "exit 1") })

	require.False(t, srv.AwaitRestart(ctx, exe))
	require.Empty(t, srv.HostStatus().Restart)
}

func TestADaemonRefusesARestartIntoABinaryThatDoesNotWork(t *testing.T) {
	tests := []struct {
		name    string
		breakIt func(t *testing.T, exe string)
	}{
		{name: "it fails", breakIt: func(t *testing.T, exe string) { writeBinary(t, exe, "exit 1") }},
		{name: "it is gone", breakIt: func(t *testing.T, exe string) { require.NoError(t, os.Remove(exe)) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeClaude(t)
			srv, err := NewServer(ServerOptions{BaseDir: shortTempDir(t)})
			require.NoError(t, err)
			require.NoError(t, srv.Start())
			t.Cleanup(func() { _ = srv.Stop() })
			startAgentSession(t, srv, "work-1")
			exe := filepath.Join(t.TempDir(), "nullify")
			writeBinary(t, exe, "echo old")
			due := make(chan bool, 1)
			go func() { due <- srv.AwaitRestart(t.Context(), exe) }()
			time.Sleep(restartLook / 2)

			_, err = srv.RequestRestart(t.Context(), RestartRequest{})
			require.NoError(t, err)
			tt.breakIt(t, exe)
			_, err = srv.RequestRestart(t.Context(), RestartRequest{Now: true})
			require.ErrorIs(t, err, ErrBinary)
			require.NoError(t, srv.StopSession("work-1", true))

			require.Eventually(t, func() bool { return srv.HostStatus().Restart == "" }, 5*restartLook, 20*time.Millisecond)
			require.Empty(t, due)
			_, err = srv.CreateSession(CreateSessionRequest{ID: "work-2", Agent: "claude-code", WorkDir: t.TempDir()})
			require.NoError(t, err)
		})
	}
}

func TestMaySkipApprovals(t *testing.T) {
	tests := []struct {
		name, agent, mode string
		want              bool
	}{
		{name: "the default agent and mode", want: true},
		{name: "a coding session of an agent", agent: "codex", mode: "coding", want: true},
		{name: "a security session", agent: "claude-code", mode: "security"},
		{name: "a shell", agent: "shell"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, MaySkipApprovals(tt.agent, tt.mode))
		})
	}
}
