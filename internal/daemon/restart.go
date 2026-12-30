package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/logger"
)

const (
	restartLook = 2 * time.Second
	// binaryCheck is how long a new binary has to print its version.
	binaryCheck = 15 * time.Second

	restartAsked  = "a restart was asked for"
	restartBinary = "a new version is installed"
)

// ErrRestarting means that the daemon stops for a restart and starts no session.
var ErrRestarting = errors.New("the daemon restarts now; try again in a few seconds")

// ErrBinary means that the daemon does not restart, because its binary does not
// run.
var ErrBinary = errors.New("the daemon goes on as it is, because its binary does not work")

// RestartRequest asks the daemon to start itself again. Now ends the sessions
// that run; else the daemon waits until none runs.
type RestartRequest struct {
	Now bool `json:"now,omitempty"`
}

// RestartResponse names the sessions that the restart waits for.
type RestartResponse struct {
	WaitsFor []string `json:"waitsFor"`
}

// HostStatus is what a person needs to know about the daemon of a machine.
type HostStatus struct {
	Version string `json:"version"`
	// Browser is the path of the browser for browser tabs, or empty.
	Browser           string   `json:"browser,omitempty"`
	Backends          []string `json:"backends"`
	RequiresApprovals bool     `json:"requiresApprovals"`
	// ClaudeConsent is the answer of the owner to the question of Claude Code
	// about running without approvals.
	ClaudeConsent string   `json:"claudeConsent,omitempty"`
	AllowedRoots  []string `json:"allowedRoots"`
	// Restart says why the daemon restarts when no session runs, or is empty.
	Restart string `json:"restart,omitempty"`
	// Running names the sessions that run, which a restart waits for.
	Running []string `json:"running"`
}

// HostStatus reports how this daemon is set up.
func (s *Server) HostStatus() HostStatus {
	cfg, err := s.ownerConfig()
	if err != nil {
		s.errorf("read the agent settings: %v", err)
	}
	local := LocalHostInfo()
	st := HostStatus{Version: logger.Version, Backends: local.Backends, RequiresApprovals: s.RequiresApprovals(),
		ClaudeConsent: cfg.ClaudeConsent, AllowedRoots: append([]string{}, cfg.AllowedRoots...), Running: s.runningSessions()}

	s.mu.RLock()
	defer s.mu.RUnlock()
	st.Restart = s.restart
	if s.links != nil {
		if chrome, ok := s.links.cdp.(*agentlink.ChromeLauncher); ok {
			st.Browser = chrome.Path
		}
	}
	return st
}

func (s *Server) runningSessions() []string {
	running := []string{}
	for _, info := range s.ListSessions() {
		if isActiveStatus(info.Status) {
			running = append(running, info.ID)
		}
	}
	slices.Sort(running)
	return running
}

// RequestRestart makes AwaitRestart return when no session runs, or at once
// when req says so. It refuses when the binary of the daemon does not work.
func (s *Server) RequestRestart(ctx context.Context, req RestartRequest) (RestartResponse, error) {
	s.mu.RLock()
	exe := s.exe
	s.mu.RUnlock()
	if exe != "" {
		if err := binaryWorks(ctx, exe); err != nil {
			return RestartResponse{}, fmt.Errorf("%w: %s: %w", ErrBinary, exe, err)
		}
	}

	s.mu.Lock()
	s.restart = restartAsked
	s.restartNow = s.restartNow || req.Now
	s.mu.Unlock()
	if req.Now {
		return RestartResponse{WaitsFor: []string{}}, nil
	}
	return RestartResponse{WaitsFor: s.runningSessions()}, nil
}

// AwaitRestart returns true when the daemon must start again: a person asked
// for it, or the binary at exe is a new one, and no session runs. No session
// starts after that. It forgets a restart into a binary that does not work. It
// returns false when ctx ends.
func (s *Server) AwaitRestart(ctx context.Context, exe string) bool {
	s.mu.Lock()
	s.exe = exe
	s.mu.Unlock()
	started, _ := os.Stat(exe)
	last, refused := started, started
	tick := time.NewTicker(restartLook)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-tick.C:
		}

		now, err := os.Stat(exe)
		if err == nil && sameBinary(now, last) && !sameBinary(now, started) && !sameBinary(now, refused) {
			if err := binaryWorks(ctx, exe); err != nil {
				refused = now
				s.errorf("the new binary %s does not work, so this daemon keeps its version: %v", exe, err)
			} else {
				started = now
				s.logf("%s changed; this daemon restarts when no session runs", exe)
				s.mu.Lock()
				s.restart = restartBinary
				s.mu.Unlock()
			}
		}
		if err == nil {
			last = now
		}
		if !s.restartDue() {
			continue
		}
		if err := binaryWorks(ctx, exe); err != nil {
			s.errorf("%s does not work, so this daemon does not restart: %v", exe, err)
			s.mu.Lock()
			s.restart, s.restartNow = "", false
			s.mu.Unlock()
			continue
		}
		if s.claimRestart() {
			return true
		}
	}
}

func sameBinary(a, b os.FileInfo) bool {
	return a != nil && b != nil && os.SameFile(a, b) && a.ModTime().Equal(b.ModTime()) && a.Size() == b.Size()
}

func binaryWorks(ctx context.Context, exe string) error {
	ctx, cancel := context.WithTimeout(ctx, binaryCheck)
	defer cancel()
	out, err := exec.CommandContext(ctx, exe, "version").CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(cutUTF8(string(out), 512)))
	}
	return nil
}

// claimRestart refuses new sessions and returns true when a restart is due.
func (s *Server) claimRestart() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.restarting = s.restartDueLocked()
	return s.restarting
}

func (s *Server) restartDue() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.restartDueLocked()
}

func (s *Server) restartDueLocked() bool {
	busy := len(s.creating) > 0
	for _, sess := range s.sessions {
		busy = busy || isActiveStatus(sess.journal.Info().Status)
	}
	return s.restart != "" && (!busy || s.restartNow)
}
