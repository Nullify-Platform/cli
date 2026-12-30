package daemon

import "time"

const (
	outlivedNote = "The daemon stopped while this agent ran, and the agent goes on. Nullify can stop it, and cannot show what it does or send it messages."
	// outlivedLook is the time between two looks at an agent that outlived its
	// daemon.
	outlivedLook = 250 * time.Millisecond
	// outlivedStop is how long the daemon waits at its own end for the end of
	// such an agent.
	outlivedStop = 5 * time.Second
)

// setPID stores the process of the agent. Without the start of the process, a
// later daemon takes the session for one that ended.
func (si *SessionInfo) setPID(pid int) {
	si.PID = pid
	si.PIDStart, _ = processStart(pid)
}

// outlived reports whether the agent of a session that an earlier daemon
// started still runs. A process with another start is a later one that got the
// same id.
func outlived(info SessionInfo) bool {
	if info.PID <= 1 || info.PIDStart == "" {
		return false
	}
	start, err := processStart(info.PID)
	return err == nil && start == info.PIDStart
}

// watchOutlived waits for the end of the agent of sess, which is not a child of
// this daemon, and records it.
func (s *Server) watchOutlived(sess *managedSession) {
	defer close(sess.done)
	info := sess.journal.Info()
	quit, giveUp := s.quit, (<-chan time.Time)(nil)
	look := time.NewTicker(outlivedLook)
	defer look.Stop()
	for outlived(info) {
		select {
		case <-look.C:
		case <-quit:
			quit, giveUp = nil, time.After(outlivedStop)
		case <-giveUp:
			return
		}
	}

	sess.mu.Lock()
	sess.pid = 0
	sess.mu.Unlock()
	reason := "the agent ended"
	_ = sess.journal.UpdateInfo(func(si *SessionInfo) {
		si.Status = StatusStopped
		si.PID = 0
	})
	_, _ = sess.appendAndBroadcast(JournalEvent{Kind: EventKindExit, Status: StatusStopped, Data: reason})
	s.endSession(sess, StatusStopped, reason)
}
