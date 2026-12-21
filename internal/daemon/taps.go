package daemon

import (
	"fmt"
)

// tap receives a copy of a session's terminal output for an open stream.
type tap func(p []byte)

func (s *managedSession) teeOutput(p []byte) {
	s.mu.Lock()
	taps := make([]tap, 0, len(s.taps))
	for _, t := range s.taps {
		taps = append(taps, t)
	}
	s.mu.Unlock()
	for _, t := range taps {
		t(p)
	}
}

// AddOutputTap copies the terminal output of session id to fn until the
// returned function runs.
func (s *Server) AddOutputTap(id string, fn func(p []byte)) (func(), error) {
	sess, err := s.lookupSession(id)
	if err != nil {
		return nil, err
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.taps == nil {
		sess.taps = make(map[int]tap)
	}
	sess.nextTap++
	key := sess.nextTap
	sess.taps[key] = fn
	return func() {
		sess.mu.Lock()
		delete(sess.taps, key)
		sess.mu.Unlock()
	}, nil
}

// WriteTerminal writes raw bytes to the terminal of session id, for a
// controller's stream input.
func (s *Server) WriteTerminal(id string, p []byte) error {
	sess, err := s.lookupSession(id)
	if err != nil {
		return err
	}
	sess.mu.Lock()
	stdin := sess.stdin
	pty := sess.ptyMaster
	sess.mu.Unlock()
	if pty == nil || stdin == nil {
		return fmt.Errorf("%w: session %s has no terminal", ErrInvalidAction, id)
	}
	if _, err := stdin.Write(p); err != nil {
		return fmt.Errorf("write terminal of %s: %w", id, err)
	}
	return nil
}
