package daemon

import "fmt"

// NullifyAgent is the in-process Nullify agent of a "nullify" session.
type NullifyAgent interface {
	Close()
}

func (s *Server) newNullifyDriver(_ CreateSessionRequest, _ string) (Driver, error) {
	return nil, fmt.Errorf("%w: the nullify agent driver is not built yet", ErrInvalidAction)
}
