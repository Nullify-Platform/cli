package daemon

import "fmt"

func (s *Server) newCodexDriver(_ CreateSessionRequest, _ string) (Driver, error) {
	return nil, fmt.Errorf("%w: the codex app-server driver is not built yet", ErrInvalidAction)
}
