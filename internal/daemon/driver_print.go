package daemon

import "fmt"

func (s *Server) newPrintDriver(_ CreateSessionRequest, _ string) (Driver, error) {
	return nil, fmt.Errorf("%w: the print-mode driver is not built yet", ErrInvalidAction)
}
