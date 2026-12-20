package daemon

func (s *Server) claudeHooks(_, _ string) (*processHooks, error) {
	return nil, nil
}

// closeHookSocket stops the hook socket of claude-code sessions.
func (s *Server) closeHookSocket() {}
