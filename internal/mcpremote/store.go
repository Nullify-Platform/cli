package mcpremote

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/nullify-platform/cli/internal/statefile"
)

const maxStoreBytes = 1 << 20

// Session is what the relay keeps for one hosted server: the OAuth client it
// registered there and the tokens that client holds.
type Session struct {
	Issuer       string    `json:"issuer"`
	ClientID     string    `json:"client_id"`
	RedirectURI  string    `json:"redirect_uri"`
	AccessToken  string    `json:"access_token,omitempty"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	ExpiresAt    time.Time `json:"expires_at,omitzero"`
}

// Store keeps sessions in one private file, keyed by server URL.
type Store struct {
	Path string
}

// Load returns the session for server, or a zero Session when none is stored.
func (s Store) Load(server string) (Session, error) {
	sessions, err := s.read()
	if err != nil {
		return Session{}, err
	}
	return sessions[server], nil
}

// Save stores the session for server and keeps the sessions of other servers.
func (s Store) Save(server string, session Session) error {
	return statefile.WithLock(s.Path, func() error {
		sessions, err := s.read()
		if err != nil {
			return err
		}
		sessions[server] = session

		data, err := json.MarshalIndent(sessions, "", "  ")
		if err != nil {
			return err
		}
		if err := statefile.CheckWrite(s.Path, data, maxStoreBytes); err != nil {
			return err
		}
		return statefile.Replace(s.Path, data, maxStoreBytes)
	})
}

func (s Store) read() (map[string]Session, error) {
	data, err := statefile.Read(s.Path, maxStoreBytes)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]Session{}, nil
	}
	if err != nil {
		return nil, err
	}

	sessions := map[string]Session{}
	if err := json.Unmarshal(data, &sessions); err != nil {
		return nil, fmt.Errorf("%s: %w", s.Path, err)
	}
	return sessions, nil
}
