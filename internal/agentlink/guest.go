package agentlink

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
)

// Auth names the host of a link and gives the token that joins it.
// Credentials is the Auth of an enrolment; Guest is the Auth of a sandbox
// guest.
type Auth interface {
	Enrolment() Enrolment
	MaybeRenew(ctx context.Context) error
	LinkToken(ctx context.Context) (LinkToken, error)
}

var _ Auth = (*Credentials)(nil)

// ErrGuestLinkURL means the agent link URL of a sandbox guest is not a
// loopback ws:// URL.
var ErrGuestLinkURL = errors.New("the agent link of a sandbox guest must be a loopback ws:// URL")

// Guest is the Auth of a sandbox guest. The session id is the host key. The
// guest holds no token: the session relay on the other side of the
// loopback URL joins the agent link as the session principal.
type Guest struct {
	SessionID string
}

var _ Auth = Guest{}

// Enrolment returns the sandbox host of the session.
func (g Guest) Enrolment() Enrolment {
	return Enrolment{HostID: g.SessionID, Kind: KindSandbox}
}

// MaybeRenew does nothing: a guest has no token to renew.
func (Guest) MaybeRenew(context.Context) error { return nil }

// LinkToken returns no token: the relay adds the session principal.
func (Guest) LinkToken(context.Context) (LinkToken, error) { return LinkToken{}, nil }

// GuestLinkURL parses the agent link URL of a sandbox guest. It refuses a
// URL that is not ws:// on a loopback address, so a guest never dials out.
func GuestLinkURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrGuestLinkURL, err)
	}
	if u.Scheme != "ws" || !Loopback(u.Host) {
		return "", fmt.Errorf("%w: %q", ErrGuestLinkURL, raw)
	}
	return u.String(), nil
}

// Loopback reports whether hostport names a loopback IP address.
func Loopback(hostport string) bool {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		host = hostport
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
