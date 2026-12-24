// Package agentsession reads and drives the agent sessions of Nullify: the
// ones in the Nullify sandbox and the ones on linked machines.
package agentsession

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/oklog/ulid/v2"

	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/apierror"
	"github.com/nullify-platform/cli/internal/broadcast"
)

// ErrPaging reports a server that repeats a page, so the list has no end.
var ErrPaging = errors.New("the Nullify server repeated a page of its answer")

// ErrNotSupported reports a server from before the agent sessions that this CLI
// reads and drives.
var ErrNotSupported = errors.New("this Nullify server does not support cloud agents yet; it needs an update")

// ErrServerVersion reports a session that this CLI cannot read, because the
// server describes sessions in another way.
var ErrServerVersion = errors.New("this Nullify server and this CLI describe agent sessions differently, so the CLI did nothing more; update the older of the two")

// ErrNoLive reports a login that cannot open a live connection.
var ErrNoLive = errors.New("this login cannot open a live connection to the session")

const listPageSize = 100

// codeNotFound is the code of a session that does not exist.
const codeNotFound = "not_found"

// timing holds the intervals of the live parts of a session.
type timing struct {
	poll          time.Duration
	gather        time.Duration
	ackWait       time.Duration
	ackPoll       time.Duration
	retry         time.Duration
	retryMax      time.Duration
	inputBatch    time.Duration
	renew         time.Duration
	claimRetry    time.Duration
	claimWait     time.Duration
	rejoinWindow  time.Duration
	releaseWait   time.Duration
	keepAlive     time.Duration
	noteTime      time.Duration
	maxReconnects int
}

func defaultTiming() timing {
	return timing{
		poll: 5 * time.Second, gather: 250 * time.Millisecond, ackWait: 30 * time.Second, ackPoll: time.Second,
		retry: time.Second, retryMax: 30 * time.Second, inputBatch: 100 * time.Millisecond, renew: agentwire.StreamGrantRenewal,
		claimRetry: 2 * time.Second, claimWait: 20 * time.Second, rejoinWindow: 30 * time.Second, releaseWait: 5 * time.Second,
		keepAlive: 4 * time.Minute, noteTime: 5 * time.Second, maxReconnects: 6,
	}
}

// Session is one agent session on the server.
type Session struct {
	id     string
	api    *api.Client
	live   *broadcast.Dialer
	timing timing
}

// New returns the session id. live opens the connection for its live
// data. It can be nil: then Follow reads at intervals and Attach is refused.
func New(id string, client *api.Client, live *broadcast.Dialer) *Session {
	return &Session{id: id, api: client, live: live, timing: defaultTiming()}
}

// Get reads the session and its open requests.
func (s *Session) Get(ctx context.Context) (*models.EndpointsAgentSessionDetail, error) {
	session, err := s.api.GetManagerAgentSessionsSessionId(ctx, api.GetManagerAgentSessionsSessionIdInput{SessionID: s.id})
	return session, readable(err)
}

// CheckServer returns ErrNotSupported when the server cannot serve this CLI. It
// reads a session that does not exist, so it changes nothing. A server that
// supports the CLI names the reason in its refusal, and an older one does not.
func CheckServer(ctx context.Context, client *api.Client) error {
	_, err := New(ulid.Make().String(), client, nil).Get(ctx)
	var apiErr *apierror.APIError
	switch {
	case !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound:
		return err
	case apiErr.Code == codeNotFound:
		return nil
	}
	return ErrNotSupported
}

// readable names the cause of an answer that has another shape.
func readable(err error) error {
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &typeErr) {
		return fmt.Errorf("%w (field %q)", ErrServerVersion, typeErr.Field)
	}
	return err
}

// List returns up to limit sessions that match in, the
// newest first, and whether there are more.
func List(ctx context.Context, client *api.Client, in api.ListManagerAgentSessionsInput, limit int) ([]models.EndpointsAgentSession, bool, error) {
	pageSize := int32(listPageSize)
	in.Limit = &pageSize
	found := []models.EndpointsAgentSession{}
	seen := map[string]bool{}

	for {
		page, err := client.ListManagerAgentSessions(ctx, in)
		if err != nil {
			return nil, false, readable(err)
		}
		for _, session := range page.Sessions {
			if len(found) == limit {
				return found, true, nil
			}
			found = append(found, session)
		}

		next := deref(page.NextCursor)
		if next == "" {
			return found, false, nil
		}
		if seen[next] {
			return nil, false, ErrPaging
		}
		seen[next] = true
		in.Cursor = &next
	}
}

// HasTerminal reports whether the session has a terminal to attach to.
func HasTerminal(session *models.EndpointsAgentSessionDetail) bool {
	return slices.Contains(session.Capabilities, agentwire.StreamPTY)
}

// Transient reports whether err can go away by itself: the network or the
// server failed, not the request. A 429 with a code is a limit of the
// organization or the person, which another try does not change.
func Transient(err error) bool {
	var fileErr *fs.PathError
	if errors.Is(err, context.Canceled) || errors.As(err, &fileErr) {
		return false
	}
	var apiErr *apierror.APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode >= http.StatusInternalServerError || apiErr.StatusCode == http.StatusTooManyRequests && apiErr.Code == ""
	}
	var netErr net.Error
	var urlErr *url.Error
	return errors.As(err, &netErr) || errors.As(err, &urlErr)
}

func deref[T any](p *T) T {
	var zero T
	if p == nil {
		return zero
	}
	return *p
}
