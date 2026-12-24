package agentsession

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/oklog/ulid/v2"

	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/broadcast"
	"github.com/nullify-platform/cli/internal/logger"
)

const (
	eventPageSize = 500

	runKindSession = "agent_session"

	// newestCursor is after every event id.
	newestCursor = "7ZZZZZZZZZZZZZZZZZZZZZZZZZ"

	eventSteer = "user.steer"
	eventAck   = "control.ack"
)

// Step is what Follow found: new events, and the session when it was read
// again.
type Step struct {
	Events  []models.EndpointsAgentSessionEvent
	Session *models.EndpointsAgentSessionDetail
}

// Follow calls emit with the events after the event id after, the oldest
// first, until the session ends, and returns the session. An empty after
// starts at the first event. With once it stops at the newest event. The live
// connection only says that there is something to read: without it, Follow
// still reads at each interval.
func (s *Session) Follow(ctx context.Context, after string, once bool, emit func(Step) error) (*models.EndpointsAgentSessionDetail, error) {
	ring := make(chan struct{}, 1)
	if !once && s.live != nil {
		liveCtx, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			s.listen(liveCtx, after, ring)
		}()
		defer func() {
			stop()
			<-done
		}()
	}

	failures := 0
	for {
		session, last, err := s.step(ctx, after, emit)
		after = last
		switch {
		case err == nil:
			failures = 0
		case Transient(err) && failures < s.timing.maxReconnects:
			delay := min(s.timing.retry<<failures, s.timing.retryMax)
			failures++
			if err := sleep(ctx, delay); err != nil {
				return nil, err
			}
			continue
		default:
			return nil, err
		}
		if once || agentwire.IsTerminalStatus(string(session.Status)) {
			return session, nil
		}

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(s.timing.poll):
		case <-ring:
			if err := sleep(ctx, s.timing.gather); err != nil {
				return nil, err
			}
			drain(ring)
		}
	}
}

// step reads the session, then every event after the event id after, so a
// session that has ended has all of its events read. It returns the last
// event id that it emitted.
func (s *Session) step(ctx context.Context, after string, emit func(Step) error) (*models.EndpointsAgentSessionDetail, string, error) {
	session, err := s.Get(ctx)
	if err != nil {
		return nil, after, err
	}

	for {
		page, err := s.eventsAfter(ctx, after)
		if err != nil {
			return nil, after, err
		}
		before := after
		if len(page.Events) > 0 {
			if err := emit(Step{Events: page.Events}); err != nil {
				return nil, after, err
			}
			after = page.Events[len(page.Events)-1].ID
		}
		if deref(page.NextCursor) == "" {
			break
		}
		if after == before {
			return nil, after, ErrPaging
		}
	}
	return session, after, emit(Step{Session: session})
}

// Newest returns the newest events of the session, the oldest first.
func (s *Session) Newest(ctx context.Context, count int32) ([]models.EndpointsAgentSessionEvent, error) {
	end := newestCursor
	page, err := s.api.ListManagerAgentSessionsSessionIdEvents(ctx, api.ListManagerAgentSessionsSessionIdEventsInput{SessionID: s.id, Before: &end, Limit: &count})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(page.Events, func(a, b models.EndpointsAgentSessionEvent) int { return strings.Compare(a.ID, b.ID) })
	return page.Events, nil
}

func (s *Session) eventsAfter(ctx context.Context, after string) (*models.EndpointsListAgentSessionEventsOutput, error) {
	in := api.ListManagerAgentSessionsSessionIdEventsInput{SessionID: s.id}
	limit := int32(eventPageSize)
	in.Limit = &limit
	if after != "" {
		in.After = &after
	}
	return s.api.ListManagerAgentSessionsSessionIdEvents(ctx, in)
}

// listen rings when the server says that the session has new events. It opens
// the connection again when it drops, and gives up when the server refuses it.
func (s *Session) listen(ctx context.Context, since string, ring chan<- struct{}) {
	delay := s.timing.retry
	for ctx.Err() == nil {
		started := time.Now()
		err := s.listenOnce(ctx, since, ring)
		if errors.Is(err, broadcast.ErrRefused) {
			logger.L(ctx).Debug("agent session: live events refused; reading at intervals", logger.Err(err))
			return
		}
		if time.Since(started) > s.timing.retryMax {
			delay = s.timing.retry
		}
		if sleep(ctx, delay) != nil {
			return
		}
		delay = min(2*delay, s.timing.retryMax)
	}
}

func (s *Session) listenOnce(ctx context.Context, since string, ring chan<- struct{}) error {
	conn, err := s.live.Dial(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.CloseNow() }()

	if err := conn.Subscribe(ctx, broadcast.Subscription{RunKind: runKindSession, RunID: s.id, SinceID: since}); err != nil {
		return err
	}
	defer conn.KeepAlive(s.timing.keepAlive)()

	for {
		if _, _, err := conn.Read(ctx); err != nil {
			return err
		}
		select {
		case ring <- struct{}{}:
		default:
		}
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func drain(ring <-chan struct{}) {
	select {
	case <-ring:
	default:
	}
}

// cursorAt returns an event id that is before every event of the time at and
// later.
func cursorAt(at time.Time) string {
	var id ulid.ULID
	if err := id.SetTime(ulid.Timestamp(at)); err != nil {
		return ""
	}
	return id.String()
}
