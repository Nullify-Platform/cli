package sandboxcli

import (
	"context"
	"errors"
	"time"
)

const (
	defaultPollInterval    = 1 * time.Second
	defaultMaxPollInterval = 5 * time.Second
	defaultEventsLimit     = 200
)

// FollowOptions configures live event tailing for a cloud sandbox.
type FollowOptions struct {
	PollInterval    time.Duration
	MaxPollInterval time.Duration
	Limit           int
	StopOnTerminal  bool
	OnError         func(err error, retryIn time.Duration)
	Sleep           func(context.Context, time.Duration) error
}

// Follow streams sandbox events starting strictly after sinceSeq with cursor
// deduplication and adaptive backoff until ctx is canceled or the sandbox
// reaches a terminal status (when StopOnTerminal is true).
func (c *Client) Follow(
	ctx context.Context,
	sessionID string,
	sinceSeq uint64,
	opts FollowOptions,
	handler func(Event) error,
) error {
	pollInterval := opts.PollInterval
	if pollInterval <= 0 {
		pollInterval = defaultPollInterval
	}
	maxInterval := opts.MaxPollInterval
	if maxInterval <= 0 {
		maxInterval = defaultMaxPollInterval
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = defaultEventsLimit
	}

	sleepFn := opts.Sleep
	if sleepFn == nil {
		sleepFn = func(ctx context.Context, d time.Duration) error {
			timer := time.NewTimer(d)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-timer.C:
				return nil
			}
		}
	}

	cursor := sinceSeq
	delay := pollInterval

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		resp, err := c.Events(ctx, sessionID, cursor, limit)
		if err != nil {
			if errors.Is(err, ErrNotFound) || errors.Is(err, ErrUnauthorized) || errors.Is(err, ErrInvalidRequest) {
				return err
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if opts.OnError != nil {
				opts.OnError(err, delay)
			}
			if sErr := sleepFn(ctx, delay); sErr != nil {
				return sErr
			}
			delay = min(delay*2, maxInterval)
			continue
		}

		delivered := 0
		terminalEvent := false
		var maxEventSeq uint64
		for _, ev := range resp.Events {
			if ev.Seq > maxEventSeq {
				maxEventSeq = ev.Seq
			}
			if ev.Seq <= cursor {
				continue
			}
			cursor = ev.Seq
			delivered++
			if IsTerminalStatus(ev.Status) {
				terminalEvent = true
			}
			if handler != nil {
				if err := handler(ev); err != nil {
					return err
				}
			}
		}
		if maxEventSeq > cursor {
			cursor = maxEventSeq
		}

		if delivered > 0 || resp.HasMore {
			delay = pollInterval
			if resp.HasMore {
				continue
			}
		} else {
			delay = min(delay*2, maxInterval)
		}

		if opts.StopOnTerminal && (terminalEvent || IsTerminalStatus(resp.Status)) {
			return nil
		}

		if opts.StopOnTerminal && delivered == 0 && resp.Status == "" {
			if sb, gErr := c.Get(ctx, sessionID); gErr == nil && IsTerminalStatus(sb.Status) {
				return nil
			}
		}

		if err := sleepFn(ctx, delay); err != nil {
			return err
		}
	}
}
