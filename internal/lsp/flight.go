package lsp

import (
	"context"
	"sync"
	"time"
)

// flights loads values by key. Callers that ask for the same key at the same time share one load, which continues when
// a caller stops waiting. A result is used for a time that depends on whether the load failed, and with a ttl of 0 only by
// the callers that wait for it.
type flights[T any] struct {
	ttl, errTTL time.Duration
	// start runs a load in the background, with a context that ends with the server.
	start func(func(context.Context))

	mu    sync.Mutex
	calls map[string]*flight[T]
	last  map[string]T
}

type flight[T any] struct {
	done  chan struct{}
	at    time.Time
	value T
	err   error
}

func newFlights[T any](ttl, errTTL time.Duration, start func(func(context.Context))) *flights[T] {
	return &flights[T]{ttl: ttl, errTTL: errTTL, start: start, calls: map[string]*flight[T]{}, last: map[string]T{}}
}

func (f *flight[T]) fresh(ttl, errTTL time.Duration) bool {
	select {
	case <-f.done:
	default:
		return true
	}
	if f.err != nil {
		ttl = errTTL
	}
	return time.Since(f.at) < ttl
}

func (c *flights[T]) get(ctx context.Context, key string, load func(context.Context) (T, error)) (T, error) {
	c.mu.Lock()
	call := c.calls[key]
	if call == nil || !call.fresh(c.ttl, c.errTTL) {
		call = &flight[T]{done: make(chan struct{})}
		c.calls[key] = call
		c.start(func(ctx context.Context) { c.run(ctx, key, call, load) })
	}
	c.mu.Unlock()

	select {
	case <-call.done:
		return call.value, call.err
	case <-ctx.Done():
		var zero T
		return zero, ctx.Err()
	}
}

func (c *flights[T]) run(ctx context.Context, key string, call *flight[T], load func(context.Context) (T, error)) {
	call.err = errLoad
	defer func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		call.at = time.Now()
		if c.calls[key] == call {
			switch {
			case c.ttl == 0:
				delete(c.calls, key)
			case call.err == nil:
				c.last[key] = call.value
			}
		}
		close(call.done)
	}()
	call.value, call.err = load(ctx)
}

// known returns the last value that loaded, also while a new load runs or after it failed.
func (c *flights[T]) known(key string) (T, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	value, ok := c.last[key]
	return value, ok
}

// expire makes the next get load again.
func (c *flights[T]) expire() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.calls)
}
