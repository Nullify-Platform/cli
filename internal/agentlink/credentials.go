package agentlink

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Credentials holds the host token of one enrolment, renews it at half-life
// and mints agent link tokens with it.
type Credentials struct {
	store Store
	api   *API
	now   func() time.Time

	mu sync.Mutex
	e  Enrolment

	// renewMu makes renewal single-flight: Nullify rotates the token on
	// each renewal, so two at once would save a token it already replaced.
	renewMu sync.Mutex
}

// NewCredentials returns the credentials of e.
func NewCredentials(store Store, api *API, e Enrolment) *Credentials {
	return &Credentials{store: store, api: api, now: time.Now, e: e}
}

// Enrolment returns the current enrolment.
func (c *Credentials) Enrolment() Enrolment {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.e
}

// MaybeRenew rotates the host token once its half-life passed. A failure
// that is not a refusal leaves the current token in use, so the caller
// retries later; after expiry it returns ErrExpired.
func (c *Credentials) MaybeRenew(ctx context.Context) error {
	c.renewMu.Lock()
	defer c.renewMu.Unlock()
	e := c.Enrolment()

	now := c.now()
	if !now.Before(e.ExpiresAt) {
		return ErrExpired
	}
	if now.Before(e.RenewAt()) {
		return nil
	}

	t, err := c.api.Renew(ctx, e.Token)
	if err != nil {
		return fmt.Errorf("renew host token: %w", err)
	}
	e.Token, e.IssuedAt, e.ExpiresAt = t.HostToken, now, t.ExpiresAt
	c.mu.Lock()
	c.e = e
	c.mu.Unlock()
	if err := c.store.Save(e); err != nil {
		return fmt.Errorf("save renewed host token: %w", err)
	}
	return nil
}

// LinkToken renews the host token when due and returns a fresh agent link
// token. A renewal that fails for a transient reason does not stop the link
// while the current token is valid.
func (c *Credentials) LinkToken(ctx context.Context) (LinkToken, error) {
	renewErr := c.MaybeRenew(ctx)
	if errors.Is(renewErr, ErrExpired) || errors.Is(renewErr, ErrRevoked) || errors.Is(renewErr, ErrUnsupported) {
		return LinkToken{}, renewErr
	}
	t, err := c.api.LinkToken(ctx, c.Enrolment().Token)
	if err != nil {
		return LinkToken{}, errors.Join(err, renewErr)
	}
	return t, renewErr
}
