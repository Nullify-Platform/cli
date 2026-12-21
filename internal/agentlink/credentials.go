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
	// unsaved is true when the token in e is newer than the saved token.
	unsaved bool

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

// MaybeRenew rotates the host token once its half-life passed. It saves the
// new token before it uses it. Nullify already replaced the old token, so
// when the save fails the new token is still used and the save is tried
// again on the next call. A failure that is not a refusal leaves the current
// token in use, so the caller retries later; after expiry it returns
// ErrExpired.
func (c *Credentials) MaybeRenew(ctx context.Context) error {
	c.renewMu.Lock()
	defer c.renewMu.Unlock()
	c.mu.Lock()
	e, unsaved := c.e, c.unsaved
	c.mu.Unlock()

	if unsaved {
		if err := c.save(e); err != nil {
			return err
		}
	}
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
	return c.save(e)
}

// save writes e to the store and then makes it the current enrolment. When
// the write fails, e is still current and marked unsaved.
func (c *Credentials) save(e Enrolment) error {
	err := c.store.Save(e)
	c.mu.Lock()
	c.e, c.unsaved = e, err != nil
	c.mu.Unlock()
	if err != nil {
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
