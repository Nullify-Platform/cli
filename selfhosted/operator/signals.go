package operator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// cleanupRolloutLimit is the longest time that the cleanup after a failed or
// interrupted operation waits for all the Deployments that it starts again.
const cleanupRolloutLimit = 10 * time.Minute

// heldSignals catches SIGINT, SIGTERM and SIGHUP while an operation that holds the
// maintenance Lease runs and while it cleans up. The first signal cancels
// run: the operation stops its step and cleans up on cleanup, which that
// signal does not cancel. A second signal cancels cleanup, so the CLI stops
// at once.
type heldSignals struct {
	run     context.Context
	cleanup context.Context
	stop    func()
}

// catchSignals starts to catch the signals of operation, whose calls survive a
// short loss of the connection to the cluster. stop ends it.
func catchSignals(ctx context.Context, stderr io.Writer, operation string) *heldSignals {
	signals, stopNotify := notifySignals()
	ctx = context.WithValue(ctx, reconnectKey{}, true)
	run, cancelRun := context.WithCancelCause(ctx)
	cleanup, cancelCleanup := context.WithCancelCause(context.WithoutCancel(ctx))
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		select {
		case sig := <-signals:
			cancelRun(fmt.Errorf("%w: %s", ErrInterrupted, sig))
		case <-quit:
			return
		}
		select {
		case sig := <-signals:
			_, _ = fmt.Fprintf(stderr, "nullify selfhosted: a second %s: stopping now. The release may be partly stopped and keep the maintenance lock: "+
				"nullify selfhosted maintenance status names the command that continues. %s\n", sig, deadRunHint(operation))
			cancelCleanup(fmt.Errorf("%w: a second %s stopped the cleanup", ErrInterrupted, sig))
		case <-quit:
		}
	}()
	return &heldSignals{run: run, cleanup: cleanup, stop: func() {
		close(quit)
		<-done
		stopNotify()
		cancelRun(nil)
		cancelCleanup(nil)
	}}
}

// interrupted reports whether a signal cancelled run.
func (h *heldSignals) interrupted() bool {
	return errors.Is(context.Cause(h.run), ErrInterrupted)
}

// interruptible returns a context that the first such signal cancels, for
// a command that holds no maintenance Lease but can have a toolbox Pod to
// delete. A second signal ends the process at once. stop releases the signals.
func interruptible(ctx context.Context) (context.Context, func()) {
	signals, stopNotify := notifySignals()
	run, cancel := context.WithCancelCause(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case sig := <-signals:
			stopNotify()
			cancel(fmt.Errorf("%w: %s", ErrInterrupted, sig))
		case <-run.Done():
		}
	}()

	return run, func() {
		cancel(nil)
		<-done
		stopNotify()
	}
}

// interruption returns the error of the signal that cancelled ctx, or nil.
func interruption(ctx context.Context) error {
	if cause := context.Cause(ctx); errors.Is(cause, ErrInterrupted) {
		return cause
	}
	return nil
}

// notifySignals returns the channel that receives SIGINT, SIGTERM and SIGHUP,
// which a terminal or a connection that closes sends, and the function that
// stops it. It leaves SIGHUP ignored when nohup started the CLI. Tests replace
// it.
var notifySignals = func() (<-chan os.Signal, func()) {
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	if !signal.Ignored(syscall.SIGHUP) {
		signal.Notify(signals, syscall.SIGHUP)
	}
	return signals, func() { signal.Stop(signals) }
}
