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
// signal does not cancel. A second SIGINT or SIGTERM cancels cleanup, so the CLI
// stops at once. A second SIGHUP does not: a terminal that closes sends two of
// them, one from the shell and one from the kernel.
type heldSignals struct {
	run     context.Context
	cleanup context.Context
	stop    func()
}

// catchSignals starts to catch the signals of operation, whose calls survive a
// short loss of the connection to the cluster. stop ends it.
func catchSignals(ctx context.Context, stderr io.Writer, operation string) *heldSignals {
	signals, stopNotify := notifySignals()
	ignoreHangup, stopKeep := outliveTerminal()
	ctx = context.WithValue(ctx, reconnectKey{}, true)
	run, cancelRun := context.WithCancelCause(ctx)
	cleanup, cancelCleanup := context.WithCancelCause(context.WithoutCancel(ctx))
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		select {
		case sig := <-signals:
			ignoreHangup()
			cancelRun(fmt.Errorf("%w: %s", ErrInterrupted, sig))
		case <-quit:
			return
		}
		for {
			select {
			case sig := <-signals:
				if sig == syscall.SIGHUP {
					continue
				}
				_, _ = fmt.Fprintf(stderr, "nullify selfhosted: a second %s: stopping now. The release may be partly stopped and keep the maintenance lock: "+
					"nullify selfhosted maintenance status names the command that continues. %s\n", sig, deadRunHint(operation))
				cancelCleanup(fmt.Errorf("%w: a second %s stopped the cleanup", ErrInterrupted, sig))
				return
			case <-quit:
				return
			}
		}
	}()
	return &heldSignals{run: run, cleanup: cleanup, stop: func() {
		close(quit)
		<-done
		stopNotify()
		stopKeep()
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
// delete. A second SIGINT or SIGTERM ends the process at once. stop releases the signals.
func interruptible(ctx context.Context) (context.Context, func()) {
	signals, stopNotify := notifySignals()
	ignoreHangup, stopKeep := outliveTerminal()
	run, cancel := context.WithCancelCause(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case sig := <-signals:
			ignoreHangup()
			stopNotify()
			cancel(fmt.Errorf("%w: %s", ErrInterrupted, sig))
		case <-run.Done():
		}
	}()

	return run, func() {
		cancel(nil)
		<-done
		stopNotify()
		stopKeep()
	}
}

// interruptedRun is an error of a run without the maintenance Lease that a
// signal stopped. next is the nullify selfhosted command to run then, or "" for
// the same command, which continues or repeats the run, with the switches of flags added.
type interruptedRun struct {
	err   error
	next  string
	flags []string
}

func (e *interruptedRun) Error() string { return e.err.Error() }

func (e *interruptedRun) Unwrap() error { return e.err }

// stoppedRun returns err as an interruptedRun when a signal cancelled ctx. hint
// says what the run left behind.
func stoppedRun(ctx context.Context, err error, hint, next string, flags ...string) error {
	cause := interruption(ctx)
	if err == nil || cause == nil {
		return err
	}
	return &interruptedRun{err: fmt.Errorf("%w. %s: %w", cause, hint, err), next: next, flags: flags}
}

// untilDone runs step, which waits for a person, and returns ErrInterrupted
// when done closes first. A step that then still waits changes nothing.
func untilDone(done <-chan struct{}, step func() error) error {
	finished := make(chan error, 1)
	go func() { finished <- step() }()
	select {
	case err := <-finished:
		return err
	case <-done:
		return ErrInterrupted
	}
}

// interruption returns the error of the signal that cancelled ctx, or nil.
func interruption(ctx context.Context) error {
	if cause := context.Cause(ctx); errors.Is(cause, ErrInterrupted) {
		return cause
	}
	return nil
}

// checksInterrupted returns the error of a run of checks that the signal of ctx
// stopped, or nil.
func checksInterrupted(ctx context.Context) error {
	cause := interruption(ctx)
	if cause == nil {
		return nil
	}
	return fmt.Errorf("%w. The checks did not end, so this result is not complete", cause)
}

// outliveTerminal lets a run clean up after its terminal or the reader of its
// output is gone. Until stop, a write to a closed pipe returns an error and does
// not end the process. ignoreHangup ignores SIGHUP from then on, also in the
// kubectl calls that start later.
func outliveTerminal() (ignoreHangup, stop func()) {
	caught := make(chan os.Signal, 1)
	signal.Notify(caught, syscall.SIGPIPE)
	if signal.Ignored(syscall.SIGHUP) {
		return func() {}, func() { signal.Stop(caught) }
	}
	return func() { signal.Ignore(syscall.SIGHUP) }, func() {
		signal.Notify(caught, syscall.SIGHUP)
		signal.Stop(caught)
	}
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
