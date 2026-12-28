package operator

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"sync"
	"time"
)

// leaseDuration is how long a maintenance Lease stays valid after its last
// renewal. A crashed CLI blocks other operators for at most this long, unless
// an operator runs maintenance unlock --force.
const leaseDuration = 2 * time.Hour

// leaseHeartbeat is the interval at which a running operation renews its
// Lease.
var leaseHeartbeat = 5 * time.Minute

// renewalLimit is how long a running operation goes on without a renewal of its
// Lease. Tests replace it.
var renewalLimit = leaseDuration / 2

// maintenanceFieldManager is the field manager of every write to the Lease and
// the journal, so the calls are easy to find in audit logs.
const maintenanceFieldManager = "--field-manager=nullify-maintenance"

// leaseTimeFormat is the MicroTime format of the Lease API.
const leaseTimeFormat = "2006-01-02T15:04:05.000000Z07:00"

// maintenanceName is the name of the Lease and of the journal ConfigMap of the
// release.
func maintenanceName(release string) string {
	return name(release, "maintenance")
}

// maintenanceLease is the coordination.k8s.io/v1 Lease that one operator of
// the release holds during an upgrade, a rollback or a maintenance window.
type maintenanceLease struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   struct {
		Name            string            `json:"name"`
		ResourceVersion string            `json:"resourceVersion,omitempty"`
		Labels          map[string]string `json:"labels,omitempty"`
		Annotations     map[string]string `json:"annotations,omitempty"`
	} `json:"metadata"`
	Spec struct {
		HolderIdentity       string `json:"holderIdentity"`
		LeaseDurationSeconds int    `json:"leaseDurationSeconds"`
		AcquireTime          string `json:"acquireTime,omitempty"`
		RenewTime            string `json:"renewTime,omitempty"`
	} `json:"spec"`
}

// operationAnnotation names the operation that holds the Lease.
const operationAnnotation = "nullify.io/maintenance-operation"

// renewed returns the time of the last renewal, or the zero time.
func (l *maintenanceLease) renewed() time.Time {
	at, err := time.Parse(time.RFC3339Nano, firstNonEmpty(l.Spec.RenewTime, l.Spec.AcquireTime))
	if err != nil {
		return time.Time{}
	}
	return at
}

// expired reports a Lease whose holder did not renew it within its duration.
func (l *maintenanceLease) expired(now time.Time) bool {
	duration := time.Duration(l.Spec.LeaseDurationSeconds) * time.Second
	return now.After(l.renewed().Add(duration))
}

// silent reports a Lease whose holder missed three renewals. The run probably
// no longer runs, but the Lease does not expire yet.
func (l *maintenanceLease) silent(now time.Time) bool {
	return now.After(l.renewed().Add(3*leaseHeartbeat + leaseHeartbeat/2))
}

// operation returns the operation that holds the Lease, or "".
func (l *maintenanceLease) operation() string {
	return l.Metadata.Annotations[operationAnnotation]
}

// describe names the holder, the operation and the renewal of the Lease.
func (l *maintenanceLease) describe() string {
	return fmt.Sprintf("%s holds it for %s since %s", firstNonEmpty(l.Spec.HolderIdentity, "an unknown holder"),
		firstNonEmpty(l.operation(), "an operation"), firstNonEmpty(l.Spec.AcquireTime, "an unknown time"))
}

// operatorName names the operator as user@host, for people who read the
// Lease.
func operatorName() string {
	who := "unknown"
	if u, err := user.Current(); err == nil && u.Username != "" {
		who = u.Username
	}
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "unknown-host"
	}
	return who + "@" + host
}

// newHolder returns the holder identity of one run: the operator and a
// random run id. Two runs never share a holder, also on the same machine.
// Tests replace it.
var newHolder = func() string {
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return fmt.Sprintf("%s/%d", operatorName(), time.Now().UnixNano())
	}
	return operatorName() + "/" + hex.EncodeToString(id)
}

// anyHolder, as the ended holder of acquireLease, takes over the Lease
// whoever holds it.
const anyHolder = "*"

// readLease returns the maintenance Lease of the release, or nil.
func readLease(ctx context.Context, k *kube) (*maintenanceLease, error) {
	out, err := k.kubectlIn(ctx, "get", "lease", maintenanceName(k.release), "--ignore-not-found", "-o", "json")
	if err != nil {
		return nil, fmt.Errorf("read Lease %s: %w", maintenanceName(k.release), err)
	}
	if len(bytes.TrimSpace(out)) == 0 {
		return nil, nil
	}
	var l maintenanceLease
	if err := json.Unmarshal(out, &l); err != nil {
		return nil, fmt.Errorf("decode Lease %s: %w", maintenanceName(k.release), err)
	}
	return &l, nil
}

// acquireLease takes the maintenance Lease of the release for holder, renews
// it when holder has it, or takes over a Lease that expired. ended is the
// holder of a run that recorded its end in the journal, or "": its Lease can
// be taken over before it expires, and anyHolder takes over any Lease. It
// returns ErrMaintenanceLocked when
// another holder has a valid Lease, or when another operator changes the
// Lease at the same time.
func acquireLease(ctx context.Context, k *kube, holder, operation string, now time.Time, ended string) (*maintenanceLease, error) {
	current, err := readLease(ctx, k)
	if err != nil {
		return nil, err
	}

	l := &maintenanceLease{APIVersion: "coordination.k8s.io/v1", Kind: "Lease"}
	l.Metadata.Name = maintenanceName(k.release)
	l.Metadata.Labels, l.Metadata.Annotations = secretMetadata(k.release)
	l.Metadata.Annotations[operationAnnotation] = operation
	l.Spec.HolderIdentity = holder
	l.Spec.LeaseDurationSeconds = int(leaseDuration.Seconds())
	l.Spec.AcquireTime = now.UTC().Format(leaseTimeFormat)
	l.Spec.RenewTime = l.Spec.AcquireTime

	if current == nil {
		if err := writeLease(ctx, k, "create", l); err != nil && !leaseWritten(ctx, k, l) {
			return nil, fmt.Errorf("%w: %w", ErrMaintenanceLocked, err)
		}
		return l, nil
	}

	switch {
	case current.Spec.HolderIdentity == holder:
		l.Spec.AcquireTime = firstNonEmpty(current.Spec.AcquireTime, l.Spec.AcquireTime)
	case ended == anyHolder || ended != "" && current.Spec.HolderIdentity == ended:
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: taking over the maintenance lock of %s from a run that ended or with --force (%s)\n", k.release, current.describe())
		if operation == operationConfig {
			// Only an unlock takes this over. When it is cut off, its next run
			// finds the revision of the ended run by this time.
			l.Spec.AcquireTime = firstNonEmpty(current.Spec.AcquireTime, l.Spec.AcquireTime)
		}
	case current.expired(now):
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: the maintenance lock of %s expired (%s); taking it over\n", k.release, current.describe())
	default:
		return nil, lockedError(ctx, k, current)
	}
	l.Metadata.ResourceVersion = current.Metadata.ResourceVersion
	if err := writeLease(ctx, k, "replace", l); err != nil && !leaseWritten(ctx, k, l) {
		return nil, fmt.Errorf("%w: %w", ErrMaintenanceLocked, err)
	}
	if current.Spec.HolderIdentity != holder {
		deleteEndedToolboxes(ctx, k, holder)
	}
	return l, nil
}

// leaseWritten reports whether the cluster has the Lease as l has it, after a
// write whose answer was an error. The holder alone does not prove the write: a
// run that renews its Lease was the holder before it too.
func leaseWritten(ctx context.Context, k *kube, l *maintenanceLease) bool {
	current, err := readLease(ctx, k)
	return err == nil && current != nil && current.Spec.HolderIdentity == l.Spec.HolderIdentity && current.renewed().Equal(l.renewed())
}

// writeLease creates the Lease, or replaces it at its resourceVersion, so a
// concurrent change makes the write fail.
func writeLease(ctx context.Context, k *kube, verb string, l *maintenanceLease) error {
	manifest, err := json.Marshal(l)
	if err != nil {
		return fmt.Errorf("encode Lease %s: %w", l.Metadata.Name, err)
	}
	args := k.kubectlArgs([]string{"--namespace", k.namespace, verb, maintenanceFieldManager, "--filename", "-"})
	if _, err := capture(ctx, bytes.NewReader(manifest), "kubectl "+verb, "kubectl", args...); err != nil {
		return fmt.Errorf("%s Lease %s: %w", verb, l.Metadata.Name, err)
	}
	return nil
}

// releaseLease deletes the maintenance Lease when holder has it. A delete whose
// answer was lost can have worked, so each new try reads the Lease again: the
// Lease of another holder is then the one of a later run, and stays.
func releaseLease(ctx context.Context, k *kube, holder string) error {
	asked := false
	_, err := reconnect(ctx, func(ctx context.Context) ([]byte, error) {
		current, err := readLease(ctx, k)
		switch {
		case err != nil || current == nil:
			return nil, err
		case current.Spec.HolderIdentity != holder && asked:
			return nil, nil
		case current.Spec.HolderIdentity != holder:
			return nil, fmt.Errorf("%w: %s", ErrMaintenanceLocked, current.describe())
		}

		asked = true
		if _, err := k.kubectlIn(ctx, "delete", "lease", maintenanceName(k.release), "--ignore-not-found"); err != nil {
			return nil, fmt.Errorf("delete Lease %s: %w", maintenanceName(k.release), err)
		}
		return nil, nil
	})
	return err
}

// underLease runs change while it holds the maintenance Lease, for a command
// that writes no journal. It refuses a release that another run changes, or that
// has an unfinished operation, before change starts.
func underLease(ctx context.Context, k *kube, operation string, change func(context.Context) error) error {
	if err := checkReleaseFree(ctx, k, time.Now()); err != nil {
		return err
	}
	return holdFor(ctx, k, operation, "", func(run, _ context.Context) error { return change(run) })
}

// repairUnderLease is underLease for a command that repairs the release, which also
// runs in the operations of allowsRepair. In a maintenance window, the lock of the
// window stays. After a failed upgrade, it takes the Lease of the ended run over and
// frees it: the journal still refuses all other operations.
func repairUnderLease(ctx context.Context, k *kube, operation string, change func(context.Context) error) error {
	j, err := readJournal(ctx, k)
	if err != nil {
		return err
	}
	if !j.allowsRepair() {
		return underLease(ctx, k, operation, change)
	}
	if j.inWindow() {
		if _, err := checkNoActiveRun(ctx, k, time.Now()); err != nil {
			return err
		}
		return change(ctx)
	}
	return holdFor(ctx, k, operation, j.Holder, func(run, _ context.Context) error { return change(run) })
}

// holdFor runs change while it holds the Lease, which it can take over from the
// run ended. A first signal cancels the context run of change, and a second one the
// context cleanup.
func holdFor(ctx context.Context, k *kube, operation, ended string, change func(run, cleanup context.Context) error) error {
	holder := newHolder()
	if _, err := acquireLease(ctx, k, holder, operation, time.Now(), ended); err != nil {
		return err
	}
	sig := catchSignals(ctx, k.stderr, operation)
	defer sig.stop()

	again := "Run the same command again"
	if operation == operationConfig {
		again = "To apply the licence settings, run " + applyLicenseCommand
	}
	if operation == operationKeys {
		again = "Run the command that continues at the step"
	}
	err := runHeld(sig, k, holder, operation, func(ctx context.Context) error { return change(ctx, sig.cleanup) })
	if errors.Is(err, ErrLeaseLost) {
		return fmt.Errorf("%w. Another run can change release %s now, so this one stopped. When that run ended: %s", err, k.release, again)
	}
	if errors.Is(err, ErrMaintenanceKept) {
		return err
	}
	if errors.Is(err, ErrInterrupted) {
		err = fmt.Errorf("%w. What this command changed before that stays. %s", err, again)
	}
	return errors.Join(err, freeLock(sig.cleanup, k, holder, operation))
}

// freeLock deletes the Lease of a run of operation that recorded its end in the
// journal.
func freeLock(ctx context.Context, k *kube, holder, operation string) error {
	if err := releaseLease(ctx, k, holder); err != nil {
		return lockKept{fmt.Errorf("%w. This run ended, but the maintenance lock stays: free it with %s", err, endDeadRun(operation))}
	}
	return nil
}

// lockedError refuses a change because of the valid Lease l, and names the
// command that ends what holds it: a run, or the state that an ended run left.
func lockedError(ctx context.Context, k *kube, l *maintenanceLease) error {
	j, err := readJournal(ctx, k)
	if err != nil {
		return fmt.Errorf("%w: %s; %w", ErrMaintenanceLocked, l.describe(), err)
	}
	lives := "so it still runs, or it ended a short time ago. Wait until it ends"
	if l.silent(time.Now()) {
		lives = "so it probably no longer runs"
	}
	next := fmt.Sprintf("The lock was renewed at %s; a run renews it every %s, %s. %s",
		l.renewed().Format(time.RFC3339), leaseHeartbeat, lives, deadRunHint(l.operation()))
	switch {
	case !j.ended() || j.Holder != l.Spec.HolderIdentity:
	case j.unfinished():
		next = fmt.Sprintf("That run ended, and its %s is %s: %s", j.Operation, j.State, j.nextStep(k))
	default:
		next = "That run ended: free the lock with " + endDeadRun(l.operation())
	}
	return fmt.Errorf("%w: %s. %s", ErrMaintenanceLocked, l.describe(), next)
}

// checkLeaseFree fails when a valid maintenance Lease exists. An operation
// that does not take the Lease calls it before its first change.
func checkLeaseFree(ctx context.Context, k *kube, now time.Time) error {
	current, err := readLease(ctx, k)
	if err != nil || current == nil || current.expired(now) {
		return err
	}
	return lockedError(ctx, k, current)
}

// checkReleaseFree fails when a valid Lease is held or the release has an
// unfinished upgrade, rollback, restore or maintenance window. The Lease of
// a held window or a failed upgrade expires, but the journal still says that
// the release is not in a state for other changes.
func checkReleaseFree(ctx context.Context, k *kube, now time.Time) error {
	if err := checkLeaseFree(ctx, k, now); err != nil {
		return err
	}
	j, err := readJournal(ctx, k)
	if err == nil && j != nil && j.State == journalRunning {
		return fmt.Errorf("%w: %s by %s did not record its end and no longer has the maintenance lock, so it probably no longer runs. %s", ErrUnfinishedJournal, j.Operation, j.Holder, deadRunHint(j.Operation))
	}
	if err != nil || !j.unfinished() {
		return err
	}
	return j.refusal(k)
}

// checkNoActiveRun fails when a run that has not ended holds a valid
// maintenance Lease. A Lease that an ended run keeps, such as an open
// maintenance window, does not count. It returns the Lease, or nil.
func checkNoActiveRun(ctx context.Context, k *kube, now time.Time) (*maintenanceLease, error) {
	current, err := readLease(ctx, k)
	if err != nil || current == nil || current.expired(now) {
		return nil, err
	}
	j, err := readJournal(ctx, k)
	if err != nil {
		return nil, err
	}
	if j.ended() && j.Holder == current.Spec.HolderIdentity {
		return current, nil
	}
	return nil, lockedError(ctx, k, current)
}

// checkHolder fails when holder no longer holds the maintenance Lease.
func checkHolder(ctx context.Context, k *kube, holder string) error {
	current, err := readLease(ctx, k)
	if err != nil {
		return err
	}
	if current == nil {
		return fmt.Errorf("%w: the Lease %s is gone", ErrLeaseLost, maintenanceName(k.release))
	}
	if current.Spec.HolderIdentity != holder {
		return fmt.Errorf("%w: %s", ErrLeaseLost, current.describe())
	}
	return nil
}

// runKey is the context key of the holder of the maintenance Lease that the
// context runs for.
type runKey struct{}

// holdsLease reports a context of a run that holds the maintenance Lease.
func holdsLease(ctx context.Context) bool { return ctx.Value(runKey{}) != nil }

// holdLease renews the Lease of holder every leaseHeartbeat until the
// returned stop function runs. When another holder takes the Lease, or no
// renewal succeeds for renewalLimit, it cancels the returned
// context, so the step that runs stops. stop returns that error.
func holdLease(ctx context.Context, k *kube, holder, operation string) (context.Context, func() error) {
	ctx, cancel := context.WithCancelCause(context.WithValue(ctx, runKey{}, holder))
	done := make(chan struct{})
	var lost error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(leaseHeartbeat)
		defer ticker.Stop()
		renewed := time.Now()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			_, err := acquireLease(ctx, k, holder, operation, time.Now(), "")
			if err == nil {
				renewed = time.Now()
				continue
			}
			if errors.Is(checkHolder(ctx, k, holder), ErrLeaseLost) || time.Since(renewed) > renewalLimit {
				lost = fmt.Errorf("%w: %w", ErrLeaseLost, err)
				cancel(lost)
				return
			}
			_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: renew the maintenance lock: %v; retrying\n", err)
		}
	}()
	return ctx, func() error {
		close(done)
		wg.Wait()
		cancel(nil)
		return lost
	}
}
