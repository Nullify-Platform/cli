package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/user"
	"strings"
	"time"
)

// leaseDuration is how long a maintenance Lease stays valid after its last
// renewal. A crashed CLI blocks other operators for at most this long, unless
// an operator runs maintenance unlock --force.
const leaseDuration = 2 * time.Hour

// leaseRenewAfter is the age of the last renewal after which a journal write
// renews the Lease.
const leaseRenewAfter = 15 * time.Minute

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

// describe names the holder, the operation and the renewal of the Lease.
func (l *maintenanceLease) describe() string {
	return fmt.Sprintf("%s holds it for %s since %s", firstNonEmpty(l.Spec.HolderIdentity, "an unknown holder"),
		firstNonEmpty(l.Metadata.Annotations[operationAnnotation], "an operation"), firstNonEmpty(l.Spec.AcquireTime, "an unknown time"))
}

// holderIdentity names this operator as user@host. The same operator on the
// same machine gets the Lease back after a crash.
func holderIdentity() string {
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
// it when holder has it, or takes over a Lease that expired. It returns
// ErrMaintenanceLocked when another holder has a valid Lease, or when another
// operator changes the Lease at the same time.
func acquireLease(ctx context.Context, k *kube, holder, operation string, now time.Time) (*maintenanceLease, error) {
	current, err := readLease(ctx, k)
	if err != nil {
		return nil, err
	}

	l := &maintenanceLease{APIVersion: "coordination.k8s.io/v1", Kind: "Lease"}
	l.Metadata.Name = maintenanceName(k.release)
	l.Metadata.Labels = secretLabels(k.release)
	l.Metadata.Annotations = map[string]string{operationAnnotation: operation}
	l.Spec.HolderIdentity = holder
	l.Spec.LeaseDurationSeconds = int(leaseDuration.Seconds())
	l.Spec.AcquireTime = now.UTC().Format(leaseTimeFormat)
	l.Spec.RenewTime = l.Spec.AcquireTime

	if current == nil {
		if err := writeLease(ctx, k, "create", l); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrMaintenanceLocked, err)
		}
		return l, nil
	}

	switch {
	case current.Spec.HolderIdentity == holder:
		l.Spec.AcquireTime = firstNonEmpty(current.Spec.AcquireTime, l.Spec.AcquireTime)
	case current.expired(now):
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: the maintenance lock of %s expired (%s); taking it over\n", k.release, current.describe())
	default:
		return nil, fmt.Errorf("%w: %s. nullify selfhosted maintenance status shows its journal; when that operator is gone, nullify selfhosted maintenance unlock --force removes the lock",
			ErrMaintenanceLocked, current.describe())
	}
	l.Metadata.ResourceVersion = current.Metadata.ResourceVersion
	if err := writeLease(ctx, k, "replace", l); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMaintenanceLocked, err)
	}
	return l, nil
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

// releaseLease deletes the maintenance Lease when holder has it.
func releaseLease(ctx context.Context, k *kube, holder string) error {
	current, err := readLease(ctx, k)
	if err != nil || current == nil {
		return err
	}
	if current.Spec.HolderIdentity != holder {
		return fmt.Errorf("%w: %s", ErrMaintenanceLocked, current.describe())
	}
	return deleteLease(ctx, k)
}

func deleteLease(ctx context.Context, k *kube) error {
	if _, err := k.kubectlIn(ctx, "delete", "lease", maintenanceName(k.release), "--ignore-not-found"); err != nil {
		return fmt.Errorf("delete Lease %s: %w", maintenanceName(k.release), err)
	}
	return nil
}

// checkLeaseFree fails when another holder has a valid maintenance Lease. An
// operation that does not take the Lease calls it before its first change.
func checkLeaseFree(ctx context.Context, k *kube, holder string, now time.Time) error {
	current, err := readLease(ctx, k)
	if err != nil || current == nil || current.Spec.HolderIdentity == holder || current.expired(now) {
		return err
	}
	return fmt.Errorf("%w: %s", ErrMaintenanceLocked, strings.TrimSpace(current.describe()))
}
