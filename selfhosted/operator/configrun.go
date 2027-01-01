package operator

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"
)

// configRun applies one configuration change while it holds the maintenance
// Lease, so that no upgrade, restore or other change starts at the same time.
type configRun struct {
	s       *settings
	cmd     *cobra.Command
	k       *kube
	o       *configChangeOptions
	options releaseOptions
	result  ConfigChange
	// seen is the helm revision from before the command read the values.
	seen     int
	manifest []byte
	// values are the new values of the release.
	values       []byte
	postgres     *postgresChange
	valuesChange bool
	// again is true for the values of a revision that helm did not complete.
	again bool

	// last is the helm state before the change.
	last      helmState
	proof     revisionProof
	snapshots []secretSnapshot
	// started is true after the first change to the cluster.
	started bool
	// kept is true when a failed change stays in the release.
	kept bool
}

// hold takes the Lease, applies the change, and undoes it when it fails.
func (r *configRun) hold(ctx context.Context) error {
	k := r.k
	if r.valuesChange && !r.s.g.yes && noTerminal(r.cmd.InOrStdin()) {
		return fmt.Errorf("%w: without a terminal, pass --yes with --apply; nothing changed", ErrNotConfirmed)
	}
	if err := refuseUnfinished(ctx, k); err != nil {
		return err
	}
	holder := newHolder()
	if _, err := acquireLease(ctx, k, holder, operationConfig, time.Now(), ""); err != nil {
		return err
	}
	sig := catchSignals(ctx, k.stderr, operationConfig)
	defer sig.stop()

	err := runHeld(sig, k, holder, operationConfig, r.apply)
	switch {
	case errors.Is(err, ErrLeaseLost):
		return r.lost(err)
	case err != nil && !r.started:
		if errors.Is(err, ErrInterrupted) {
			err = errors.Join(errStoppedEarly, err)
		}
		err = fmt.Errorf("%w. Nothing changed", err)
	case err != nil && !r.kept && !needsAction(err):
		undoCtx := sig.run
		if undoCtx.Err() != nil {
			undoCtx = sig.cleanup
		}
		undoCtx, stopLease := holdLease(undoCtx, k, holder, operationConfig)
		undone := r.undo(undoCtx, err)
		if lost := stopLease(); errors.Is(lost, ErrLeaseLost) {
			return r.lost(errors.Join(err, lost))
		}
		err = errors.Join(undone, interruption(undoCtx))
	}
	return errors.Join(err, freeLock(sig.cleanup, k, holder, operationConfig))
}

// lost explains a run that another one took the Lease from. It names no
// command that completes the rollback, because the other run can work on it.
func (r *configRun) lost(err error) error {
	return fmt.Errorf("%w. Another run can change release %s now, so this one stopped, and did not complete a rollback. When that run ended, run nullify selfhosted health, then the same command again", err, r.k.release)
}

// restartHint is the command with which the Deployments read changed Secrets.
func (r *configRun) restartHint() string {
	return r.k.kubectlHint("rollout restart deployment --selector " + releaseSelector(r.k.release))
}

func (r *configRun) apply(ctx context.Context) error {
	k, out := r.k, r.cmd.OutOrStdout()
	last, _, err := readHelmState(ctx, k)
	if err != nil {
		return err
	}
	r.last = last
	if last.Version != r.seen {
		return fmt.Errorf("%w: release %s went from revision %d to %d while this command read it. Run the same command again", ErrReleaseChanged, k.release, r.seen, last.Version)
	}
	if r.valuesChange {
		r.proof = proveRevision(ctx, k, last, r.manifest)
	}
	if err := interruption(ctx); err != nil {
		return err
	}
	r.started = true
	if r.snapshots, err = writeSecretKeys(ctx, k, r.o.secrets, map[string]string{unreadKeysAnnotation: "true"}); err != nil {
		return err
	}
	if !r.valuesChange {
		if err := restartForKeys(ctx, k, out, r.options.timeout, r.o.newKeys()); err != nil {
			return err
		}
		r.kept = true
		if err := recordReleaseValues(context.WithoutCancel(ctx), k); err != nil {
			return err
		}
		setData(out, r.result)
		_, _ = fmt.Fprintf(out, "Release %s reads the new keys.\n", k.release)
		return nil
	}

	upgrade := upgradeOptions{release: r.options, apply: true, postgresChange: r.postgres, allowRemovedValues: true, noBackup: true, noMaintenance: true, noteless: true, yes: r.s.g.yes, testTimeout: r.o.testTimeout, cliVersion: r.s.opts.CLIVersion}
	runErr := runUpgrade(ctx, k, r.cmd.InOrStdin(), upgrade, nil)
	if runErr != nil && !needsAction(runErr) {
		if errors.Is(runErr, ErrNotConfirmed) || errors.Is(context.Cause(ctx), ErrLeaseLost) {
			return runErr
		}
		var stateErr error
		if r.kept, stateErr = r.postgres.keptSettings(context.WithoutCancel(ctx), k, last.Version); !r.kept {
			return runErr
		}
		runErr = r.postgres.keptError(k, last.Version, runErr, stateErr)
		if stateErr != nil && len(r.snapshots) > 0 {
			return fmt.Errorf("%w. The new Secret keys stay too. To make the application read them, run %s", runErr, r.restartHint())
		}
		if stateErr != nil {
			return runErr
		}
	}
	return r.record(ctx, runErr)
}

// record stores the values that the release has now, and restarts the
// Deployments that read a changed Secret. runErr is the error of a change that
// stays in the release.
func (r *configRun) record(runCtx context.Context, runErr error) error {
	k, out, ctx := r.k, r.cmd.OutOrStdout(), context.WithoutCancel(runCtx)
	r.kept = true
	state, err := readSetupState(ctx, k)
	if err != nil {
		return errors.Join(runErr, err)
	}
	if state == nil {
		state = &setupState{OwnValues: true, Context: k.context}
		if state.ClusterID, err = clusterID(ctx, k); err != nil {
			return errors.Join(runErr, err)
		}
	}
	if len(state.values) > 0 {
		state.previous = state.values
	}
	state.values = r.values
	if err := state.save(ctx, k); err != nil {
		return errors.Join(runErr, fmt.Errorf("release %s has the new values, but %w. Run the same command again to record them", k.release, err))
	}
	r.result.Revision, _ = currentRevision(ctx, k)
	if newKeys := r.o.newKeys(); len(newKeys) > 0 {
		if err := restartForKeys(runCtx, k, out, r.options.timeout, newKeys); err != nil {
			return errors.Join(runErr, fmt.Errorf("release %s has the new values and the new Secret keys, but the restart of its Deployments did not finish: %w. Run the same command again, or %s", k.release, err, r.restartHint()))
		}
	}
	setData(out, r.result)
	_, _ = fmt.Fprintf(out, "Release %s has the new values (revision %d).\n", k.release, r.result.Revision)
	return runErr
}

// undo gives the release its earlier keys and values after the failure
// runErr. It waits the full timeout only for a revision whose workloads were
// ready before the change: another one can never become ready.
func (r *configRun) undo(ctx context.Context, runErr error) error {
	k, out, last := r.k, r.cmd.OutOrStdout(), r.last
	restored, restoreErr := restoreSecretKeys(context.WithoutCancel(ctx), k, r.snapshots)
	if !r.valuesChange {
		if len(r.snapshots) == 0 {
			return errors.Join(runErr, restoreErr)
		}
		return errors.Join(fmt.Errorf("%w.%s", runErr, restored), restoreErr, restartForKeys(ctx, k, out, cleanupTimeout(r.options.timeout), existingSecrets(r.snapshots)))
	}
	if r.again {
		return fmt.Errorf("%w. Release %s keeps these values: the CLI does not roll back to revision %d, which helm did not complete. Fix the cause and run the same command again", runErr, k.release, last.Version)
	}
	if r.postgres.stopped() && r.proof.unproven == "" {
		r.proof.unproven = "PostgreSQL had no ready Pod with its settings"
	}
	timeout := r.options.timeout
	if r.proof.unproven != "" {
		timeout = cleanupTimeout(timeout)
	}
	var err, reapplyErr error
	r.result.RolledBack, err = rollbackConfig(ctx, k, last.Version, timeout)
	if r.result.RolledBack && err == nil {
		reapplyErr = r.s.reapplyLicenseValues(ctx, r.cmd, k)
	}
	setData(out, r.result)
	switch {
	case errors.Is(runErr, ErrNotConfirmed):
		return errors.Join(runErr, restoreErr)
	case err != nil:
		return errors.Join(runErr, fmt.Errorf("the rollback to revision %d also failed: %w. %s", last.Version, err, wayBack(k, last, r.proof, restoreErr)), restoreErr)
	case r.result.RolledBack:
		return errors.Join(fmt.Errorf("%w: %w. Release %s runs revision %d with the earlier values again; the stored values did not change.%s Fix the cause and run the same command again",
			ErrRolledBack, runErr, k.release, last.Version, restored), restoreErr, reapplyErr)
	}
	return errors.Join(runErr, restoreErr)
}
