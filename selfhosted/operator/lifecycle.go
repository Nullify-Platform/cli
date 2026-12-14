package operator

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/mod/semver"
)

// releaseOptions are the install and upgrade inputs.
type releaseOptions struct {
	chart         chartSource
	values        []string
	set           []string
	timeout       string
	testTimeout   string
	skipPreflight bool
	backupDir     string

	allowDowngrade bool
	dryRun         bool

	license *installLicenseFile
}

func (o releaseOptions) helmValues() []string {
	var args []string
	for _, file := range o.values {
		args = append(args, "--values", file)
	}
	for _, value := range o.set {
		args = append(args, "--set", value)
	}
	return args
}

// install installs a new release from the chart. Without -f files it asks
// the wizard questions and writes the values file first; with
// --create-secrets it also creates the Secrets that file names.
func install(ctx context.Context, k *kube, p *prompter, o releaseOptions, a *answers) error {
	installed, err := k.releaseInstalled(ctx)
	if err != nil {
		return err
	}
	if installed {
		return fmt.Errorf("%w: %s in namespace %s", ErrReleaseExists, k.release, k.namespace)
	}
	if a.createSecrets && len(o.values) > 0 {
		return fmt.Errorf("%w: --create-secrets works only with the wizard (no -f); with your own values files, create the Secrets they name first (README, Secrets)", ErrInvalidOption)
	}
	retryHint := ""
	if len(o.values) == 0 {
		retryHint = wizardRetryHint(a.output)
		if _, err := k.kubectl(ctx, "get", "crd", "certificates.cert-manager.io", "-o", "name"); err == nil {
			a.certManager = true
		}
		if err := a.collect(p); err != nil {
			return err
		}
		if err := a.writeValues(); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: wrote %s\n", a.output)
		o.values = []string{a.output}
	}
	if o.license != nil {
		cleanup, err := prepareInstallLicense(k, &o)
		if err != nil {
			return fmt.Errorf("%w%s", err, retryHint)
		}
		defer cleanup()
	}
	values, err := plannedRelease(ctx, k, o, false)
	if err != nil {
		return fmt.Errorf("%w%s", err, retryHint)
	}
	if err := ensureNamespace(ctx, k); err != nil {
		return fmt.Errorf("%w%s", err, retryHint)
	}
	if a.createSecrets {
		if err := createSecrets(ctx, k, a); err != nil {
			return fmt.Errorf("%w%s", err, retryHint)
		}
	}
	if o.license != nil {
		if err := writeInstallLicense(ctx, k, o.license); err != nil {
			return fmt.Errorf("%w%s", err, retryHint)
		}
	}
	if err := initSecrets(ctx, k, values); err != nil {
		return fmt.Errorf("%w%s", err, retryHint)
	}
	if !o.skipPreflight {
		r := &report{out: k.stdout}
		preflight(ctx, k, values, r)
		if err := r.result(); err != nil {
			return fmt.Errorf("preflight: %w (resolve the failed checks before retrying)%s", err, retryHint)
		}
	}

	args := append([]string{"upgrade", "--install", k.release, o.chart.ref}, o.chart.versionArgs()...)
	args = append(args, chartDescriptionArgs(o.chart)...)
	args = append(append(args, o.helmValues()...), "--wait", "--wait-for-jobs", "--timeout", o.timeout)
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: installing release %s from %s\n", k.release, o.chart.ref)
	if err := k.helmStream(ctx, args...); err != nil {
		return fmt.Errorf("install release %s: %w (nullify selfhosted status shows what is not ready)", k.release, err)
	}
	if err := status(ctx, k); err != nil {
		return err
	}
	if err := runHelmTest(ctx, k, o.testTimeout); err != nil {
		return fmt.Errorf("%w: helm test: %w (nullify selfhosted health shows what is wrong)", ErrChecksFailed, err)
	}
	if o.license != nil {
		if err := verifyInstallLicense(ctx, k, o.license); err != nil {
			return fmt.Errorf("release %s is installed, but %w (nullify selfhosted doctor shows the licence check)", k.release, err)
		}
	}
	return nil
}

// wizardRetryHint tells what to do when the install stops after the wizard
// wrote the values file: the same command refuses to overwrite that file, and
// --create-secrets does not work with -f.
func wizardRetryHint(output string) string {
	return fmt.Sprintf(". The wizard wrote %s: to ask again, run the same command with --force (Secrets that exist are kept); "+
		"to keep the file, edit it, create the Secrets it names and run nullify selfhosted install -f %s", output, output)
}

// upgradeArgs are the arguments of helm upgrade. Without values files the
// release keeps its values on the defaults of the new chart, and --set changes
// them.
func (o releaseOptions) upgradeArgs(release string) []string {
	args := append([]string{"upgrade", release, o.chart.ref}, o.chart.versionArgs()...)
	if len(o.values) == 0 {
		args = append(args, "--reset-then-reuse-values")
	}
	return append(args, o.helmValues()...)
}

// plannedRelease returns the values and facts of the install or upgrade that
// helm would run. A values error stops it before it changes the cluster.
func plannedRelease(ctx context.Context, k *kube, o releaseOptions, installed bool) (*chartValues, error) {
	args := o.upgradeArgs(k.release)
	if !installed {
		args = append(append([]string{"install", k.release, o.chart.ref}, o.chart.versionArgs()...), o.helmValues()...)
	}
	plan, err := dryRun(ctx, k, args...)
	if err != nil {
		return nil, err
	}
	return plan.values(k.release)
}

// createSecrets creates each Secret and ConfigMap the values name that does
// not exist yet. An existing one is kept as it is.
func createSecrets(ctx context.Context, k *kube, a *answers) error {
	for _, spec := range a.secrets() {
		kind := "secret"
		if spec.configMap {
			kind = "configmap"
		}
		out, err := k.kubectlIn(ctx, "get", kind, spec.name, "--ignore-not-found", "--output=name")
		if err != nil {
			return fmt.Errorf("read %s %s: %w", kind, spec.name, err)
		}
		if strings.TrimSpace(string(out)) != "" {
			_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: %s %s exists; kept as it is\n", kind, spec.name)
			continue
		}
		data, err := a.secretData(spec)
		if err != nil {
			return err
		}
		manifest, err := json.Marshal(secretManifest(spec, data, k.release))
		if err != nil {
			return fmt.Errorf("encode %s %s: %w", kind, spec.name, err)
		}
		if err := k.apply(ctx, manifest); err != nil {
			return fmt.Errorf("create %s %s: %w", kind, spec.name, err)
		}
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: created %s %s\n", kind, spec.name)
	}
	return nil
}

func secretManifest(spec secretSpec, data map[string]string, release string) map[string]any {
	metadata := map[string]any{"name": spec.name, "labels": secretLabels(release)}
	if spec.configMap {
		return map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "metadata": metadata, "data": data}
	}
	secretType := "Opaque"
	if spec.tls {
		secretType = "kubernetes.io/tls"
	}
	return map[string]any{"apiVersion": "v1", "kind": "Secret", "metadata": metadata, "type": secretType, "stringData": data}
}

// ensureNamespace creates the release namespace with the restricted Pod
// Security level, or adds the labels to an existing namespace.
func ensureNamespace(ctx context.Context, k *kube) error {
	manifest, err := json.Marshal(map[string]any{
		"apiVersion": "v1",
		"kind":       "Namespace",
		"metadata": map[string]any{
			"name": k.namespace,
			"labels": map[string]string{
				"pod-security.kubernetes.io/enforce": "restricted",
				"pod-security.kubernetes.io/warn":    "restricted",
			},
		},
	})
	if err != nil {
		return fmt.Errorf("encode namespace: %w", err)
	}
	if err := k.apply(ctx, manifest); err != nil {
		return fmt.Errorf("create namespace %s: %w", k.namespace, err)
	}
	return nil
}

// upgrade upgrades the installed release, after secrets init, the preflight
// and an optional backup. secrets init also marks the Secrets that older
// charts rendered as kept, so helm does not delete them.
func upgrade(ctx context.Context, k *kube, o releaseOptions, b backupOptions) error {
	installed, err := k.releaseInstalled(ctx)
	if err != nil {
		return err
	}
	if !installed {
		return fmt.Errorf("%w: %s in namespace %s; use nullify selfhosted install", ErrReleaseMissing, k.release, k.namespace)
	}
	o.chart, err = resolveInstalledChart(ctx, k, o.chart.ref, o.chart.version)
	if err != nil {
		return err
	}
	if o.backupDir != "" {
		b.output = o.backupDir
		b.chart = o.chart
		current, err := installedRelease(ctx, k)
		if err != nil {
			return err
		}
		if err := checkBackupMode(current, b, "--backup-skip-databases"); err != nil {
			return fmt.Errorf("backup before upgrade: %w", err)
		}
	}
	values, err := plannedRelease(ctx, k, o, true)
	if err != nil {
		return err
	}
	if err := refuseDowngrade(ctx, k, values.chartVersion, o.allowDowngrade); err != nil {
		return err
	}
	if o.backupDir != "" {
		if err := checkBackupTarget(ctx, b); err != nil {
			return fmt.Errorf("backup before upgrade (--backup-dir %s, --backup-recipient): %w", o.backupDir, err)
		}
	}
	if o.dryRun {
		return upgradePlan(ctx, k, o, values)
	}
	if err := initSecrets(ctx, k, values); err != nil {
		return err
	}
	if !o.skipPreflight {
		r := &report{out: k.stdout}
		preflight(ctx, k, values, r)
		if err := r.result(); err != nil {
			return fmt.Errorf("preflight: %w (resolve the failed checks before retrying)", err)
		}
	}
	if o.backupDir != "" {
		if err := backup(ctx, k, b); err != nil {
			return fmt.Errorf("backup before upgrade: %w", err)
		}
	}

	args := append(o.upgradeArgs(k.release), chartDescriptionArgs(o.chart)...)
	args = append(args, "--wait", "--wait-for-jobs", "--timeout", o.timeout)
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: upgrading release %s from %s\n", k.release, o.chart.ref)
	if err := k.helmStream(ctx, args...); err != nil {
		_ = k.helmStream(ctx, "history", k.release, "--max", "5")
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: the upgrade did not finish. %s\n", releaseFix("failed", k))
		return fmt.Errorf("upgrade release %s: %w", k.release, err)
	}
	return status(ctx, k)
}

// upgradePlan prints what nullify selfhosted upgrade would do and changes nothing:
// the chart versions, the render of the chart (a client-side helm dry run
// that the caller already did), the changes of secrets init and the
// preflight verdict. It fails when secrets init or the preflight would stop
// the upgrade. The preflight reads the Secrets as they are now, before
// secrets init.
func upgradePlan(ctx context.Context, k *kube, o releaseOptions, values *chartValues) error {
	installed, err := readReleaseMetadata(ctx, k)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(k.stdout, "dry run: release %s would upgrade from chart %s to chart %s (%s); the chart renders\n",
		k.release, firstNonEmpty(installed.Version, "unknown"), firstNonEmpty(values.chartVersion, "unknown"), o.chart.ref)

	created, secretsErr := printSecretsPlan(ctx, k, values)
	if o.skipPreflight {
		_, _ = fmt.Fprintln(k.stdout, "dry run: the preflight was skipped (--skip-preflight)")
		if secretsErr != nil {
			_, _ = fmt.Fprintln(k.stdout, "dry run: secrets init refuses this upgrade; nothing changed")
		}
		return secretsErr
	}

	r := &report{out: k.stdout}
	preflight(ctx, k, values, r)
	preflightErr := r.result()
	if preflightErr != nil && created > 0 {
		_, _ = fmt.Fprintln(k.stdout, "dry run: the preflight read the Secrets before secrets init; a failed check of a Secret that secrets init would create can pass in the upgrade")
	}
	if preflightErr != nil {
		preflightErr = fmt.Errorf("preflight: %w (resolve the failed checks before retrying)", preflightErr)
	}
	if err := errors.Join(secretsErr, preflightErr); err != nil {
		_, _ = fmt.Fprintln(k.stdout, "dry run: the upgrade would stop here; nothing changed")
		return err
	}
	_, _ = fmt.Fprintln(k.stdout, "dry run: secrets init and the preflight pass; nothing changed. Run the same command without --dry-run to upgrade")
	return nil
}

// printSecretsPlan prints the changes that secrets init would make before the
// upgrade. It returns the number of Secrets that secrets init would create,
// and the error that would stop the upgrade.
func printSecretsPlan(ctx context.Context, k *kube, values *chartValues) (int, error) {
	changes, incomplete, err := planSecretsInit(ctx, k, values)
	if errors.Is(err, ErrSecretIncomplete) {
		_, _ = fmt.Fprintf(k.stdout, "dry run: secrets init refuses: %v\n", err)
		return 0, err
	}
	if err != nil {
		_, _ = fmt.Fprintf(k.stdout, "dry run: could not read the Secrets of the release: %v\n", err)
		return 0, fmt.Errorf("secrets init: %w", err)
	}

	created := 0
	for _, change := range changes {
		switch {
		case !change.found:
			created++
			_, _ = fmt.Fprintf(k.stdout, "dry run: secrets init would create Secret %s with %d generated keys\n", change.plan.name, len(change.added))
		case len(change.added) > 0:
			_, _ = fmt.Fprintf(k.stdout, "dry run: secrets init would add keys %s to Secret %s\n", strings.Join(sortedKeys(change.added), ", "), change.plan.name)
		case change.patch:
			_, _ = fmt.Fprintf(k.stdout, "dry run: secrets init would update the keep annotation and release labels on Secret %s\n", change.plan.name)
		}
	}
	for _, problem := range incomplete {
		_, _ = fmt.Fprintf(k.stdout, "dry run: secrets init refuses: %s\n", problem)
	}
	if len(incomplete) > 0 {
		return created, fmt.Errorf("%w: %s", ErrSecretIncomplete, strings.Join(incomplete, "; "))
	}
	return created, printReadonlyURLPlan(ctx, k, values, changes)
}

// printReadonlyURLPlan prints the write of the read-only URL Secret that
// secrets init makes after the other Secrets, and returns the error that
// would stop it. A password that secrets init generates first counts as set.
func printReadonlyURLPlan(ctx context.Context, k *kube, values *chartValues, changes []secretChange) error {
	change, err := planReadonlyURL(ctx, k, values)
	if errors.Is(err, ErrSecretIncomplete) && generatesReadonlyPassword(values.facts.ReadonlyPostgres, changes) {
		_, _ = fmt.Fprintf(k.stdout, "dry run: secrets init would write Secret %s with the read-only database URL after it generates the password\n", name(k.release, "postgres-readonly"))
		return nil
	}
	if errors.Is(err, ErrSecretIncomplete) {
		_, _ = fmt.Fprintf(k.stdout, "dry run: secrets init refuses: %v\n", err)
		return err
	}
	if err != nil {
		_, _ = fmt.Fprintf(k.stdout, "dry run: could not read the read-only database Secrets: %v\n", err)
		return fmt.Errorf("secrets init: %w", err)
	}

	switch {
	case change.write && !change.found:
		_, _ = fmt.Fprintf(k.stdout, "dry run: secrets init would create Secret %s with the read-only database URL\n", change.name)
	case change.write:
		_, _ = fmt.Fprintf(k.stdout, "dry run: secrets init would replace the read-only database URL in Secret %s\n", change.name)
	}
	return nil
}

func generatesReadonlyPassword(fact readonlyPostgresFact, changes []secretChange) bool {
	for _, change := range changes {
		if _, ok := change.added[fact.PasswordKey]; ok && change.plan.name == fact.Secret {
			return true
		}
	}
	return false
}

// refuseDowngrade stops an upgrade to a chart older than the installed one.
// Migrations are forward only: older code on a newer schema can fail in ways
// that no health check shows.
func refuseDowngrade(ctx context.Context, k *kube, target string, allow bool) error {
	if allow || !semver.IsValid("v"+target) {
		return nil
	}
	installed, err := readReleaseMetadata(ctx, k)
	if err != nil {
		return err
	}
	if semver.IsValid("v"+installed.Version) && semver.Compare("v"+target, "v"+installed.Version) < 0 {
		return fmt.Errorf("%w: chart %s is older than %s installed for %s. %s", ErrDowngrade, target, installed.Version, recoveryTarget(k), migrationWarning)
	}
	return nil
}

type uninstallOptions struct {
	chart           chartSource
	purge           bool
	deleteNamespace bool
	jobsNamespace   string
	yes             bool
}

// uninstall removes the release. With purge it also deletes what the chart
// keeps on uninstall: the pipeline worker Deployments of each build, generated
// Secrets, PVCs and the Job and recipe sandbox namespaces. The values of an installed release name the Job namespace; for a
// release that is gone, jobsNamespace does.
func uninstall(ctx context.Context, k *kube, in io.Reader, o uninstallOptions) error {
	installed, err := k.releaseInstalled(ctx)
	if err != nil {
		return err
	}
	if !installed && !o.purge {
		return fmt.Errorf("%w: %s in namespace %s", ErrReleaseMissing, k.release, k.namespace)
	}
	jobsNamespace := cmp.Or(o.jobsNamespace, "of its Jobs")
	if installed {
		values, _, err := installedValues(ctx, k)
		if err != nil {
			return err
		}
		jobsNamespace = values.jobsNamespace(k.namespace)
	}
	if o.purge && !o.yes {
		_, _ = fmt.Fprintf(k.stdout, "Purge deletes the generated Secrets (wrapping and encryption keys), the database, object store and "+
			"vulnerability data volumes and the namespaces %s and %s-recipe-sandbox. Data encrypted under the deleted keys cannot be "+
			"read again. Type the release name (%s) to continue: ", jobsNamespace, k.namespace, k.release)
		if err := confirm(in, k.release); err != nil {
			return err
		}
	}

	if !o.purge {
		if err := k.helmStream(ctx, "uninstall", k.release, "--wait", "--timeout", "30m"); err != nil {
			return fmt.Errorf("uninstall release %s: %w", k.release, err)
		}
		_, _ = fmt.Fprintf(k.stdout, "release %s removed; the generated Secrets, PVCs and the Job namespace are kept (--purge deletes them)\n", k.release)
		return nil
	}

	if _, err := k.kubectlIn(ctx, "delete", "deployment", "--selector", ownedSelector(k.release)+",app.kubernetes.io/component=pipelineworker",
		"--ignore-not-found", "--wait=true", "--timeout=10m"); err != nil {
		return fmt.Errorf("delete the kept pipeline worker Deployments of release %s: %w", k.release, err)
	}
	dir, cleanup, err := chartScripts(ctx, k, o.chart)
	if err != nil {
		return err
	}
	defer cleanup()
	args := []string{k.release, k.namespace, "--yes-delete-all-data"}
	if o.jobsNamespace != "" {
		args = append(args, o.jobsNamespace)
	}
	if err := runChartScript(ctx, k, dir, "uninstall-purge.sh", args...); err != nil {
		return fmt.Errorf("purge release %s: %w", k.release, err)
	}
	if o.deleteNamespace {
		step := []string{"delete", "namespace", k.namespace, "--ignore-not-found", "--wait=true"}
		if err := stream(ctx, nil, k.stdout, k.stderr, label("kubectl", step), "kubectl", k.kubectlArgs(step)...); err != nil {
			return fmt.Errorf("delete namespace %s: %w", k.namespace, err)
		}
	}
	return nil
}

// confirm reads one line and accepts only the expected word.
func confirm(in io.Reader, want string) error {
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("read confirmation: %w", err)
	}
	if strings.TrimSpace(line) != want {
		return ErrNotConfirmed
	}
	return nil
}
