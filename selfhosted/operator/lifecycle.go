package operator

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"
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
	// licenseValues is the values file with the settings that the licence of
	// the installed release decides (addLicenseValues). helm reads it after
	// values, and an upgrade without values files still reuses the values of
	// the release.
	licenseValues string
	// replaceInstallation is --replace-installation of install: the
	// installation whose data a new install may take with new install keys.
	replaceInstallation string
	// managedPullValues and writePullSecrets turn on the pull credentials of the
	// Nullify registry and write their Secret. They are nil without a licence
	// that can get a registry login.
	managedPullValues func(values *chartValues, files map[string]any) (map[string]any, error)
	writePullSecrets  func(context.Context, *kube, *chartValues) error
}

func (o releaseOptions) helmValues() []string {
	var args []string
	for _, file := range o.values {
		args = append(args, "--values", file)
	}
	if o.licenseValues != "" {
		args = append(args, "--values", o.licenseValues)
	}
	for _, value := range o.set {
		args = append(args, "--set", value)
	}
	return args
}

// InstallPlan is the data of nullify selfhosted install without --apply.
// Installed is always false: install refuses a release that exists. The
// fields release, namespace, chartVersion and licenseId identify the
// planned release.
type InstallPlan struct {
	Apply           bool     `json:"apply"`
	Installed       bool     `json:"installed"`
	Release         string   `json:"release"`
	Namespace       string   `json:"namespace"`
	Chart           string   `json:"chart"`
	ChartVersion    string   `json:"chartVersion,omitempty"`
	LicenseID       string   `json:"licenseId,omitempty"`
	ValuesFile      string   `json:"valuesFile,omitempty"`
	CreateNamespace bool     `json:"createNamespace"`
	Secrets         []string `json:"secrets"`
	Preflight       string   `json:"preflight"`
}

// installRun is one run of install: the inputs and the values of the
// planned release.
type installRun struct {
	k      *kube
	o      releaseOptions
	a      *answers
	values *chartValues
	// retryHint tells what to do with the values file that the wizard wrote.
	retryHint string
	cleanup   func()
}

// prepareInstall checks that the release does not exist, asks the wizard
// questions when there are no -f files and renders the chart with the
// values. With apply it writes the values file of the wizard; without apply
// it writes the values to a private temporary file. It changes nothing in
// the cluster.
func prepareInstall(ctx context.Context, k *kube, p *prompter, o releaseOptions, a *answers, apply bool) (*installRun, error) {
	record, err := k.installRecord(ctx)
	if err != nil {
		return nil, err
	}
	if record == recordFacts {
		if err := refuseGitOpsChange(ctx, k); err != nil {
			return nil, err
		}
	}
	if record != recordNone {
		return nil, fmt.Errorf("%w: %s in namespace %s", ErrReleaseExists, k.release, k.namespace)
	}
	if a.createSecrets && len(o.values) > 0 {
		return nil, fmt.Errorf("%w: --create-secrets works only with the wizard (no -f); with your own values files, create the Secrets they name first (README, Secrets)", ErrInvalidOption)
	}

	if o.license != nil {
		if err := k.refuseDownloadLicense(o.license.claims); err != nil {
			return nil, err
		}
	}

	run := &installRun{k: k, o: o, a: a, cleanup: func() {}}
	if len(o.values) == 0 {
		if err := run.wizard(ctx, p, apply); err != nil {
			run.cleanup()
			return nil, err
		}
	}
	if o.license != nil {
		removeLicenseValues, err := prepareInstallLicense(k, &run.o)
		if err != nil {
			run.cleanup()
			return nil, fmt.Errorf("%w%s", err, run.retryHint)
		}
		removeValues := run.cleanup
		run.cleanup = func() { removeLicenseValues(); removeValues() }
	}
	if run.values, err = plannedRelease(ctx, k, run.o, false); err != nil {
		run.cleanup()
		return nil, fmt.Errorf("%w%s", err, run.retryHint)
	}
	if o.license != nil {
		if err := errors.Join(refusedSources(o.license.claims.SCMProviders(), run.values)...); err != nil {
			run.cleanup()
			return nil, fmt.Errorf("%w%s", err, run.retryHint)
		}
	}
	if err := run.managedPull(ctx); err != nil {
		run.cleanup()
		return nil, fmt.Errorf("%w%s", err, run.retryHint)
	}
	if err := checkReleaseFree(ctx, k, time.Now()); err != nil {
		run.cleanup()
		return nil, err
	}
	return run, nil
}

// wizard asks the install questions and writes the values file. Without
// apply the values file goes to a private temporary folder, and the file
// that --values-output names must not exist unless --force is set.
func (r *installRun) wizard(ctx context.Context, p *prompter, apply bool) error {
	if !r.a.force {
		if _, err := os.Stat(r.a.output); err == nil {
			return fmt.Errorf("%w: %s (--force overwrites it)", ErrOutputExists, r.a.output)
		}
	}
	_, err := r.k.kubectl(ctx, "get", "crd", "certificates.cert-manager.io", "-o", "name")
	r.a.certManager, r.a.certManagerChecked = err == nil, true
	r.a.detectSandboxNetwork(ctx, r.k, r.k.stderr)
	if err := r.a.collect(p); err != nil {
		return err
	}
	if r.a.usesInternalPostgres() {
		r.a.sizePostgres(ctx, r.k)
	}
	if apply {
		r.retryHint = wizardRetryHint(r.a.output)
		if err := r.a.writeValues(); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(r.k.stderr, "nullify selfhosted: wrote %s\n", r.a.output)
		r.o.values = []string{r.a.output}
		return nil
	}

	dir, err := os.MkdirTemp("", "nullify-install-values-")
	if err != nil {
		return fmt.Errorf("create the preview values file: %w", err)
	}
	r.cleanup = func() { _ = os.RemoveAll(dir) }
	preview := *r.a
	preview.output, preview.force = filepath.Join(dir, "values.yaml"), true
	if err := preview.writeValues(); err != nil {
		return err
	}
	r.o.values = []string{preview.output}
	return nil
}

// install installs a new release from the chart. Without -f files it asks
// the wizard questions and writes the values file first; with
// --create-secrets it also creates the Secrets that file names.
func install(ctx context.Context, k *kube, p *prompter, o releaseOptions, a *answers) (err error) {
	run, err := prepareInstall(ctx, k, p, o, a, true)
	if err != nil {
		return err
	}
	defer run.cleanup()
	ctx, stop := interruptible(ctx)
	defer stop()
	hint, next := "helm did not start, and the Secrets that this run made stay", ""
	o, values, retryHint := run.o, run.values, run.retryHint
	var flags []string
	if retryHint != "" {
		flags = append(flags, "force")
	}
	defer func() { err = stoppedRun(ctx, err, hint, next, flags...) }()

	if err := ensureNamespace(ctx, k); err != nil {
		return fmt.Errorf("%w%s", err, retryHint)
	}
	if err := labelReleaseNamespace(ctx, k, values); err != nil {
		return fmt.Errorf("%w%s", err, retryHint)
	}
	if a.createSecrets {
		if err := createSecrets(ctx, k, a); err != nil {
			return fmt.Errorf("%w%s", err, retryHint)
		}
	}
	if o.license != nil {
		if err := writeInstallLicense(ctx, k, values, o.license); err != nil {
			return fmt.Errorf("%w%s", err, retryHint)
		}
	}
	if run.writesPullSecret() {
		if err := o.writePullSecrets(ctx, k, values); err != nil {
			return fmt.Errorf("write the image pull Secret: %w%s", err, retryHint)
		}
	}
	args := o.installArgs(k.release)
	newKeys := func(ctx context.Context) error {
		return checkInstallDatabases(ctx, k, values, args, nil, o.replaceInstallation)
	}
	if err := initSecretsChecked(ctx, k, values, keyGuard{newKeys: newKeys}); err != nil {
		return fmt.Errorf("%w%s", err, retryHint)
	}
	if !o.skipPreflight {
		r := &report{out: k.stdout}
		preflight(ctx, k, values, r)
		checkLicense(ctx, k, values, r)
		checkPlannedPods(ctx, k, values, false, r)
		if err := interruption(ctx); err != nil {
			return fmt.Errorf("preflight: %w%s", err, retryHint)
		}
		if err := r.result(); err != nil {
			return fmt.Errorf("preflight: %w (resolve the failed checks before retrying)%s", err, retryHint)
		}
	}

	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: installing release %s from %s\n", k.release, o.chart.ref)
	hint, next = fmt.Sprintf("release %s can be partly installed", k.release), "status"
	hooks := followHookLogs(ctx, k)
	err = k.helmWait(ctx, o.timeout, args...)
	hooks.stop()
	if err != nil {
		hooks.print(ctx)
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
	sandboxes := &report{out: k.stdout}
	if err := testInstalledSandboxes(ctx, k, values, sandboxes); err != nil {
		return fmt.Errorf("release %s is installed, but %w", k.release, err)
	}
	if err := sandboxes.result(); err != nil {
		return fmt.Errorf("release %s is installed, but its sandboxes do not start: %w", k.release, err)
	}
	return nil
}

// previewInstall prints what install --apply would do and changes nothing:
// the chart, the namespace, the Secrets that the wizard, the licence and
// secrets init write, and the preflight verdict. The preflight reads the
// cluster before install makes the namespace and the Secrets, so a failed
// check fails the preview only when install would make nothing first.
func previewInstall(ctx context.Context, k *kube, p *prompter, o releaseOptions, a *answers) (InstallPlan, error) {
	run, err := prepareInstall(ctx, k, p, o, a, false)
	if err != nil {
		return InstallPlan{}, err
	}
	defer run.cleanup()

	plan := InstallPlan{Release: k.release, Namespace: k.namespace, Chart: run.o.chart.ref, ChartVersion: run.values.chartVersion, Secrets: []string{}}
	_, _ = fmt.Fprintf(k.stdout, "dry run: would install release %s in namespace %s from chart %s (%s); the chart renders\n",
		k.release, k.namespace, firstNonEmpty(plan.ChartVersion, "unknown"), plan.Chart)
	if len(o.values) == 0 {
		plan.ValuesFile = a.output
		_, _ = fmt.Fprintf(k.stdout, "dry run: would write the values file %s\n", a.output)
	}
	exists, err := namespaceExists(ctx, k, k.namespace)
	if err != nil {
		return InstallPlan{}, err
	}
	if !exists {
		plan.CreateNamespace = true
		_, _ = fmt.Fprintf(k.stdout, "dry run: would create namespace %s\n", k.namespace)
	}
	var pending []string
	if a.createSecrets {
		for _, spec := range a.secrets() {
			pending = append(pending, spec.name)
			plan.Secrets = append(plan.Secrets, spec.name)
			_, _ = fmt.Fprintf(k.stdout, "dry run: would create %s unless it exists\n", spec.name)
		}
	}
	if lic := run.o.license; lic != nil {
		plan.LicenseID = lic.claims.ID
		if lic.write {
			plan.Secrets = append(plan.Secrets, lic.secret)
			_, _ = fmt.Fprintf(k.stdout, "dry run: would write licence %s to Secret %s\n", lic.claims.ID, lic.secret)
		} else {
			_, _ = fmt.Fprintf(k.stdout, "dry run: Secret %s keeps licence %s, no write\n", lic.secret, lic.claims.ID)
		}
	}

	initialized, _, secretsErr := printSecretsPlan(ctx, k, run.values, pending, "")
	plan.Secrets = append(plan.Secrets, initialized...)
	makesFirst := plan.CreateNamespace || len(plan.Secrets) > 0
	if run.writesPullSecret() {
		written, isNew, err := run.previewPullSecret(ctx)
		if err != nil {
			return InstallPlan{}, err
		}
		plan.Secrets = append(plan.Secrets, written...)
		makesFirst = makesFirst || isNew
	}

	plan.Preflight = "skipped"
	var preflightErr error
	if run.o.skipPreflight {
		_, _ = fmt.Fprintln(k.stdout, "dry run: the preflight was skipped (--skip-preflight)")
	} else {
		r := &report{out: k.stdout}
		preflight(ctx, k, run.values, r)
		checkLicense(ctx, k, run.values, r)
		if run.values.UsesExternalPostgres() {
			r.notChecked(plannedCheck, "its Pod needs the namespace and the Secrets of the install; a preview writes nothing", "install --apply runs the check after it makes them and before helm")
		}
		plan.Preflight = "pass"
		if r.printNotChecked("install") > 0 {
			plan.Preflight = "not complete"
		}
		if err := r.result(); err != nil {
			plan.Preflight = "fail"
			if makesFirst {
				_, _ = fmt.Fprintln(k.stdout, "dry run: the preflight read the cluster before install makes the namespace and the Secrets; install --apply runs it again after them")
			} else {
				preflightErr = fmt.Errorf("preflight: %w (resolve the failed checks before retrying)", err)
			}
		}
	}
	if err := errors.Join(secretsErr, preflightErr); err != nil {
		_, _ = fmt.Fprintln(k.stdout, "dry run: the install would stop here; nothing changed")
		return plan, err
	}
	_, _ = fmt.Fprintln(k.stdout, "dry run: nothing changed. Run the same command with --apply to install")
	return plan, nil
}

// wizardRetryHint tells what to do when the install stops after the wizard
// wrote the values file: the same command refuses to overwrite that file, and
// --create-secrets does not work with -f.
func wizardRetryHint(output string) string {
	return fmt.Sprintf(". The wizard wrote %s: to ask again, run the same command with --force (Secrets that exist are kept); "+
		"to keep the file, edit it, create the Secrets it names and run nullify selfhosted install -f %s --apply", output, output)
}

// installArgs are the helm arguments that install the release.
func (o releaseOptions) installArgs(release string) []string {
	args := append([]string{"upgrade", "--install", release, o.chart.ref}, o.chart.versionArgs()...)
	args = append(args, chartDescriptionArgs(o.chart)...)
	return append(args, o.helmValues()...)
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
		kind := spec.kind()
		found, err := spec.exists(ctx, k)
		if err != nil {
			return err
		}
		if found {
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

// kind is the kubectl name of the kind of the object.
func (s secretSpec) kind() string {
	if s.configMap {
		return "configmap"
	}
	return "secret"
}

// exists reports whether the cluster has the Secret or the ConfigMap.
func (s secretSpec) exists(ctx context.Context, k *kube) (bool, error) {
	out, err := k.kubectlIn(ctx, "get", s.kind(), s.name, "--ignore-not-found", "--output=name")
	if err != nil {
		return false, fmt.Errorf("read %s %s: %w", s.kind(), s.name, err)
	}
	return strings.TrimSpace(string(out)) != "", nil
}

func secretManifest(spec secretSpec, data map[string]string, release string) map[string]any {
	labels, annotations := secretMetadata(release)
	metadata := map[string]any{"name": spec.name, "labels": labels, "annotations": annotations}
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

// upgradePlan prints what nullify selfhosted upgrade would do and changes nothing:
// the chart versions, the render of the chart (a client-side helm dry run
// that the caller already did), the changes of secrets init and the
// preflight verdict. It fails when secrets init or the preflight would stop
// the upgrade. The preflight reads the Secrets as they are now, before
// secrets init: a Secret that secrets init would make is a warning, as in the
// upgrade itself.
func upgradePlan(ctx context.Context, k *kube, o releaseOptions, values *chartValues) error {
	ctx, stop := interruptible(ctx)
	defer stop()

	installed, err := readReleaseMetadata(ctx, k)
	if helmKnowsNoRelease(err) {
		installed.Version, err = installedVersion(ctx, k)
	}
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(k.stdout, "dry run: release %s would upgrade from chart %s to chart %s (%s); the chart renders\n",
		k.release, firstNonEmpty(installed.Version, "unknown"), firstNonEmpty(values.chartVersion, "unknown"), o.chart.ref)

	previewStuckPods(ctx, k, k.stdout)
	_, created, secretsErr := printSecretsPlan(ctx, k, values, nil, "")
	if o.skipPreflight {
		_, _ = fmt.Fprintln(k.stdout, "dry run: the preflight was skipped (--skip-preflight)")
		if secretsErr != nil {
			_, _ = fmt.Fprintln(k.stdout, "dry run: secrets init refuses this upgrade; nothing changed")
		}
		return secretsErr
	}

	r := &report{out: k.stdout, revise: reviseUpgrade(ctx, k)}
	preflight(ctx, k, values, r)
	checkLicense(ctx, k, values, r)
	checkPlannedPreflight(ctx, k, values, true, r)
	if err := interruption(ctx); err != nil {
		return err
	}
	unchecked := r.printNotChecked("upgrade")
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
	if unchecked > 0 {
		_, _ = fmt.Fprintf(k.stdout, "dry run: secrets init and the checks that ran pass, and %d checks did not run (see NOT CHECKED above); nothing changed. Run the same command with --apply to upgrade\n", unchecked)
		return nil
	}
	_, _ = fmt.Fprintln(k.stdout, "dry run: secrets init and the preflight pass; nothing changed. Run the same command with --apply to upgrade")
	return nil
}

// printSecretsPlan prints the changes that secrets init would make before the
// install or upgrade. It returns the names of the Secrets that secrets init
// would create or change, the number it would create, and the error that
// would stop the install or upgrade.
func printSecretsPlan(ctx context.Context, k *kube, values *chartValues, pending []string, replaceInstallation string) ([]string, int, error) {
	changes, incomplete, err := planSecretsInit(ctx, k, values, pending)
	if err == nil {
		_, err = checkLostKeys(ctx, k, changes, replaceInstallation)
	}
	if errors.Is(err, ErrSecretIncomplete) || errors.Is(err, ErrKeysLost) {
		_, _ = fmt.Fprintf(k.stdout, "dry run: secrets init refuses: %v\n", err)
		return nil, 0, err
	}
	if err != nil {
		_, _ = fmt.Fprintf(k.stdout, "dry run: could not read the Secrets of the release: %v\n", err)
		return nil, 0, fmt.Errorf("secrets init: %w", err)
	}

	var names []string
	created := 0
	for _, change := range changes {
		if change.pending() {
			names = append(names, change.plan.name)
		}
		switch {
		case !change.found:
			created++
			_, _ = fmt.Fprintf(k.stdout, "dry run: secrets init would create Secret %s with %d generated keys\n", change.plan.name, len(change.added))
		case len(change.added) > 0:
			_, _ = fmt.Fprintf(k.stdout, "dry run: secrets init would add keys %s to Secret %s\n", strings.Join(sortedKeys(change.added), ", "), change.plan.name)
		case change.patch:
			_, _ = fmt.Fprintf(k.stdout, "dry run: secrets init would update the keep annotations and release labels on Secret %s\n", change.plan.name)
		}
	}
	for _, problem := range incomplete {
		_, _ = fmt.Fprintf(k.stdout, "dry run: secrets init refuses: %s\n", problem)
	}
	if len(incomplete) > 0 {
		return names, created, fmt.Errorf("%w: %s", ErrSecretIncomplete, strings.Join(incomplete, "; "))
	}
	return names, created, printReadonlyURLPlan(ctx, k, values, changes)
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
	confirmRelease  string
	deleteDatabase  bool
	timeout         string
}

// uninstall removes the release. With purge it also deletes what the chart
// keeps on uninstall: the pipeline worker Deployments of each build, generated
// Secrets, PVCs and the Job and recipe sandbox namespaces. The values of an installed release name the Job namespace; for a
// release that is gone, jobsNamespace does.
func uninstall(ctx context.Context, k *kube, in io.Reader, o uninstallOptions) error {
	if o.purge {
		if err := requireTools("bash", "python3"); err != nil {
			return err
		}
	}
	record, err := k.installRecord(ctx)
	if err != nil {
		return err
	}
	if record != recordNone {
		if err := refuseGitOpsRecovery(ctx, k, recoverUninstall, false); err != nil {
			return err
		}
	}
	installed := record == recordHelm
	if !installed && !o.purge {
		return fmt.Errorf("%w: %s in namespace %s", ErrReleaseMissing, k.release, k.namespace)
	}
	jobsNamespace := cmp.Or(o.jobsNamespace, "of its Jobs")
	values := &chartValues{}
	if installed {
		if values, _, err = installedValues(ctx, k); err != nil {
			return err
		}
		jobsNamespace = values.jobsNamespace(k.namespace)
	}
	var keptClusters, deletedClusters []string
	if !o.purge {
		var clustersErr error
		keptClusters, deletedClusters, clustersErr = releaseClusters(ctx, k)
		if err := refuseDatabaseDeletion(deletedClusters, clustersErr, o.deleteDatabase); err != nil {
			return err
		}
		if warning := deletedClusterWarning(deletedClusters, clustersErr); warning != "" {
			_, _ = fmt.Fprintln(k.stderr, warning)
		}
	}
	what := fmt.Sprintf("Uninstall deletes the task Jobs that still run, removes release %s and its pipeline workers and stops the service; the generated Secrets, volumes and namespace %s are kept", k.release, jobsNamespace)
	var kept []string
	if o.purge {
		kept = keptData(ctx, k, values, installed, o.deleteNamespace)
		what = fmt.Sprintf("Purge deletes the generated Secrets (wrapping and encryption keys), %s "+
			"and the namespaces %s and %s-recipe-sandbox. Data encrypted under the deleted keys cannot be "+
			"read again, and the licence stops working: it names the install id in these Secrets, so a new install needs a new licence, unless you restore a backup of them", purgedVolumes(values), jobsNamespace, k.namespace)
		if o.deleteNamespace {
			what += fmt.Sprintf(". It then deletes the release namespace %s with everything in it", k.namespace)
		}
		what += ". It does not delete " + strings.Join(kept, "; ")
	}
	if err := confirmDestructive(ctx, k, in, o.yes, o.confirmRelease, what); err != nil {
		return err
	}

	if o.deleteNamespace {
		if err := checkNamespaceHoldsOnlyRelease(ctx, k, values); err != nil {
			return err
		}
	}

	sig := catchSignals(ctx, k.stderr, operationUninstall)
	defer sig.stop()
	lock, err := lockUninstall(sig.cleanup, k, installed)
	if err != nil {
		return err
	}
	err = lock.held(sig, func(ctx context.Context) error { return removeRelease(ctx, k, o, values, lock) })
	if errors.Is(err, ErrLeaseLost) {
		return fmt.Errorf("%w; this run stopped and changes nothing more: nullify selfhosted maintenance status shows who holds the lock", err)
	}
	if err != nil {
		if releaseErr := lock.free(sig.cleanup); releaseErr != nil {
			return errors.Join(err, fmt.Errorf("%w. Then run the same uninstall command again", releaseErr))
		}
		return fmt.Errorf("%w. Run the same uninstall command again", err)
	}
	if err := lock.free(sig.cleanup); err != nil {
		return err
	}

	if !o.purge {
		_, _ = fmt.Fprintf(k.stdout, "release %s removed. Kept: the generated Secrets, the PersistentVolumeClaims and their PersistentVolumes "+
			"(cloud disks that still cost money)%s. "+
			"uninstall --purge deletes them\n", k.release, keptNamespaces(ctx, k, k.namespace+"-recipe-sandbox", jobsNamespace))
		noteClusters(k, keptClusters, deletedClusters)
		return nil
	}
	if o.deleteNamespace {
		step := []string{"delete", "namespace", k.namespace, "--ignore-not-found", "--wait=true"}
		if err := stream(sig.run, nil, k.stdout, k.stderr, label("kubectl", step), "kubectl", k.kubectlArgs(step)...); err != nil {
			return fmt.Errorf("delete namespace %s: %w. Run the same command again", k.namespace, err)
		}
	}
	_, _ = fmt.Fprintf(k.stdout, "release %s is purged. The purge did not delete:\n  - %s\n", k.release, strings.Join(kept, "\n  - "))
	return nil
}

// keptNamespaces lists the namespaces that exist. It names one that it cannot
// read too, and says so.
func keptNamespaces(ctx context.Context, k *kube, namespaces ...string) string {
	var list string
	for _, namespace := range namespaces {
		exists, err := namespaceExists(ctx, k, namespace)
		switch {
		case err != nil:
			list += ", namespace " + namespace + " (not checked: " + err.Error() + ")"
		case exists:
			list += ", namespace " + namespace
		}
	}
	return list
}

// deleteTaskJobs deletes the unfinished task Jobs of the release in its Job
// namespace and its recipe sandbox namespace, and names each Job that it
// deletes. The uninstall removes the NetworkPolicies that isolate these Jobs,
// so none of them may still run.
func deleteTaskJobs(ctx context.Context, k *kube, jobsNamespace string) error {
	tasks := func(j job) bool { return j.Metadata.Labels[jobOwnerLabel] == k.release }
	for _, namespace := range []string{jobsNamespace, k.namespace + "-recipe-sandbox"} {
		deleted, err := deleteUnfinishedJobs(ctx, k.in(namespace), tasks)
		if len(deleted) > 0 {
			_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: deleted the unfinished task Jobs %s in namespace %s: the uninstall removes the network policies that isolate them\n", strings.Join(deleted, ", "), namespace)
		}
		if err != nil {
			return fmt.Errorf("stop the task Jobs in namespace %s before the uninstall: %w. The uninstall stopped before helm uninstall and the purge", namespace, err)
		}
	}
	return nil
}

// chartOfPurge returns the chart whose purge script deletes the data of the
// release. A purge that stopped halfway has no installed release, and the
// script of the newest release also removes what is left.
func (s *settings) chartOfPurge(cmd *cobra.Command, k *kube) (chartSource, func(), error) {
	if s.chart != "" {
		chart, err := resolveChart(s.chart, s.version)
		return chart, func() {}, err
	}
	installed, err := k.releaseInstalled(cmd.Context())
	if err != nil {
		return chartSource{}, nil, err
	}
	if installed {
		return s.scriptChart(cmd, k)
	}
	return s.chartWithoutRelease(cmd, k, "")
}

// removeRelease stops the workloads of an installed release, which start the
// task Jobs, and deletes the unfinished task Jobs. It then uninstalls the Helm
// release and deletes the pipeline worker Deployments, which the chart keeps
// on uninstall with worker versioning and which hold no data. With purge it
// then runs the purge script of the chart.
func removeRelease(ctx context.Context, k *kube, o uninstallOptions, values *chartValues, lock *uninstallLock) error {
	var scripts string
	if o.purge {
		dir, cleanup, err := chartScripts(ctx, k, o.chart)
		if err != nil {
			return err
		}
		defer cleanup()
		if err := checkPurgeHelm(ctx, dir); err != nil {
			return err
		}
		scripts = dir
	}
	if lock.installed {
		if err := stopWorkloads(ctx, k, values, o.timeout, nil, false); err != nil {
			return fmt.Errorf("stop the workloads of release %s, which start the task Jobs, before the uninstall: %w. The uninstall stopped before helm uninstall and the purge, and the workloads that stopped stay stopped%s", k.release, err, lock.keepRelease())
		}
	}
	deleteEndedToolboxes(ctx, k, "")
	if err := deleteTaskJobs(ctx, k, cmp.Or(o.jobsNamespace, values.jobsNamespace(k.namespace))); err != nil {
		return fmt.Errorf("%w%s", err, lock.keepRelease())
	}
	if err := lock.endPrior(ctx); err != nil {
		return err
	}
	if !o.purge {
		if err := k.helmStream(ctx, "uninstall", k.release, "--wait", "--timeout", "30m"); err != nil {
			return fmt.Errorf("uninstall release %s: %w", k.release, err)
		}
	}
	if _, err := k.kubectlIn(ctx, "delete", "deployment", "--selector", ownedSelector(k.release)+",app.kubernetes.io/component=pipelineworker",
		"--ignore-not-found", "--wait=true", "--timeout=10m"); err != nil {
		return fmt.Errorf("delete the kept pipeline worker Deployments of release %s: %w", k.release, err)
	}
	if !o.purge {
		return nil
	}

	args := []string{k.release, k.namespace, "--yes-delete-all-data"}
	if o.jobsNamespace != "" {
		args = append(args, o.jobsNamespace)
	}
	stop := notePodsOfPurge(ctx, k, cmp.Or(o.jobsNamespace, values.jobsNamespace(k.namespace)))
	err := runChartScript(ctx, k, scripts, purgeScriptName, args...)
	stop()
	if err != nil {
		return fmt.Errorf("purge release %s: %w", k.release, err)
	}
	return nil
}

const purgeScriptName = "uninstall-purge.sh"

// checkPurgeHelm refuses, before anything stops, a purge script that needs
// Helm 3 when helm is a later version: Helm 4 has no list --all.
func checkPurgeHelm(ctx context.Context, chartDir string) error {
	script, err := os.ReadFile(filepath.Join(chartDir, "scripts", purgeScriptName))
	if err != nil {
		return fmt.Errorf("read the purge script of the chart: %w", err)
	}
	if !strings.Contains(string(script), "helm list --all") {
		return nil
	}
	major, version, err := helmMajor(ctx)
	if err != nil {
		return err
	}
	if major > 3 {
		return fmt.Errorf("%w: the purge script of this chart needs Helm 3, and this machine has %s. Nothing changed. Put Helm 3 first in PATH, then run the same command again",
			ErrInvalidOption, version)
	}
	return nil
}

// purgeNoteInterval is the time between two notes of notePodsOfPurge. Tests
// replace it.
var purgeNoteInterval = 30 * time.Second

// notePodsOfPurge names, until the returned function runs, the Pods of the
// release that still run. The purge deletes no key and no volume before they
// end, and its script waits for them without a word.
func notePodsOfPurge(ctx context.Context, k *kube, jobsNamespace string) func() {
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for sleep(ctx, purgeNoteInterval) == nil {
			notePurgePods(ctx, k, "app.kubernetes.io/instance="+k.release+",app.kubernetes.io/name in (nullify,nullify-ai-gateway),!cnpg.io/cluster")
			notePurgePods(ctx, k.in(jobsNamespace), jobOwnerLabel+"="+k.release)
			notePurgePods(ctx, k.in(k.namespace+"-recipe-sandbox"), jobOwnerLabel+"="+k.release)
		}
	}()
	return func() {
		cancel()
		wg.Wait()
	}
}

// notePurgePods names the running Pods of selector in the namespace of k.
func notePurgePods(ctx context.Context, k *kube, selector string) {
	out, err := k.kubectlIn(ctx, "get", "pods", "--selector", selector, "--field-selector", "status.phase!=Succeeded,status.phase!=Failed", "--output=name")
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: the purge still runs; read the Pods that it waits for: %v\n", err)
		return
	}
	pods := strings.Fields(string(out))
	if len(pods) == 0 {
		return
	}
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: the purge waits until these Pods in namespace %s end: %s. A toolbox Pod belongs to another nullify selfhosted command, such as a backup, and stays for up to 6 hours when that command was killed. When it no longer runs, delete its Pod with %s\n",
		k.namespace, strings.Join(pods, ", "), k.kubectlHint("delete pod <name>"))
}

// checkNamespaceHoldsOnlyRelease refuses to delete the release namespace when
// it holds another Helm release, or a Pod or another object that is not of
// the release.
func checkNamespaceHoldsOnlyRelease(ctx context.Context, k *kube, values *chartValues) error {
	out, err := k.helm(ctx, append(append([]string{"list"}, helmListAnyStatus...), "--short")...)
	if err != nil {
		return fmt.Errorf("list the Helm releases of namespace %s: %w", k.namespace, unreachable(err))
	}
	var others []string
	for name := range strings.FieldsSeq(string(out)) {
		if name != k.release {
			others = append(others, "Helm release "+name)
		}
	}
	var pods podList
	if err := k.getJSON(ctx, &pods, "pods"); err != nil {
		return fmt.Errorf("list the Pods of namespace %s: %w", k.namespace, err)
	}
	for _, p := range pods.Items {
		if p.Metadata.Labels["app.kubernetes.io/instance"] != k.release {
			others = append(others, "Pod "+p.Metadata.Name)
		}
	}
	kinds := namespaceKinds
	for _, crd := range ownerKinds {
		if _, err := k.kubectl(ctx, "get", "crd", crd, "-o", "name"); err == nil {
			kinds += "," + crd
		}
	}
	var objects struct {
		Items []namespaceObject `json:"items"`
	}
	if err := k.getJSON(ctx, &objects, kinds); err != nil {
		return fmt.Errorf("list the objects of namespace %s: %w", k.namespace, err)
	}
	referenced := slices.Concat(slices.Collect(maps.Values(values.referencedSecrets())), slices.Collect(maps.Values(values.referencedConfigMaps())))
	githubApp := firstNonEmpty(values.GitHub.ExistingSecret, name(k.release, "github"))
	others = append(others, foreignObjects(objects.Items, k.release, referenced, githubApp)...)
	if len(others) > 0 {
		return fmt.Errorf("%w: --delete-namespace deletes namespace %s, which also holds %s. Nothing changed. Run without --delete-namespace, or move or delete these objects first",
			ErrInvalidOption, k.namespace, strings.Join(others, ", "))
	}
	return nil
}

// namespaceKinds are the kinds of objects that --delete-namespace checks
// before it deletes the release namespace.
const namespaceKinds = "persistentvolumeclaims,secrets,configmaps,serviceaccounts,statefulsets,deployments,daemonsets,cronjobs,jobs,services"

// ownerKinds are kinds of other operators whose objects of the release own
// objects in the namespace. The check lists them when the cluster has them.
var ownerKinds = []string{"certificates.cert-manager.io", "clusters.postgresql.cnpg.io"}

// namespaceObject is an object of the release namespace.
type namespaceObject struct {
	Kind     string `json:"kind"`
	Type     string `json:"type"`
	Metadata struct {
		Name            string            `json:"name"`
		UID             string            `json:"uid"`
		Labels          map[string]string `json:"labels"`
		Annotations     map[string]string `json:"annotations"`
		OwnerReferences []ownerReference  `json:"ownerReferences"`
	} `json:"metadata"`
}

// platformConfigMaps are the ConfigMaps that Kubernetes, OpenShift and the
// CloudNativePG operator put in a namespace by themselves.
var platformConfigMaps = []string{"kube-root-ca.crt", "openshift-service-ca.crt", "cnpg-default-monitoring"}

// platformServiceAccounts are the ServiceAccounts that Kubernetes and
// OpenShift put in a namespace by themselves.
var platformServiceAccounts = []string{"default", "builder", "deployer", "pipeline"}

// foreignObjects names the objects that are not of release. An object is of
// the release when it has the instance label of the release or the
// managed-by label of the CLI, when it is a Helm record of the release, a
// Secret or ConfigMap that the values name, a GitHub App Secret that the
// release writes (githubApp, or githubApp-github-<owner id> of an
// organization with its own App), a Secret of a Certificate of the release,
// or the token Secret of a ServiceAccount of the release, or when an object
// of the release owns it. The objects that Kubernetes and OpenShift put in
// every namespace (platformConfigMaps, platformServiceAccounts and their
// token Secrets) do not count either.
func foreignObjects(objects []namespaceObject, release string, referenced []string, githubApp string) []string {
	ours := map[string]bool{}
	certificates := map[string]bool{}
	serviceAccounts := map[string]bool{}
	for _, name := range platformServiceAccounts {
		serviceAccounts[name] = true
	}
	tenantApp := regexp.MustCompile(`^` + regexp.QuoteMeta(githubApp) + `-github-[0-9]+$`)
	isOurs := func(o namespaceObject) bool {
		labels, kind, name := o.Metadata.Labels, o.Kind, o.Metadata.Name
		switch {
		case kind == "ServiceAccount" && slices.Contains(platformServiceAccounts, name):
			return true
		case labels["app.kubernetes.io/instance"] == release, labels["app.kubernetes.io/managed-by"] == cliManager:
			return true
		case kind == "Secret" && labels["owner"] == "helm" && labels["name"] == release:
			return true
		case kind == "ConfigMap" && slices.Contains(platformConfigMaps, name):
			return true
		case kind == "Secret" && serviceAccounts[o.Metadata.Annotations["kubernetes.io/service-account.name"]]:
			return true
		case kind == "Secret" && (name == githubApp || tenantApp.MatchString(name)):
			return true
		case (kind == "Secret" || kind == "ConfigMap") && slices.Contains(referenced, name):
			return true
		case kind == "Secret" && certificates[o.Metadata.Annotations["cert-manager.io/certificate-name"]]:
			return true
		}
		return slices.ContainsFunc(o.Metadata.OwnerReferences, func(owner ownerReference) bool { return ours[owner.UID] })
	}
	for changed := true; changed; {
		changed = false
		for _, o := range objects {
			if ours[o.Metadata.UID] || !isOurs(o) {
				continue
			}
			ours[o.Metadata.UID], changed = true, true
			switch o.Kind {
			case "Certificate":
				certificates[o.Metadata.Name] = true
			case "ServiceAccount":
				serviceAccounts[o.Metadata.Name] = true
			}
		}
	}

	var others []string
	for _, o := range objects {
		if !ours[o.Metadata.UID] {
			others = append(others, o.Kind+" "+o.Metadata.Name)
		}
	}
	return others
}

// uninstallLock is the maintenance Lease of an uninstall. A release that is not
// installed has none.
type uninstallLock struct {
	k         *kube
	holder    string
	installed bool
	// prior is the journal from before the uninstall.
	prior *journal
}

// lockUninstall takes the maintenance Lease for an uninstall of an installed
// release. It refuses a run that is in progress. For a release that is not
// installed, it only checks that no Lease is held.
func lockUninstall(ctx context.Context, k *kube, installed bool) (*uninstallLock, error) {
	lock := &uninstallLock{k: k, installed: installed}
	if !installed {
		return lock, checkLeaseFree(ctx, k, time.Now())
	}
	j, err := readJournal(ctx, k)
	if err != nil {
		return nil, err
	}
	if j != nil && j.State == journalRunning {
		return nil, refuseUnfinished(ctx, k)
	}
	lock.holder, lock.prior = newHolder(), j
	_, err = acquireLease(ctx, k, lock.holder, operationUninstall, time.Now(), j.endedHolder())
	return lock, err
}

// held runs the uninstall and renews the Lease while it runs.
func (l *uninstallLock) held(sig *heldSignals, run func(context.Context) error) error {
	if !l.installed {
		return run(sig.run)
	}
	return runHeld(sig, l.k, l.holder, operationUninstall, run)
}

// endPrior closes an unfinished journal, which no run can continue after the
// release is gone. The uninstall calls it before it removes the release, so an
// uninstall that stops earlier leaves the operation as it was.
func (l *uninstallLock) endPrior(ctx context.Context) error {
	if !l.prior.unfinished() {
		return nil
	}
	ended := *l.prior
	ended.Holder, ended.State, ended.Error = l.holder, journalDone, "ended by nullify selfhosted uninstall"
	if err := ended.save(ctx, l.k, time.Now()); err != nil {
		return fmt.Errorf("close the journal of the %s before the uninstall: %w. The uninstall stopped before helm uninstall and the purge%s", ended.Operation, err, l.keepRelease())
	}
	return nil
}

// keepRelease tells how to keep the release after an uninstall that stopped
// before helm uninstall.
func (l *uninstallLock) keepRelease() string {
	if !l.installed {
		return ""
	}
	if l.prior.unfinished() {
		return fmt.Sprintf(". To keep the release, end the open %s: %s", l.prior.Operation, l.prior.nextStep(l.k))
	}
	return ". To keep the release, start its workloads with nullify selfhosted maintenance off --apply"
}

// free frees the Lease.
func (l *uninstallLock) free(ctx context.Context) error {
	if !l.installed {
		return nil
	}
	return freeLock(ctx, l.k, l.holder, operationUninstall)
}

// confirm reads one line and accepts only the expected word. It does not read
// a standard input that is not a terminal, which can stay open for ever.
func confirm(in io.Reader, want string) error {
	if noTerminal(in) {
		return ErrNotConfirmed
	}
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("read confirmation: %w", err)
	}
	if strings.TrimSpace(line) != want {
		return ErrNotConfirmed
	}
	return nil
}

// keepPolicy is the annotation that makes helm keep an object at an uninstall.
const keepPolicy = "helm.sh/resource-policy"

// releaseClusters names the CloudNativePG clusters in the stored manifest of
// the release: those that an uninstall keeps and those that it deletes. It
// reads the keep policy as helm does: from the stored manifest, not from the
// live object, and for a List (any kind that ends in List) only from the
// metadata of the List. Helm deletes
// no object whose policy annotation has another value than keep.
func releaseClusters(ctx context.Context, k *kube) (kept, deleted []string, err error) {
	out, err := helmManifest(ctx, k)
	if err != nil {
		return nil, nil, err
	}

	objects, err := decodeManifest[manifestCluster](string(out))
	if err != nil {
		return nil, nil, fmt.Errorf("release %s: %w", k.release, err)
	}
	for _, object := range objects {
		_, policy := object.Metadata.Annotations[keepPolicy]
		items := []manifestCluster{object}
		if strings.HasSuffix(object.Kind, "List") {
			items = object.Items
		}
		for _, item := range items {
			switch {
			case item.Kind != "Cluster" || !strings.HasPrefix(item.APIVersion, "postgresql.cnpg.io/"):
			case policy:
				kept = append(kept, item.Metadata.Name)
			default:
				deleted = append(deleted, item.Metadata.Name)
			}
		}
	}
	return kept, deleted, nil
}

// manifestCluster is the part of a document of a stored release manifest that
// tells whether helm uninstall deletes a CloudNativePG cluster.
type manifestCluster struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		Name        string            `yaml:"name"`
		Annotations map[string]string `yaml:"annotations"`
	} `yaml:"metadata"`
	Items []manifestCluster `yaml:"items"`
}

// refuseDatabaseDeletion stops an uninstall before it changes anything when
// the uninstall deletes a CloudNativePG database, or when that is not known.
// deleteDatabase is the explicit consent of --delete-database.
func refuseDatabaseDeletion(deleted []string, err error, deleteDatabase bool) error {
	const wayOut = "Nothing changed. Take a backup with nullify selfhosted backup and run the same command with --delete-database. " +
		"If a newer chart version keeps the database at an uninstall, upgrade to it first instead"
	switch {
	case deleteDatabase:
		return nil
	case err != nil:
		return fmt.Errorf("%w: it is not known whether the uninstall keeps the database: %w. %s", ErrDatabaseNotKept, err, wayOut)
	case len(deleted) > 0:
		return fmt.Errorf("%w: the uninstall of this chart version deletes the CloudNativePG database %s and its volumes. %s",
			ErrDatabaseNotKept, strings.Join(deleted, ", "), wayOut)
	}
	return nil
}

// deletedClusterWarning says before an uninstall that it deletes the database.
// It is empty when the uninstall keeps the database.
func deletedClusterWarning(deleted []string, err error) string {
	const advice = "Take a backup with nullify selfhosted backup first. uninstall --apply stops unless you give --delete-database"
	switch {
	case err != nil:
		return fmt.Sprintf("WARNING: it is not known whether the uninstall keeps the database: %v. Some chart versions delete it with its volumes. %s", err, advice)
	case len(deleted) > 0:
		return fmt.Sprintf("WARNING: the uninstall of this chart version deletes the CloudNativePG database %s and its volumes. The data cannot be read again without a backup. %s", strings.Join(deleted, ", "), advice)
	}
	return ""
}

// noteClusters says after an uninstall which databases it deleted, and which
// it kept, because the Pods of a kept database still run.
func noteClusters(k *kube, kept, deleted []string) {
	if len(deleted) > 0 {
		_, _ = fmt.Fprintf(k.stdout, "Not kept: the database %s and its volumes. This chart version deletes them at an uninstall\n", strings.Join(deleted, ", "))
	}
	if len(kept) > 0 {
		_, _ = fmt.Fprintf(k.stdout, "The database %s is also kept, and its Pods still run. A new install of release %s uses it again\n", strings.Join(kept, ", "), k.release)
	}
}

// purgedVolumes names the volumes that a purge deletes. values is of an installed
// release, or empty.
func purgedVolumes(values *chartValues) string {
	var stores []string
	if values.UsesInClusterPostgres() {
		stores = append(stores, "database")
	}
	if values.objectStoreInternal() {
		stores = append(stores, "object store")
	}
	if len(stores) == 0 {
		return "the volumes of the release in this cluster"
	}
	return "the volumes of the release in this cluster (" + strings.Join(stores, ", ") + ")"
}

// keptData names what an uninstall leaves outside the release, and what each
// place holds: the operator must delete it when no data may stay. values is empty
// for a release that is not installed. With deleteNamespace, no Secret of the
// release namespace stays.
func keptData(ctx context.Context, k *kube, values *chartValues, installed, deleteNamespace bool) []string {
	kept := []string{"the external databases, buckets and backups that the release used (the release is not installed, so the CLI cannot name them)"}
	if installed {
		kept = keptStores(ctx, k, values)
	}
	if !deleteNamespace {
		kept = append(kept, keptSecrets(ctx, k, values)...)
	}
	if id, err := clusterID(ctx, k); err != nil {
		kept = append(kept, "backups of this release on your machines (the CLI cannot find their folder: "+err.Error()+")")
	} else if dir, err := installDir(k, id); err == nil {
		if _, err := os.Stat(dir); err == nil {
			kept = append(kept, "the folder "+dir+" of this machine, with the backup key and the backups of upgrades, whose database dumps are not encrypted")
		}
	}
	return append(kept, "the app or OAuth client of Nullify in "+firstNonEmpty(values.Advanced.Tenant.Provider, "your source control")+", which still has access to your code")
}

// keptStores names the data stores of the release outside its volumes.
func keptStores(ctx context.Context, k *kube, values *chartValues) []string {
	facts, err := readFacts(ctx, k)
	if err != nil {
		return []string{"the external databases, buckets and backups of the release (the CLI cannot name them: " + err.Error() + ")"}
	}
	installed := *values
	installed.facts = facts
	var kept []string
	if installed.UsesExternalPostgres() {
		for _, server := range databaseServers(&installed) {
			kept = append(kept, fmt.Sprintf("the databases %s on %s, with the findings, settings and stored credentials", strings.Join(server.databases, ", "), firstNonEmpty(server.host, facts.PostgresHost)))
		}
	}
	buckets := slices.Compact(slices.Sorted(maps.Values(facts.Blob.Buckets)))
	if !installed.objectStoreInternal() && len(buckets) > 0 {
		kept = append(kept, fmt.Sprintf("the buckets %s on %s, with source code, reports and SBOMs", strings.Join(buckets, ", "), facts.Blob.Endpoint))
	}
	if backup := installed.Advanced.Backup; backup.Enabled && (backup.Target.Endpoint != "" || !installed.objectStoreInternal()) {
		kept = append(kept, fmt.Sprintf("the bucket %s on %s, with the scheduled backups of the databases", backup.Bucket, firstNonEmpty(backup.Target.Endpoint, facts.Blob.Endpoint)))
	}
	if path := installed.postgresArchive(); path != "" {
		kept = append(kept, "the PostgreSQL archive "+path+", from which the databases can be made again")
	}
	return kept
}

// keptSecrets names the Secrets that a purge does not delete: those that the
// operator made, and the copies of replaced Secrets that a restore made. They have
// no label of the release.
func keptSecrets(ctx context.Context, k *kube, values *chartValues) []string {
	out, err := k.kubectlIn(ctx, "get", "secrets", `--output=jsonpath={range .items[*]}{.metadata.name}{" "}{.metadata.labels.app\.kubernetes\.io/instance}{"\n"}{end}`)
	if err != nil {
		return []string{"Secrets of namespace " + k.namespace + " that you made for the release (the CLI cannot list them: " + err.Error() + ")"}
	}
	named := append(slices.Collect(maps.Values(values.referencedSecrets())), firstNonEmpty(values.GitHub.ExistingSecret, name(k.release, "github")))
	var own, saved []string
	for line := range strings.Lines(string(out)) {
		secret, instance, _ := strings.Cut(strings.TrimSpace(line), " ")
		switch {
		case instance == k.release:
		case strings.HasPrefix(secret, k.release+"-") && strings.HasSuffix(secret, savedSecretSuffix):
			saved = append(saved, secret)
		case slices.Contains(named, secret):
			own = append(own, secret)
		}
	}
	var kept []string
	if len(own) > 0 {
		kept = append(kept, fmt.Sprintf("the Secrets %s, which you made: %s", strings.Join(own, ", "), k.kubectlHint("delete secret "+strings.Join(own, " "))))
	}
	if len(saved) > 0 {
		kept = append(kept, fmt.Sprintf("the Secrets %s, in which a restore saved old keys and passwords: %s", strings.Join(saved, ", "), k.kubectlHint("delete secret "+strings.Join(saved, " "))))
	}
	return kept
}
