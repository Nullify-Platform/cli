package operator

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

const podColumns = "NAMESPACE:.metadata.namespace,POD:.metadata.name,COMPONENT:.metadata.labels.app\\.kubernetes\\.io/component," +
	"PHASE:.status.phase,READY:.status.conditions[?(@.type==\"Ready\")].status," +
	"WAITING:.status.containerStatuses[*].state.waiting.reason,INIT:.status.initContainerStatuses[*].state.waiting.reason"

// status prints the release, its workloads, and the readiness of every pod
// of the release namespace and of the task Jobs in the Job namespace, with
// the reason a pod is not ready. It fails when the release is not deployed.
func status(ctx context.Context, k *kube) error {
	record, err := k.installRecord(ctx)
	if err != nil {
		return err
	}
	if record == recordNone {
		return missingRelease(ctx, k, "; nullify selfhosted install installs it, or pass the --namespace, --release and --kube-context of the install")
	}
	owner, _ := detectReleaseOwner(ctx, k)
	r := &report{out: k.stdout, revise: owner.reviseFix}
	if !checkRelease(ctx, k, r) {
		return r.result()
	}
	if state, err := readMaintenanceState(ctx, k); err != nil {
		r.fail(maintenanceCheck, err.Error())
	} else if result := state.judge(ctx, k); result.status != statusPass {
		r.add(result)
	}
	warnBackfill(ctx, k, r)
	_, _ = fmt.Fprintln(k.stdout)
	if err := k.kubectlStream(ctx, nil, k.stdout, "get", "deployment,statefulset,daemonset,job,cronjob", "--selector", releaseSelector(k.release), "--output=wide"); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(k.stdout)
	if err := k.kubectlStream(ctx, nil, k.stdout, "get", "pods", "--selector", releaseSelector(k.release), "--output=custom-columns="+podColumns); err != nil {
		return err
	}
	jobs := k.namespace + "-jobs"
	values, _, valuesErr := installedValues(ctx, k)
	if valuesErr == nil {
		jobs = values.jobsNamespace(k.namespace)
	}
	if jobs != k.namespace {
		if err := k.in(jobs).kubectlStream(ctx, nil, k.stdout, "get", "pods", "--selector", releaseSelector(k.release), "--output=custom-columns="+podColumns, "--no-headers"); err != nil {
			return err
		}
		if err := k.in(jobs).kubectlStream(ctx, nil, k.stdout, "get", "pods", "--selector", "nullify.io/job-owner="+k.release,
			"--output=custom-columns="+podColumns, "--no-headers"); err != nil {
			return err
		}
	}
	return r.result()
}

// jobsComponent is the logs component name of the task Jobs that the pipeline
// worker starts in the Job namespace.
const jobsComponent = "jobs"

// lastCronJobRun returns the name of the newest Job of the CronJob target that
// still has a Pod, or nothing when the release has no such CronJob or Pod.
// target may be a full CronJob name (<release>-vulndb-osv) or an unprefixed
// chart CronJob name (vulndb-first-import, vulndb-bundle, vulndb-release-index).
func lastCronJobRun(ctx context.Context, k *kube, target string) (string, error) {
	out, err := k.kubectlIn(ctx, "get", "pods", "--selector", releaseSelector(k.release)+",batch.kubernetes.io/job-name", "--sort-by=.metadata.creationTimestamp",
		`--output=jsonpath={range .items[*]}{.metadata.labels.batch\.kubernetes\.io/job-name}{"\n"}{end}`)
	if err != nil {
		return "", err
	}
	last := ""
	for _, job := range strings.Fields(string(out)) {
		if matchesCronJobTarget(job, k.release, target) {
			last = job
		}
	}
	return last, nil
}

func matchesCronJobTarget(job, release, target string) bool {
	if target == "vulndb-first-import" || target == name(release, "vulndb-first-import") {
		return isFirstImportJob(job, release)
	}
	if target == "vulndb-bundle" || target == name(release, "vulndb-bundle") {
		return isBundleImportJob(job, release)
	}
	if i := strings.LastIndex(job, "-"); i > 0 {
		prefix := job[:i]
		if prefix == target || prefix == name(release, target) {
			return true
		}
	}
	return false
}

// logs prints the logs of one chart component across its pods, of the last run
// of a CronJob that the component names, or of the task Jobs of the release
// for component "jobs". A component without pods is an
// error that names the components that have pods.
func logs(ctx context.Context, k *kube, component string, args []string) error {
	if len(args) == 0 {
		args = []string{"--tail=200"}
	}
	namespace, selector := k.namespace, releaseSelector(k.release)+",app.kubernetes.io/component="+component
	if component == jobsComponent {
		namespace, selector = jobsNamespaceOf(ctx, k), "nullify.io/job-owner="+k.release
	}

	out, err := k.kubectl(ctx, "get", "pods", "--namespace", namespace, "--selector", selector, "--output=name")
	if err != nil {
		return err
	}
	if len(strings.Fields(string(out))) == 0 {
		job, err := lastCronJobRun(ctx, k, component)
		if err != nil {
			return err
		}
		if job == "" {
			return noComponentPods(ctx, k, component, namespace)
		}
		selector = "batch.kubernetes.io/job-name=" + job
	}

	flags := []string{"logs", "--selector", selector, "--prefix", "--max-log-requests=20"}
	if !slices.ContainsFunc(args, isContainerFlag) {
		flags = append(flags, "--all-containers")
	}
	return k.in(namespace).kubectlStream(ctx, nil, k.stdout, append(flags, args...)...)
}

// isContainerFlag reports whether a kubectl logs flag selects one container,
// which kubectl refuses together with --all-containers.
func isContainerFlag(arg string) bool {
	return arg == "-c" || arg == "--container" || strings.HasPrefix(arg, "--container=") || (strings.HasPrefix(arg, "-c") && !strings.HasPrefix(arg, "--"))
}

func jobsNamespaceOf(ctx context.Context, k *kube) string {
	if values, _, err := installedValues(ctx, k); err == nil {
		return values.jobsNamespace(k.namespace)
	}
	return k.namespace + "-jobs"
}

func noComponentPods(ctx context.Context, k *kube, component, namespace string) error {
	if component == jobsComponent {
		return fmt.Errorf("%w: no task Job pods of release %s in namespace %s; Kubernetes deletes a finished Job after advanced.jobs.ttlSecondsAfterFinished, so read older logs in your log store",
			ErrInvalidOption, k.release, namespace)
	}
	out, err := k.kubectl(ctx, "get", "pods", "--namespace", namespace, "--selector", releaseSelector(k.release),
		`--output=jsonpath={range .items[*]}{.metadata.labels.app\.kubernetes\.io/component}{"\n"}{end}`)
	if err != nil {
		return err
	}
	known := map[string]bool{jobsComponent: true}
	for _, name := range strings.Fields(string(out)) {
		known[name] = true
	}
	return fmt.Errorf("%w: release %s has no pods of component %q in namespace %s; components to choose: %s (jobs: task Jobs of the Job namespace)",
		ErrInvalidOption, k.release, component, namespace, strings.Join(sortedKeys(known), ", "))
}

// ReleaseInfo is what nullify selfhosted info prints: the facts of the release
// that hold no configuration secret. Products are the products that the
// chart turns on and the installed licence grants; UnlicensedProducts are
// turned on in the chart but not granted, so the release refuses them.
type ReleaseInfo struct {
	PublicURL struct {
		API string `json:"api"`
	} `json:"publicURL"`
	Products           []string     `json:"products"`
	UnlicensedProducts []string     `json:"unlicensedProducts,omitempty"`
	BillingMode        string       `json:"billingMode"`
	AIMode             string       `json:"aiMode"`
	License            *InfoLicense `json:"license,omitempty"`
	// LicenseError says why the installed licence could not be read. Products
	// are then the products of the chart only.
	LicenseError string `json:"licenseError,omitempty"`
}

// InfoLicense is the installed licence as its file states it. The CLI does
// not verify the signature: the release does.
type InfoLicense struct {
	ID        string         `json:"id"`
	Plan      string         `json:"plan,omitempty"`
	ExpiresAt time.Time      `json:"expiresAt"`
	GraceDays int            `json:"graceDays,omitempty"`
	Products  []string       `json:"products"`
	Limits    map[string]any `json:"limits,omitempty"`
	Verified  bool           `json:"verified"`
}

// releaseInfo reads the facts of the installed release and its licence.
func releaseInfo(ctx context.Context, k *kube) (ReleaseInfo, error) {
	facts, err := readFacts(ctx, k)
	if err != nil {
		return ReleaseInfo{}, err
	}
	var info ReleaseInfo
	info.PublicURL.API = facts.PublicURL["api"]
	info.Products = facts.Products
	info.BillingMode = facts.BillingMode
	info.AIMode = facts.AIMode

	claims, err := installedLicenseClaims(ctx, k)
	if err != nil {
		info.LicenseError = err.Error()
		return info, nil
	}
	return withLicense(info, claims), nil
}

// installedLicenseClaims reads the claims of the licence Secret of the release.
func installedLicenseClaims(ctx context.Context, k *kube) (LicenseClaims, error) {
	raw, err := licenseFile(ctx, "", k)
	if err != nil {
		return LicenseClaims{}, err
	}
	bundle, err := parseLicenseBundle(raw)
	if err != nil {
		return LicenseClaims{}, err
	}
	return bundle.claims()
}

// withLicense splits the chart products of info into the ones the licence
// grants and the ones it does not, and adds the licence.
func withLicense(info ReleaseInfo, claims LicenseClaims) ReleaseInfo {
	granted := []string{}
	var unlicensed []string
	for _, product := range info.Products {
		if slices.Contains(claims.Products, product) {
			granted = append(granted, product)
		} else {
			unlicensed = append(unlicensed, product)
		}
	}
	info.Products = granted
	info.UnlicensedProducts = unlicensed
	info.License = &InfoLicense{
		ID:        claims.ID,
		Plan:      claims.Plan,
		ExpiresAt: claims.ExpiresAt,
		GraceDays: claims.GraceDays,
		Products:  slices.Sorted(slices.Values(claims.Products)),
		Limits:    claims.Limits,
	}
	return info
}
