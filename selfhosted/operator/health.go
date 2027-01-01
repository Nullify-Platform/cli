package operator

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"

	"github.com/robfig/cron"

	"github.com/nullify-platform/cli/selfhosted/registrycred"
)

// Thresholds of the health checks.
const (
	jobPendingLimit = 10 * time.Minute
	volumeWarnRatio = 0.8
	volumeFailRatio = 0.9
)

// healthCheck runs every health check of an installed release and the more
// checks, and prints them as one table.
func healthCheck(ctx context.Context, k *kube, more ...func(context.Context, *kube, *report)) error {
	r := &report{out: k.stdout, table: true, interrupted: func() error { return interruption(ctx) }}
	addHealthChecks(ctx, k, releaseCheckOptions{pods: true}, r, append([]func(context.Context, *kube, *report){checkReleaseLicence}, more...)...)
	return cmp.Or(checksInterrupted(ctx), r.result())
}

// servingChecks are the health checks whose failure means that the release
// cannot serve: the API or another workload is not ready, or the migrations
// failed. Only these start the automatic rollback of an upgrade. Every other
// failure is the same after a rollback, which would stop the service again
// and lose the data written since the backup.
var servingChecks = []string{"release", "values", "expected workloads", "rollout", "pods", "crash loops", "pod startup", "migrations"}

// checkReleaseLicence checks the licence of the installed release
// (checkInstalledLicense). When the values of the release cannot be read, the
// licence is not checked, and the row says so.
func checkReleaseLicence(ctx context.Context, k *kube, r *report) {
	values, err := installedRelease(ctx, k)
	if err != nil {
		r.add(licenseNotChecked("the values of the release cannot be read: " + err.Error()))
		return
	}
	checkInstalledLicense(ctx, k, values, r)
}

// runHealthChecks runs the health checks of a running upgrade and the more
// checks, and prints their table.
func runHealthChecks(ctx context.Context, k *kube, more ...func(context.Context, *kube, *report)) *report {
	r := &report{out: k.stdout, table: true}
	addHealthChecks(ctx, k, releaseCheckOptions{pods: true, upgrading: true}, r, more...)
	return r
}

func addHealthChecks(ctx context.Context, k *kube, o releaseCheckOptions, r *report, more ...func(context.Context, *kube, *report)) {
	defer r.flush()
	for _, check := range more {
		check(ctx, k, r)
	}

	if !checkRelease(ctx, k, r) {
		checkMaintenance(ctx, k, r)
		return
	}
	owner, _ := detectReleaseOwner(ctx, k)
	r.revise = owner.reviseFix
	values, err := installedRelease(ctx, k)
	if err != nil {
		r.fail("values", err.Error())
		return
	}
	releaseChecks(ctx, k, values, o, r)
}

// releaseCheckOptions selects the checks of an installed release.
type releaseCheckOptions struct {
	// pods starts a toolbox Pod for the checks from inside the cluster.
	pods bool
	// inCluster adds the other dependencies and the paths to the object store.
	inCluster bool
	// upgrading leaves out the rows of the last upgrade and of the running
	// work: the command that asks is the upgrade.
	upgrading bool
}

// releaseChecks checks the installed release, for health, for doctor and for
// the end of an upgrade.
func releaseChecks(ctx context.Context, k *kube, values *chartValues, o releaseCheckOptions, r *report) {
	k = k.withJobs(values)
	now := time.Now()

	if err := values.facts.checkCLI(k.opts.CLIVersion); err != nil {
		r.add(checkResult{check: "cli version", status: statusWarn, detail: err.Error(), fix: "nullify selfhosted version shows which CLI to install"})
	}
	if !o.upgrading {
		checkLastUpgrade(ctx, k, r)
		checkRunningWork(ctx, k, values, r)
	}
	checkLicenseSync(ctx, k, values, r)

	pods, podsErr := releasePods(ctx, k)
	checkWorkloadFacts(ctx, k, values, r)
	checkRollout(ctx, k, r)
	checkCronJobsFor(ctx, k, now, o.upgrading, r)
	checkPullCredentials(ctx, k, values, now, r)
	checkObjectStoreUsers(ctx, k, values, r)
	if podsErr != nil {
		r.fail("pods", podsErr.Error())
	} else {
		r.add(crashLoopResult(pods))
		r.add(podStartupResult(pods, now, values.managedPullRegistry()))
	}
	checkMigrations(ctx, k, values.facts.MigrationKey, r)
	checkBackfill(ctx, k, r)
	checkWrappingKey(ctx, k, values, r)
	checkClientSecret(ctx, k, http.DefaultClient, values, r)
	checkAdmissionPolicies(ctx, k, r)
	checkPostgresCluster(ctx, k, values, r)
	checkBackups(ctx, k, values, false, now, r)
	checkTemporalNamespace(ctx, k, values, r)

	if values.Advanced.Maintenance.Mode == maintenanceStopped {
		r.notChecked("running release", "the values stop the workloads ("+maintenanceModeValue+": "+maintenanceStopped+"), so nothing answers", leaveMode)
	} else {
		checkServing(ctx, k, values, o, pods, podsErr == nil, r)
	}

	checkCertificates(ctx, k, values, now, r)
	checkPendingJobs(ctx, k, values, now, r)
	if podsErr == nil {
		checkVolumes(ctx, k, pods, r)
	}
	checkGitMirror(ctx, k, r)
}

// checkServing runs the checks that need the workloads: what the servers of the
// release answer, and what a Pod of the release reaches.
func checkServing(ctx context.Context, k *kube, values *chartValues, o releaseCheckOptions, pods podList, podsRead bool, r *report) {
	checkAPI(ctx, k, r)
	checkPublicAddress(ctx, k, values, r)
	checkWebSocket(ctx, k, values, r)
	checkToolbox(ctx, k, values, o, r)
	if values.Advanced.VulnDatabase.Enabled && !values.facts.rendersNoVulnDatabase() {
		bundleMode, progress := checkVulnDatabaseWithProgress(ctx, k, r)
		if podsRead {
			now := time.Now()
			if state, err := readFirstImportFor(ctx, k, pods, now, bundleMode); err != nil {
				r.fail(vulnDataImportCheck, err.Error())
			} else {
				if len(progress) > 0 {
					state.read = progress
				} else if slices.Contains(state.sources, checkpointSource) {
					if read, err := readImportProgress(ctx, k); err == nil {
						state.read = read
					}
				}
				r.add(state.resultForMode(now, coreVulnDataReady(r), bundleMode))
			}
		}
	}
	if values.AI.Enabled {
		checkAIGateway(ctx, k, r)
	}
}

// rendersNoVulnDatabase reports a chart that lists its workloads and has no
// vulnerability database, because no feature of the values reads it.
func (f chartFacts) rendersNoVulnDatabase() bool {
	return len(f.Workloads) > 0 && !slices.ContainsFunc(f.Workloads, func(w workloadFact) bool { return w.Component == vulnDatabaseComponent })
}

// checkRunningWork tells which scans and tasks run now. ErrWorkRuns names health
// as the command that shows them.
func checkRunningWork(ctx context.Context, k *kube, values *chartValues, r *report) {
	const check = "running work"
	running, err := runningWork(ctx, k, values, func(job) bool { return false })
	if err != nil {
		r.notChecked(check, err.Error(), "")
		return
	}
	r.pass(check, firstNonEmpty(running, "none"))
}

func checkWrappingKey(ctx context.Context, k *kube, values *chartValues, r *report) {
	const check = "wrapping key"
	secret := values.facts.KeySecret
	if secret == "" {
		r.notChecked(check, "the chart does not name its Secret", upgradeForFacts)
		return
	}
	if exists(ctx, k, r, check, "secret", secret, true) {
		r.pass(check, "Secret "+secret+" exists")
	}
}

// upgradeForFacts is the fix of a check that needs a fact which an older chart
// does not publish.
const upgradeForFacts = "upgrade the release: its chart does not publish what this check reads"

// apiReadyCheck and apiDependenciesCheck are the rows of what the API says about
// itself and about what it needs.
const (
	apiReadyCheck        = "api"
	apiDependenciesCheck = "api dependencies"
)

// checkAPI asks the API whether it is ready, and whether it reaches what it
// needs. Only the internal port tells the second.
func checkAPI(ctx context.Context, k *kube, r *report) {
	service := "svc/" + name(k.release, "api")
	const logs = "nullify selfhosted logs api"
	status, body, err := getForwarded(ctx, k, service, "8080", "/readyz")
	r.add(readyResult(apiReadyCheck, status, body, err, logs))
	if errors.Is(err, errNoForward) {
		return
	}
	status, body, err = getForwarded(ctx, k, service, "internal", "/readyz/dependencies")
	r.add(readyResult(apiDependenciesCheck, status, body, err, logs+"; doctor --in-cluster tests each address"))
}

// readyResult judges the answer of a readiness path. The body names what is
// not ready.
func readyResult(check string, status int, body []byte, err error, fix string) checkResult {
	var answer struct {
		Failures []string `json:"failures"`
	}
	switch {
	case errors.Is(err, errNoForward):
		return checkResult{check: check, status: statusNotChecked, detail: err.Error(), fix: "the rows rollout and pods show whether the Pods run; kubectl port-forward needs create on pods/portforward"}
	case err != nil:
		return checkResult{check: check, status: statusFail, detail: err.Error(), fix: fix}
	case status == http.StatusNotFound:
		return checkResult{check: check, status: statusNotChecked, detail: "this release does not tell it", fix: "upgrade the release"}
	case status == http.StatusOK:
		return checkResult{check: check, status: statusPass, detail: "ready"}
	}
	detail := fmt.Sprintf("answered %d", status)
	if json.Unmarshal(body, &answer) == nil && len(answer.Failures) > 0 {
		detail += ", not ready: " + strings.Join(answer.Failures, ", ")
	}
	return checkResult{check: check, status: statusFail, detail: detail, fix: fix}
}

// checkPublicAddress asks the address that people open. An answer of the load
// balancer without the product is a failure; this machine can be on a network
// without a way to the address, which is only a warning.
func checkPublicAddress(ctx context.Context, k *kube, values *chartValues, r *report) {
	const check = "public address"
	address := values.appURL()
	if parsed, err := url.Parse(address); err != nil || parsed.Hostname() == "" || loopbackHost(parsed.Hostname()) {
		r.skip(check, "the release has no public address")
		return
	}
	status, err := k.opts.network().Get(ctx, address)
	switch {
	case err != nil:
		r.add(checkResult{check: check, status: statusWarn, detail: "no answer to this machine: " + err.Error(),
			fix: "nullify selfhosted domains checks the DNS records and the certificates; run health on a machine that opens " + address})
	case status >= http.StatusInternalServerError:
		r.add(checkResult{check: check, status: statusFail, detail: fmt.Sprintf("%s answered %d: the load balancer answers, and the product does not", address, status),
			fix: "check the ingress controller or the Gateway, its health check, and ingress.allowFrom; the row " + apiReadyCheck + " shows whether the API is ready"})
	default:
		r.pass(check, fmt.Sprintf("%s answered %d", address, status))
	}
}

type wsProber interface {
	ProbeWebSocket(ctx context.Context, rawURL string) (int, error)
}

func probeWebSocketHTTP(ctx context.Context, wsURL, origin string) (int, error) {
	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return probeWebSocketHTTPWithClient(ctx, client, wsURL, origin)
}

func probeWebSocketHTTPWithClient(ctx context.Context, client *http.Client, wsURL, origin string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wsURL, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

// checkWebSocket verifies that the public /ws WebSocket endpoint is routed and
// accepts upgrade or auth challenges rather than returning 2xx/HTML, 3xx, 404,
// or 5xx.
func checkWebSocket(ctx context.Context, k *kube, values *chartValues, r *report) {
	const check = "websocket"
	address := values.appURL()
	if parsed, err := url.Parse(address); err != nil || parsed.Hostname() == "" || loopbackHost(parsed.Hostname()) {
		r.skip(check, "the release has no public address")
		return
	}
	origin := strings.TrimRight(address, "/")
	wsURL := origin + "/ws"

	var (
		status int
		err    error
	)
	switch {
	case k.opts.Network != nil:
		if p, ok := k.opts.Network.(wsProber); ok {
			status, err = p.ProbeWebSocket(ctx, wsURL)
		} else {
			status, err = k.opts.Network.Get(ctx, wsURL)
		}
	default:
		client := &http.Client{
			Timeout:   10 * time.Second,
			Transport: clusterTrustTransport(ctx, k, values),
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		status, err = probeWebSocketHTTPWithClient(ctx, client, wsURL, origin)
	}
	switch {
	case err != nil:
		r.add(checkResult{check: check, status: statusWarn, detail: "no answer to this machine: " + err.Error(),
			fix: "verify ingress or Gateway WebSocket upgrade routing for " + wsURL + " from a network that reaches " + address})
	case status == http.StatusSwitchingProtocols:
		r.pass(check, wsURL+" accepted WebSocket upgrade (101)")
	case status == http.StatusNotFound:
		r.add(checkResult{check: check, status: statusFail, detail: fmt.Sprintf("%s answered 404: the WebSocket route is not served", wsURL),
			fix: "check the ingress or Gateway routes for /ws and verify the API Deployment is ready"})
	case status >= http.StatusOK && status < http.StatusBadRequest:
		r.add(checkResult{check: check, status: statusFail, detail: fmt.Sprintf("%s answered %d instead of a WebSocket upgrade or auth challenge: /ws may be hitting the UI fallback or a redirect", wsURL, status),
			fix: "check the ingress or Gateway route for /ws so WebSocket upgrades reach the API service"})
	case status >= http.StatusInternalServerError:
		r.add(checkResult{check: check, status: statusFail, detail: fmt.Sprintf("%s answered %d: the load balancer could not reach or upgrade /ws", wsURL, status),
			fix: "check ingress or Gateway WebSocket upgrade annotations, proxy timeouts, and ingress.allowFrom"})
	default:
		r.pass(check, fmt.Sprintf("%s reached (answered %d)", wsURL, status))
	}
}

type rolloutList struct {
	Items []rolloutItem `json:"items"`
}

// rolloutItem is a Deployment, StatefulSet or DaemonSet of a rolloutList.
type rolloutItem struct {
	Kind     string `json:"kind"`
	Metadata struct {
		Name        string            `json:"name"`
		Generation  int64             `json:"generation"`
		Labels      map[string]string `json:"labels"`
		Annotations map[string]string `json:"annotations"`
	} `json:"metadata"`
	Spec struct {
		Replicas *int `json:"replicas"`
	} `json:"spec"`
	Status struct {
		ObservedGeneration     int64  `json:"observedGeneration"`
		Replicas               int    `json:"replicas"`
		ReadyReplicas          int    `json:"readyReplicas"`
		UpdatedReplicas        int    `json:"updatedReplicas"`
		DesiredNumberScheduled int    `json:"desiredNumberScheduled"`
		NumberReady            int    `json:"numberReady"`
		NumberAvailable        int    `json:"numberAvailable"`
		UpdatedNumberScheduled int    `json:"updatedNumberScheduled"`
		CurrentRevision        string `json:"currentRevision"`
		UpdateRevision         string `json:"updateRevision"`
	} `json:"status"`
}

// rolloutProblems lists the workloads that have not rolled out their
// current spec to every replica or eligible node.
func rolloutProblems(list rolloutList) []string {
	var problems []string
	for _, item := range list.Items {
		s := item.Status
		if item.Kind == "DaemonSet" {
			want := s.DesiredNumberScheduled
			if s.ObservedGeneration < item.Metadata.Generation || s.UpdatedNumberScheduled < want || s.NumberAvailable < want {
				problems = append(problems, fmt.Sprintf("daemonset/%s %d/%d ready, %d available, %d updated", item.Metadata.Name, s.NumberReady, want, s.NumberAvailable, s.UpdatedNumberScheduled))
			}
			continue
		}

		want := 1
		if item.Spec.Replicas != nil {
			want = *item.Spec.Replicas
		}
		if item.Kind == "StatefulSet" && want == 0 && storesData(item.Metadata.Name) {
			problems = append(problems, fmt.Sprintf("statefulset/%s is scaled to 0, so nothing that needs it can work", item.Metadata.Name))
			continue
		}
		revisionPending := item.Kind == "StatefulSet" && s.UpdateRevision != "" && s.CurrentRevision != s.UpdateRevision
		if s.ObservedGeneration < item.Metadata.Generation || s.UpdatedReplicas < want || s.ReadyReplicas < want || s.Replicas > want || revisionPending {
			problems = append(problems, fmt.Sprintf("%s/%s %d/%d ready, %d updated", strings.ToLower(item.Kind), item.Metadata.Name, s.ReadyReplicas, want, s.UpdatedReplicas))
		}
	}
	return problems
}

// storesData reports the StatefulSet of the PostgreSQL or the object store of a
// release, which always has a replica.
func storesData(statefulSet string) bool {
	return strings.HasSuffix(statefulSet, "-postgresql") || strings.HasSuffix(statefulSet, "-minio")
}

// openRollouts lists the workloads of list that are not ready. When the
// vulnerability database only waits for its first import, it is left out of the
// returned list and problems, and importing tells how far the import is.
func openRollouts(ctx context.Context, k *kube, list rolloutList) (rest rolloutList, problems []string, importing string) {
	problems = rolloutProblems(list)
	if len(problems) == 0 {
		return list, nil, ""
	}
	progress, ok := releaseVulnDataHold(ctx, k)
	if !ok {
		return list, problems, ""
	}

	vulnDatabase := name(k.release, vulnDatabaseComponent)
	rest.Items = slices.DeleteFunc(slices.Clone(list.Items), func(item rolloutItem) bool {
		return item.Kind == "Deployment" && item.Metadata.Name == vulnDatabase
	})
	return rest, rolloutProblems(rest), progress
}

func checkRollout(ctx context.Context, k *kube, r *report) {
	var list rolloutList
	if err := k.getRelease(ctx, &list, "deployment,statefulset,daemonset"); err != nil {
		r.fail("rollout", err.Error())
		return
	}
	list, problems, importing := openRollouts(ctx, k, list)
	if len(problems) > 0 {
		r.add(checkResult{check: "rollout", status: statusFail, detail: strings.Join(problems, "; "), fix: "nullify selfhosted status shows why; nullify selfhosted logs <component>"})
		return
	}
	if importing != "" {
		r.add(checkResult{check: "rollout", status: statusWarn,
			detail: fmt.Sprintf("%d Deployments, StatefulSets and DaemonSets rolled out; deployment/%s is ready when the first vulnerability data import ends (%s)", len(list.Items), name(k.release, vulnDatabaseComponent), importing),
			fix:    vulnDataWaitNote})
	}
	if importing == "" {
		r.pass("rollout", fmt.Sprintf("%d Deployments, StatefulSets and DaemonSets rolled out", len(list.Items)))
	}
	for _, item := range list.Items {
		if item.Kind == "DaemonSet" && item.Metadata.Name == name(k.release, "alloy") && item.Status.DesiredNumberScheduled == 0 {
			r.warn("alloy", "no eligible nodes for log and telemetry collection")
		}
	}
}

// The rows of the workloads that the values render. A stopped workload has its
// own row, because the row rollout starts the rollback of an upgrade.
const (
	expectedWorkloadsCheck = "expected workloads"
	stoppedWorkloadsCheck  = "stopped workloads"
)

// checkWorkloadFacts compares the workloads that the chart published with those
// of the cluster: each one exists, and none is stopped.
func checkWorkloadFacts(ctx context.Context, k *kube, values *chartValues, r *report) {
	facts := values.facts.Workloads
	if len(facts) == 0 {
		r.notChecked(expectedWorkloadsCheck, "the chart does not list its workloads", upgradeForFacts)
		return
	}
	var list rolloutList
	if err := k.getJSON(ctx, &list, "deployment,statefulset,daemonset,cronjob", "--selector", releaseSelector(k.release)); err != nil {
		r.fail(expectedWorkloadsCheck, err.Error())
		return
	}
	r.add(expectedWorkloadsResult(facts, list))
	r.add(stoppedWorkloadsResult(k, facts, list, values.Advanced.Maintenance.Mode))
}

// matches reports the object of a workload. The name of a versioned worker ends
// with its build, so its component names it.
func (f workloadFact) matches(item rolloutItem) bool {
	if !strings.EqualFold(item.Kind, f.Kind) {
		return false
	}
	return item.Metadata.Name == f.Name || f.Versioned && item.Metadata.Labels["app.kubernetes.io/component"] == f.Component
}

func expectedWorkloadsResult(facts []workloadFact, list rolloutList) checkResult {
	var missing []string
	for _, fact := range facts {
		if !slices.ContainsFunc(list.Items, fact.matches) {
			missing = append(missing, fact.Kind+"/"+fact.Name)
		}
	}
	if len(missing) > 0 {
		return checkResult{check: expectedWorkloadsCheck, status: statusFail, detail: "missing: " + strings.Join(missing, ", "),
			fix: "nullify selfhosted upgrade with the same values renders them again"}
	}
	return checkResult{check: expectedWorkloadsCheck, status: statusPass, detail: fmt.Sprintf("%d exist", len(facts))}
}

// stoppedWorkloadsResult finds the workloads with 0 replicas. One that the values
// want to run is a failure; one that the values or a maintenance operation of the
// CLI stopped is a warning.
func stoppedWorkloadsResult(k *kube, facts []workloadFact, list rolloutList, mode string) checkResult {
	var faults, fixes, held, planned []string
	for _, fact := range facts {
		i := slices.IndexFunc(list.Items, func(item rolloutItem) bool { return item.Metadata.Name == fact.Name && fact.matches(item) })
		if i < 0 || list.Items[i].Spec.Replicas == nil || *list.Items[i].Spec.Replicas > 0 {
			continue
		}
		workload := fact.Kind + "/" + fact.Name
		switch {
		case list.Items[i].Metadata.Annotations[replicasAnnotation] != "":
			held = append(held, workload)
		case fact.Replicas != nil && *fact.Replicas == 0:
			planned = append(planned, workload)
		default:
			wanted := 1
			if fact.Replicas != nil {
				wanted = *fact.Replicas
			}
			faults = append(faults, workload)
			fixes = append(fixes, k.kubectlHint(fmt.Sprintf("scale %s --replicas=%d", workload, wanted)))
		}
	}

	warn := checkResult{check: stoppedWorkloadsCheck, status: statusWarn}
	switch {
	case len(faults) > 0:
		return checkResult{check: stoppedWorkloadsCheck, status: statusFail, detail: "scaled to 0, and the values want them to run: " + strings.Join(faults, ", "), fix: strings.Join(fixes, "; ")}
	case len(held) > 0:
		warn.detail, warn.fix = "a maintenance operation stopped "+strings.Join(held, ", "), "nullify selfhosted maintenance status"
	case len(planned) > 0 && mode != "":
		warn.detail, warn.fix = fmt.Sprintf("%s: %s keeps %d workloads at 0", maintenanceModeValue, mode, len(planned)), leaveMode+" starts them"
	case len(planned) > 0:
		warn.detail = "the values keep at 0: " + strings.Join(planned, ", ")
	default:
		return checkResult{check: stoppedWorkloadsCheck, status: statusPass, detail: "none"}
	}
	return warn
}

// cronJobProblems lists suspended CronJobs and runs that failed, missed
// their scheduled time or exceeded their deadline. It does not check the
// key rotation CronJob: the chart suspends it, and the operator starts each
// step with kubectl create job --from. A CronJob that suspended itself when
// its work was complete is healthy.
func cronJobProblems(list cronJobList, now time.Time) []string {
	return cronJobProblemsFor(list, now, false)
}

func cronJobProblemsFor(list cronJobList, now time.Time, upgrading bool) []string {
	var problems []string
	for _, item := range list.Items {
		if component := item.Metadata.Labels["app.kubernetes.io/component"]; component == "keys" || component == backfillComponent {
			continue
		}
		if upgrading && item.Metadata.Annotations[suspendAnnotation] != "" {
			continue
		}
		s := item.Status
		deadline := time.Duration(item.Spec.JobTemplate.Spec.ActiveDeadlineSeconds) * time.Second
		switch {
		case item.Spec.Suspend && suspendsItself(item.Metadata) && item.Metadata.Annotations[suspendAnnotation] == "":
		case item.Spec.Suspend:
			problems = append(problems, item.Metadata.Name+" is suspended")
		case len(s.Active) > 0:
			if s.LastScheduleTime == nil {
				continue
			}
			if deadline > 0 && now.Sub(*s.LastScheduleTime) > deadline+jobPendingLimit {
				problems = append(problems, fmt.Sprintf("%s has an active run past its %s deadline", item.Metadata.Name, deadline))
			}
		case s.LastScheduleTime != nil && (s.LastSuccessfulTime == nil || s.LastSuccessfulTime.Before(*s.LastScheduleTime)):
			detail := item.Metadata.Name + " last run at " + s.LastScheduleTime.UTC().Format(time.RFC3339) + " did not succeed"
			if s.LastSuccessfulTime != nil {
				detail += " (last success " + s.LastSuccessfulTime.UTC().Format(time.RFC3339) + ")"
			}
			problems = append(problems, detail)
		default:
			anchor, _ := time.Parse(time.RFC3339, item.Metadata.CreationTimestamp)
			if s.LastScheduleTime != nil && s.LastScheduleTime.After(anchor) {
				anchor = *s.LastScheduleTime
			}
			if resumedAt, err := time.Parse(time.RFC3339, item.Metadata.Annotations[resumedAtAnnotation]); err == nil && resumedAt.After(anchor) {
				anchor = resumedAt
			}
			if anchor.IsZero() {
				continue
			}
			next, err := cronJobNext(item.Spec.Schedule, item.Spec.TimeZone, anchor)
			if err != nil {
				problems = append(problems, fmt.Sprintf("%s cannot check its next run: %v", item.Metadata.Name, err))
			} else if now.Sub(next) > jobPendingLimit {
				problems = append(problems, item.Metadata.Name+" missed its run at "+next.UTC().Format(time.RFC3339))
			}
		}
	}
	return problems
}

// firstImportCronJob matches the name of the first import CronJob, which newer
// charts end with the key of the import.
var firstImportCronJob = regexp.MustCompile(`-vulndb-first-import(-[0-9a-f]{8,})?$`)

// suspendsItself reports a CronJob that suspends itself when its work is
// complete: the first vulnerability data import and the data backfill.
func suspendsItself(metadata objectMeta) bool {
	return metadata.Annotations["nullify.io/suspends-itself"] == "true" ||
		metadata.Labels["app.kubernetes.io/component"] == "backfill" || firstImportCronJob.MatchString(metadata.Name)
}

func cronJobNext(schedule, zone string, after time.Time) (time.Time, error) {
	if zone == "" {
		return time.Time{}, errors.New("the CronJob has no explicit time zone")
	}
	location := time.UTC
	if zone != "Etc/UTC" {
		var err error
		location, err = time.LoadLocation(zone)
		if err != nil {
			return time.Time{}, fmt.Errorf("read time zone %q: %w", zone, err)
		}
	}
	parsed, err := cron.ParseStandard(schedule)
	if err != nil {
		return time.Time{}, fmt.Errorf("read schedule %q: %w", schedule, err)
	}
	next := parsed.Next(after.In(location))
	if next.IsZero() {
		return time.Time{}, fmt.Errorf("schedule %q has no next run", schedule)
	}
	return next, nil
}

func checkCronJobs(ctx context.Context, k *kube, now time.Time, r *report) {
	checkCronJobsFor(ctx, k, now, false, r)
}

func checkCronJobsFor(ctx context.Context, k *kube, now time.Time, upgrading bool, r *report) {
	var list cronJobList
	if err := k.getJSON(ctx, &list, "cronjob", "--selector", releaseSelector(k.release)); err != nil {
		r.fail("cron jobs", err.Error())
		return
	}
	if problems := cronJobProblemsFor(list, now, upgrading); len(problems) > 0 {
		name, _, _ := strings.Cut(problems[0], " ")
		r.add(checkResult{check: "cron jobs", status: statusWarn, detail: strings.Join(problems, "; "),
			fix: "nullify selfhosted logs " + name + " shows why its last run failed; nullify selfhosted maintenance status shows the operation that suspended a CronJob and how to end it"})
		return
	}
	var running, waiting, succeeded int
	var oldestSuccess time.Time
	for _, item := range list.Items {
		if last := item.Status.LastSuccessfulTime; last != nil && (oldestSuccess.IsZero() || last.Before(oldestSuccess)) {
			oldestSuccess = *last
		}
		switch {
		case len(item.Status.Active) > 0:
			running++
		case item.Status.LastScheduleTime == nil:
			waiting++
		default:
			succeeded++
		}
	}
	detail := fmt.Sprintf("%d last runs succeeded, %d running, %d waiting for their first run", succeeded, running, waiting)
	if !oldestSuccess.IsZero() {
		detail += "; oldest last success " + oldestSuccess.UTC().Format(time.RFC3339)
	}
	r.pass("cron jobs", detail)
}

// pullSecretFix writes new image pull Secrets of the release with the licence credential. A Secret that expired
// while nothing refreshed it stops every new Pod, also the refresh CronJob, so only this command recovers it.
const pullSecretFix = "nullify selfhosted registry pull-secret refresh --apply"

// pullSecretLate is the time before the end of a registry login when a refresh is overdue. A login lasts one
// hour, and the chart allows at most 45 minutes between two refreshes.
const pullSecretLate = 10 * time.Minute

// checkPullCredentials reads the type and expiration of the managed image pull Secrets, and compares the copies of
// the image pull Secrets of the customer.
func checkPullCredentials(ctx context.Context, k *kube, values *chartValues, now time.Time, r *report) {
	checkPullSecretCopies(ctx, k, values, r)
	credentials := values.Advanced.Images.PullCredentials
	if !credentials.Enabled {
		return
	}

	secret := firstNonEmpty(credentials.SecretName, name(k.release, "registry"))
	namespaces := pullSecretNamespaces(k.namespace, values.jobsNamespace(k.namespace), values)
	expirationPath := strings.ReplaceAll(registrycred.ExpiresAtAnnotation, ".", `\.`)
	projection := `--output=jsonpath={.type}{"|"}{.metadata.annotations.` + expirationPath + `}`
	for _, namespace := range namespaces {
		check := "image pull credentials (" + namespace + ")"
		ref := "Secret " + namespace + "/" + secret
		out, err := k.in(namespace).kubectlIn(ctx, "get", "secret", secret, "--ignore-not-found", projection)
		if err != nil {
			r.add(checkResult{check: check, status: statusFail, detail: "could not read " + ref + " metadata", remedy: remedyPullSecret})
			continue
		}

		secretType, expiration, _ := strings.Cut(strings.TrimSpace(string(out)), "|")
		expiresAt, parseErr := time.Parse(time.RFC3339, expiration)
		result := checkResult{check: check, status: statusFail,
			fix: pullSecretFix, remedy: remedyPullSecret}
		switch {
		case secretType == "":
			result.detail = ref + " is missing"
		case secretType != registrycred.SecretType:
			result.detail = ref + " must be a " + registrycred.SecretType + " Secret"
		case parseErr != nil:
			result.detail = ref + " needs a valid " + registrycred.ExpiresAtAnnotation + " annotation"
		case !expiresAt.After(now):
			result.detail = ref + " expired at " + expiresAt.UTC().Format(time.RFC3339)
		case expiresAt.Sub(now) < pullSecretLate:
			result.status = statusWarn
			result.detail = ref + " expires at " + expiresAt.UTC().Format(time.RFC3339) + " and its refresh is overdue: after that, no new Pod can pull an image"
		default:
			r.pass(check, ref+" expires at "+expiresAt.UTC().Format(time.RFC3339))
			continue
		}
		r.add(result)
	}
}

type podList struct {
	Items []pod `json:"items"`
}

type pod struct {
	Metadata struct {
		Name              string            `json:"name"`
		Namespace         string            `json:"namespace"`
		UID               string            `json:"uid"`
		ResourceVersion   string            `json:"resourceVersion"`
		Labels            map[string]string `json:"labels"`
		CreationTimestamp time.Time         `json:"creationTimestamp"`
		DeletionTimestamp *time.Time        `json:"deletionTimestamp"`
		OwnerReferences   []podOwner        `json:"ownerReferences"`
	} `json:"metadata"`
	Spec struct {
		NodeName string `json:"nodeName"`
		Volumes  []struct {
			Name                  string `json:"name"`
			PersistentVolumeClaim *struct {
				ClaimName string `json:"claimName"`
			} `json:"persistentVolumeClaim"`
		} `json:"volumes"`
		Containers []struct {
			Name         string `json:"name"`
			VolumeMounts []struct {
				Name      string `json:"name"`
				MountPath string `json:"mountPath"`
			} `json:"volumeMounts"`
		} `json:"containers"`
	} `json:"spec"`
	Status struct {
		Phase                 string            `json:"phase"`
		StartTime             *time.Time        `json:"startTime"`
		Conditions            []podCondition    `json:"conditions"`
		InitContainerStatuses []containerStatus `json:"initContainerStatuses"`
		ContainerStatuses     []containerStatus `json:"containerStatuses"`
	} `json:"status"`
}

// startedContainers reports a Pod that no init container holds back: each one
// succeeded, or runs beside the other containers, or the Pod ended.
func (p pod) startedContainers() bool {
	return p.Status.Phase == "Succeeded" || p.Status.Phase == "Failed" ||
		slices.ContainsFunc(p.Status.Conditions, func(c podCondition) bool { return c.Type == "Initialized" && c.Status == "True" })
}

// background reports a Pod of a Job that no workload waits for. The
// workloads wait for the migrations.
func (p pod) background() bool {
	return p.ofJob() && !strings.HasPrefix(p.Metadata.Labels["app.kubernetes.io/component"], "migrate")
}

func (p pod) ofJob() bool {
	for _, owner := range p.Metadata.OwnerReferences {
		if owner.Kind == "Job" {
			return true
		}
	}
	return false
}

type podOwner struct {
	Kind       string `json:"kind"`
	UID        string `json:"uid"`
	Controller bool   `json:"controller"`
}

type podCondition struct {
	Type               string    `json:"type"`
	Status             string    `json:"status"`
	Reason             string    `json:"reason"`
	Message            string    `json:"message"`
	LastTransitionTime time.Time `json:"lastTransitionTime"`
}

type containerStatus struct {
	Name         string `json:"name"`
	Image        string `json:"image"`
	Ready        bool   `json:"ready"`
	RestartCount int    `json:"restartCount"`
	State        struct {
		Waiting *struct {
			Reason  string `json:"reason"`
			Message string `json:"message"`
		} `json:"waiting"`
		Running *struct {
			StartedAt time.Time `json:"startedAt"`
		} `json:"running"`
		Terminated *endedRun `json:"terminated"`
	} `json:"state"`
	LastState struct {
		Terminated *endedRun `json:"terminated"`
	} `json:"lastState"`
}

// endedRun is a run of a container that ended.
type endedRun struct {
	ExitCode   int       `json:"exitCode"`
	Reason     string    `json:"reason"`
	Message    string    `json:"message"`
	FinishedAt time.Time `json:"finishedAt"`
}

// describe gives the exit code and the cause, without credentials: the
// termination message, else the reason that Kubernetes gives.
func (e endedRun) describe() string {
	text := fmt.Sprintf("exit code %d", e.ExitCode)
	cause := cmp.Or(lastError(string(redactBundleOutput([]byte(e.Message)))), e.Reason)
	if cause != "" {
		text += ": " + truncate(cell(cause), 240)
	}
	return text
}

// crashLoop reports a container in CrashLoopBackOff.
func (c containerStatus) crashLoop() bool {
	return c.State.Waiting != nil && c.State.Waiting.Reason == "CrashLoopBackOff"
}

// failure returns the last run of the container that ended when it failed, or
// nil.
func (c containerStatus) failure() *endedRun {
	last := cmp.Or(c.State.Terminated, c.LastState.Terminated)
	if last == nil || last.ExitCode == 0 {
		return nil
	}
	return last
}

func releasePods(ctx context.Context, k *kube) (podList, error) {
	var pods podList
	err := k.getRelease(ctx, &pods, "pods")
	return pods, err
}

// crashLoopResult fails when a container of the release is in
// CrashLoopBackOff, or when the last run of an init container failed and the Pod
// waits for it.
func crashLoopResult(pods podList) checkResult {
	var failing, fixes []string
	status := statusWarn
	add := func(p pod, container containerStatus, detail string) {
		if !p.background() {
			status = statusFail
		}
		previous := "--previous "
		if container.State.Terminated != nil {
			previous = ""
		}
		failing = append(failing, detail)
		fixes = append(fixes, fmt.Sprintf("nullify selfhosted logs %s -- %s-c %s",
			cmp.Or(p.Metadata.Labels["app.kubernetes.io/component"], p.Metadata.Name), previous, container.Name))
	}
	for _, p := range pods.Items {
		for _, container := range p.Status.InitContainerStatuses {
			last := container.failure()
			if !container.crashLoop() && (last == nil || p.startedContainers()) {
				continue
			}

			detail := p.Metadata.Name + " init container " + container.Name + " failed"
			if container.crashLoop() {
				detail = p.Metadata.Name + " init container " + container.Name + " in CrashLoopBackOff"
			}
			if last != nil {
				detail += " (" + last.describe() + ")"
			}
			add(p, container, detail)
		}
		for _, container := range p.Status.ContainerStatuses {
			if container.crashLoop() {
				add(p, container, p.Metadata.Name+"/"+container.Name+" in CrashLoopBackOff")
			}
		}
	}

	if len(failing) > 0 {
		return checkResult{check: "crash loops", status: status, detail: strings.Join(failing, ", "),
			fix: strings.Join(slices.Compact(fixes), "; ") + " shows the last crash"}
	}
	return checkResult{check: "crash loops", status: statusPass, detail: "no container in CrashLoopBackOff"}
}

// temporalCheck and aiProvidersCheck are rows of checkToolbox.
const (
	temporalCheck    = "temporal"
	aiProvidersCheck = "ai providers"
)

// checkToolbox runs the checks from inside the cluster in one toolbox Pod with
// the configuration of the api: the k8s-preflight checks of PostgreSQL, the
// migrations and the buckets, the sign-ins of the database roles, what the
// database tells of the release, the AI providers and the TCP reach of Temporal.
// Without pods it names the rows that it leaves out.
func checkToolbox(ctx context.Context, k *kube, values *chartValues, o releaseCheckOptions, r *report) {
	if !o.pods {
		rows := []string{databaseCheck, blobCheck, signInCheck, alertsCheck, errorReportsCheck, sandboxStartsCheck, tokenExpiryCheck, temporalCheck}
		if values.AI.Enabled {
			rows = append(rows, aiProvidersCheck)
		}
		if o.inCluster {
			rows = append(rows, "in-cluster dependencies")
		}
		for _, row := range rows {
			r.notChecked(row, "--no-pods", "run doctor without --no-pods")
		}
		return
	}
	box, err := startToolboxMode(ctx, k, values, toolboxWorkload)
	if err != nil {
		r.add(checkResult{check: "toolbox Pod", status: statusFail, detail: err.Error(),
			fix: "nullify selfhosted status; the toolbox Pod runs the schema-runner image of the api Deployment. When no Pod may be created, run nullify selfhosted doctor --no-pods"})
		if o.inCluster {
			probeInstalledIssuer(ctx, k, values, r)
		}
		return
	}
	defer box.stop(ctx)

	probeKubeAPI(ctx, k, box, values, r)
	groups := []string{"postgres", blobFeatures}
	if o.inCluster {
		groups = append(groups, blobSample)
	}
	for _, result := range databaseResults(runPreflightChecks(ctx, box, values, groups)) {
		r.add(result)
	}
	checkRoleSignIns(ctx, k, box, values, r)
	checkAlerts(ctx, box, values, r)
	checkErrorReports(ctx, box, values, r)
	checkSandboxStarts(ctx, box, values, r)
	checkTokenExpiry(ctx, box, values.tenants(), r)

	if values.AI.Enabled {
		out, err := box.output(ctx, "/usr/local/bin/llm-preflight")
		r.add(llmPreflightResult(out, err))
	}

	checkTemporal(ctx, box, values.facts.TemporalAddress, r)
	if o.inCluster {
		probeInstalledIssuer(ctx, k, values, r)
		probeDependencies(ctx, k, box, values, r)
		checkObjectStorePaths(ctx, k, values, r)
	}
}

func checkTemporal(ctx context.Context, box *toolbox, address string, r *report) {
	host, port, err := hostPort(address)
	if err == nil {
		_, err = box.dial(ctx, host, port)
	}
	if errors.Is(err, ErrConnectionLost) {
		r.add(dialNotTested(temporalCheck, address, err))
		return
	}
	if err != nil {
		r.add(checkResult{check: temporalCheck, status: statusFail, detail: "no TCP connection to " + address + ": " + err.Error(),
			fix: "nullify selfhosted logs temporal-frontend; with advanced.temporal.mode external check the address, the firewall and the NetworkPolicy egress"})
		return
	}
	r.pass(temporalCheck, "TCP "+address+" reachable")
}

// preflightLine is one line of k8s-preflight -format json.
type preflightLine struct {
	Check  string `json:"check"`
	Status string `json:"status"`
	Detail string `json:"detail"`
	Fix    string `json:"fix"`
}

// preflightResults reads the JSON lines of k8s-preflight. A nonzero exit
// without a failed check or an unreadable result stream fails the check.
func preflightResults(out []byte, runErr error) []checkResult {
	var results []checkResult
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var parsed preflightLine
		if err := json.Unmarshal([]byte(line), &parsed); err != nil {
			results = append(results, checkResult{check: "k8s-preflight", status: statusFail, detail: "unreadable output: " + line})
			continue
		}
		status := map[string]string{"pass": statusPass, "warn": statusWarn, "fail": statusFail, "skip": statusSkip}[parsed.Status]
		if status == "" {
			status = statusFail
			parsed.Detail = fmt.Sprintf("unknown status %q: %s", parsed.Status, parsed.Detail)
		}
		if status == statusSkip && strings.HasPrefix(parsed.Detail, "not checked") {
			status = statusNotChecked
		}
		results = append(results, checkResult{check: parsed.Check, status: status, detail: parsed.Detail, fix: parsed.Fix})
	}
	const retryPreflight = "check the toolbox Pod events, then rerun nullify selfhosted health"
	if err := scanner.Err(); err != nil {
		return append(results, checkResult{check: "k8s-preflight", status: statusFail,
			detail: "read check output: " + err.Error(), fix: retryPreflight})
	}
	if errors.Is(runErr, ErrTimeout) {
		return append(results, checkResult{check: "k8s-preflight", status: statusFail,
			detail: "the checks in the Pod did not end in " + execLimit.String() + ": an address that they need does not answer, for example the outbound proxy, the database or the object store",
			fix:    "check that the firewall and the network policies let the Pods reach the database, the object store and the proxy: advanced.networkPolicy.allowedEgressCIDRs has their private addresses"})
	}
	if len(results) == 0 {
		detail := "printed no check"
		if runErr != nil {
			detail = runErr.Error()
		}
		return []checkResult{{check: "k8s-preflight", status: statusFail, detail: detail,
			fix: "check the toolbox Pod events and verify the schema-runner image includes k8s-preflight"}}
	}
	if runErr != nil && !slices.ContainsFunc(results, func(result checkResult) bool { return result.status == statusFail }) {
		return append(results, checkResult{check: "k8s-preflight", status: statusFail,
			detail: "probe did not complete: " + runErr.Error(), fix: retryPreflight})
	}
	return results
}

func lastLines(out []byte, count int) string {
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	return strings.Join(lines[max(0, len(lines)-count):], " ")
}

func llmPreflightResult(out []byte, runErr error) checkResult {
	const check = aiProvidersCheck
	if runErr != nil {
		return checkResult{check: check, status: statusFail, detail: strings.TrimSpace(lastLines(out, 3) + " " + runErr.Error()),
			fix: "check the API key Secrets and the egress to the provider; nullify selfhosted doctor --in-cluster"}
	}
	var skipped []string
	for line := range strings.SplitSeq(string(out), "\n") {
		provider, result, ok := strings.Cut(strings.TrimSpace(line), ": ")
		if ok && strings.HasPrefix(provider, "provider ") && strings.HasPrefix(result, "not checked: ") {
			skipped = append(skipped, provider+": "+result)
		}
	}
	if len(skipped) > 0 {
		return checkResult{check: check, status: statusNotChecked, detail: strings.Join(skipped, "; ")}
	}
	return checkResult{check: check, status: statusPass, detail: lastLines(out, 1)}
}

// checkTemporalNamespace checks that the Temporal namespace exists, from the
// namespace hook Job of the last install or upgrade.
func checkTemporalNamespace(ctx context.Context, k *kube, values *chartValues, r *report) {
	t := values.Advanced.Temporal
	check := "temporal namespace"
	if t.Mode == "external" && !t.External.CreateNamespace {
		r.skip(check, "advanced.temporal.external.createNamespace is false: the namespace of your Temporal is not checked")
		return
	}
	var jobs jobList
	if err := k.getJSON(ctx, &jobs, "jobs", "--selector", releaseSelector(k.release)+",app.kubernetes.io/component=temporal-namespace"); err != nil {
		r.fail(check, err.Error())
		return
	}
	if len(jobs.Items) == 0 && t.Mode == "external" {
		r.pass(check, "the namespace Job of the last upgrade is removed one day after it completed; a failed namespace Job fails the upgrade")
		return
	}
	if len(jobs.Items) == 0 {
		r.add(checkResult{check: check, status: statusWarn, detail: "no namespace Job of the last install or upgrade", fix: "nullify selfhosted upgrade runs it again"})
		return
	}
	latest := slices.MaxFunc(jobs.Items, func(a, b job) int {
		return strings.Compare(a.Metadata.CreationTimestamp, b.Metadata.CreationTimestamp)
	})
	if latest.Status.Succeeded == 0 {
		r.add(checkResult{check: check, status: statusFail, detail: "the namespace Job " + latest.Metadata.Name + " did not complete",
			fix: "nullify selfhosted logs temporal-namespace"})
		return
	}
	r.pass(check, t.Namespace+" exists (namespace Job of the last upgrade)")
}

// vulnReadyz is the /readyz report of the vulnerability database matcher.
type vulnReadyz struct {
	Status  string `json:"status"`
	Syncers []struct {
		Name    string `json:"name"`
		Healthy bool   `json:"healthy"`
		DataAge string `json:"data_age"`
		Error   string `json:"error"`
	} `json:"syncers"`
	Sources []struct {
		Name     string    `json:"name"`
		Healthy  bool      `json:"healthy"`
		DataAsOf time.Time `json:"data_as_of"`
		Error    string    `json:"error"`
	} `json:"sources"`
	EnrichmentSources []struct {
		Name    string `json:"name"`
		Healthy bool   `json:"healthy"`
		Error   string `json:"error"`
	} `json:"enrichment_sources"`
	// VendorSources are the vendor distribution feeds that recorded an
	// import. They do not change Status.
	VendorSources []vendorFeed `json:"vendor_sources"`
	// ReleaseIndex is what the signed release index says about the installed
	// release. It is nil for an install that keeps no index.
	ReleaseIndex *releaseNotice `json:"release_index"`
}

// releaseNotice is what the signed release index that the install keeps says
// about the installed release. The install verifies the signature.
type releaseNotice struct {
	Signature string    `json:"signature"`
	ReadAt    time.Time `json:"read_at"`
	Problem   string    `json:"problem"`
	Withdrawn string    `json:"withdrawn"`
	// SecurityFix is true when a newer release has a security fix, also when
	// that release is withdrawn.
	SecurityFix bool `json:"security_fix"`
	// SecurityFixVersion is the release to upgrade to for the fix. It is empty
	// when each release with the fix is withdrawn and none replaces it yet.
	SecurityFixVersion string `json:"security_fix_version"`
}

// securityFix says which security fix the installed release does not have.
func (n releaseNotice) securityFix() string {
	if n.SecurityFixVersion != "" {
		return "a newer release has a security fix, upgrade to " + cell(n.SecurityFixVersion)
	}
	return "a newer release had a security fix but is withdrawn, and no release replaces it yet"
}

// releaseNoticeMaxAge is the age of the index after which no notice in it
// says nothing about the release.
const releaseNoticeMaxAge = 14 * 24 * time.Hour

// result warns about a withdrawn release and a newer security fix. The
// release continues to run, so neither is a failure. A known notice stays at
// any age of the index.
func (n releaseNotice) result(now time.Time) checkResult {
	return n.resultFor(now, false)
}

func (n releaseNotice) resultFor(now time.Time, bundleMode bool) checkResult {
	const check = "release notices"
	read := "release index never read"
	if !n.ReadAt.IsZero() {
		read = "release index read " + n.ReadAt.UTC().Format(time.RFC3339)
	}
	if n.Problem != "" {
		read += "; the last read failed: " + cell(n.Problem)
	}
	upgrade := "nullify selfhosted upgrade shows the path to a newer release"
	refresh := "correct the cause of the failed read, for example the egress to the distribution service, and the daily CronJob vulndb-release-index reads the index again"
	firstRead := "the first read comes with the next daily run of the CronJob vulndb-release-index"
	if bundleMode {
		refresh = "import the newest offline bundle with nullify selfhosted vulndata import; the CronJob vulndb-bundle reads the index on its schedule"
		firstRead = "import an offline bundle with nullify selfhosted vulndata import; the CronJob vulndb-bundle reads the index on its schedule"
	}
	switch {
	case (n.Signature == "" || n.Signature == "missing") && n.ReadAt.IsZero() && n.Problem == "":
		return checkResult{check: check, status: statusWarn, detail: "not known whether the release is withdrawn or a newer one has a security fix; " + read, fix: firstRead}
	case n.Signature != "verified":
		return checkResult{check: check, status: statusWarn, detail: "not known whether the release is withdrawn or a newer one has a security fix: no verified release index; " + read, fix: refresh}
	case n.Withdrawn != "" && n.SecurityFix:
		return checkResult{check: check, status: statusWarn, detail: fmt.Sprintf("the release is withdrawn: %s; %s; %s", cell(n.Withdrawn), n.securityFix(), read), fix: upgrade}
	case n.Withdrawn != "":
		return checkResult{check: check, status: statusWarn, detail: fmt.Sprintf("the release is withdrawn: %s; %s", cell(n.Withdrawn), read), fix: upgrade}
	case n.SecurityFix && n.SecurityFixVersion == "":
		return checkResult{check: check, status: statusWarn, detail: n.securityFix() + "; " + read, fix: "nullify selfhosted update check shows when a new release is available"}
	case n.SecurityFix:
		return checkResult{check: check, status: statusWarn, detail: n.securityFix() + "; " + read, fix: upgrade}
	case now.Sub(n.ReadAt) > releaseNoticeMaxAge:
		return checkResult{check: check, status: statusWarn, detail: "not known whether the release is withdrawn or a newer one has a security fix: the index is older than 14 days; " + read, fix: refresh}
	}
	return checkResult{check: check, status: statusPass, detail: "not withdrawn, no newer release with a security fix; " + read}
}

// vendorFeed is a vendor distribution feed of the /readyz report. A feed
// that is not healthy has an Error, and FailingSince when its imports fail;
// FinishedAt, its last
// success, is zero for a feed that was never imported. Gaps are the
// advisories that the last success left out because the vendor does not
// serve them.
type vendorFeed struct {
	Name         string    `json:"name"`
	Healthy      bool      `json:"healthy"`
	FinishedAt   time.Time `json:"finished_at"`
	FailingSince time.Time `json:"failing_since"`
	Error        string    `json:"error"`
	Gaps         *struct {
		MissingAdvisories []string `json:"missing_advisories"`
	} `json:"gaps"`
}

// result says which findings a failing feed holds back. The scans run without
// the feed, so it is a warning.
func (f vendorFeed) result() checkResult {
	return f.resultFor(false)
}

func (f vendorFeed) resultFor(bundleMode bool) checkResult {
	failing := "not healthy"
	missing := "the last import is unknown"
	if !f.FailingSince.IsZero() {
		failing = "failing since " + f.FailingSince.UTC().Format(time.RFC3339)
		missing = "never imported, so its findings are missing"
	}
	if !f.FinishedAt.IsZero() {
		missing = "last imported " + f.FinishedAt.UTC().Format(time.RFC3339) + ", so newer findings of it are missing"
	}
	fix := "correct the cause, for example the egress to the feed; the CronJob vulndb-" + f.Name + " tries again on its schedule"
	if bundleMode {
		fix = "check the CronJob vulndb-bundle in nullify selfhosted status or import a newer offline bundle with nullify selfhosted vulndata import"
	}
	return checkResult{check: "vulnerability feed " + f.Name, status: statusWarn,
		detail: fmt.Sprintf("%s, %s. Cause: %s", failing, missing, firstNonEmpty(cell(f.Error), "not recorded")),
		fix:    fix}
}

// staleVulnDataFix is the fix of old vulnerability data for both values of
// advanced.vulnDatabase.toolData.source.
const staleVulnDataFix = "with offline bundles, get the newest one with nullify selfhosted vulndata download and import it with nullify selfhosted vulndata import; " +
	"else check the refresh CronJobs (vulndb-*) in nullify selfhosted status. Dependency and container scans report a gap while the data is older than 48 hours"

const staleVulnDataBundleFix = "get the newest offline bundle with nullify selfhosted vulndata download and import it with nullify selfhosted vulndata import; " +
	"check the CronJob vulndb-bundle in nullify selfhosted status. Dependency and container scans report a gap while the data is older than 48 hours"

// vulnDatabaseResult judges the matcher's /readyz report: unhealthy fails,
// degraded (stale enrichment feeds) warns.
func vulnDatabaseResult(report vulnReadyz) checkResult {
	return vulnDatabaseResultFor(report, false)
}

func vulnDatabaseResultFor(report vulnReadyz, bundleMode bool) checkResult {
	var stale, fresh []string
	for _, syncer := range report.Syncers {
		if syncer.Healthy {
			fresh = append(fresh, syncer.Name+" "+syncer.DataAge)
		} else {
			stale = append(stale, syncer.Name+": "+syncer.Error)
		}
	}
	for _, source := range report.Sources {
		if source.Healthy {
			fresh = append(fresh, source.Name+" of "+source.DataAsOf.UTC().Format(time.RFC3339))
		} else {
			stale = append(stale, source.Name+": "+source.Error)
		}
	}
	for _, source := range report.EnrichmentSources {
		if !source.Healthy {
			stale = append(stale, source.Name+": "+source.Error)
		}
	}
	result := vulnDataStatus(report.Status, fresh, stale, bundleMode)
	for _, feed := range report.VendorSources {
		if feed.Gaps != nil {
			result.detail += fmt.Sprintf("; coverage gap: %s left out %d advisories that the vendor does not serve (%s)",
				feed.Name, len(feed.Gaps.MissingAdvisories), strings.Join(feed.Gaps.MissingAdvisories, ", "))
		}
	}
	return result
}

func vulnDataStatus(status string, fresh, stale []string, bundleMode bool) checkResult {
	fix := "nullify selfhosted logs vuln-database; check the refresh CronJobs (vulndb-*) in nullify selfhosted status"
	importingFix := "the vulndb-first-import Job imports the data; scans wait for it. Progress: nullify selfhosted vulndata status"
	staleFix := staleVulnDataFix
	if bundleMode {
		fix = "nullify selfhosted logs vuln-database; check the CronJob vulndb-bundle in nullify selfhosted status or import a bundle with nullify selfhosted vulndata import"
		importingFix = "the vulndb-bundle Job imports the data; scans wait for it. Progress: nullify selfhosted vulndata status"
		staleFix = staleVulnDataBundleFix
	}
	switch status {
	case "ok":
		if len(fresh) == 0 {
			return checkResult{check: "vulnerability data", status: statusWarn, detail: "the matcher reports no source, so the age of the data is unknown", fix: fix}
		}
		return checkResult{check: "vulnerability data", status: statusPass, detail: "fresh: " + strings.Join(fresh, ", ")}
	case "importing":
		return checkResult{check: "vulnerability data", status: statusWarn, detail: "importing: " + strings.Join(stale, "; "),
			fix: importingFix}
	case "degraded":
		return checkResult{check: "vulnerability data", status: statusWarn, detail: "stale: " + strings.Join(stale, "; "), fix: staleFix}
	}
	return checkResult{check: "vulnerability data", status: statusFail, detail: status + ": " + strings.Join(stale, "; "), fix: fix}
}

func isVulnDataBundleMode(ctx context.Context, k *kube) bool {
	_, raw, err := installedValues(ctx, k)
	if err != nil {
		return false
	}
	source, _ := lookupValue(raw, []string{"advanced", "vulnDatabase", "toolData", "source"})
	return source == "bundle"
}

func checkVulnDatabase(ctx context.Context, k *kube, r *report) {
	checkVulnDatabaseWithProgress(ctx, k, r)
}

func checkVulnDatabaseWithProgress(ctx context.Context, k *kube, r *report) (bool, map[string]importProgress) {
	bundleMode := isVulnDataBundleMode(ctx, k)
	status, body, err := getForwarded(ctx, k, "svc/"+name(k.release, "vuln-database"), "8080", "/readyz")
	if err != nil {
		r.fail("vulnerability data", err.Error())
		return bundleMode, nil
	}
	if status != http.StatusOK && status != http.StatusServiceUnavailable {
		r.fail("vulnerability data", fmt.Sprintf("/readyz answered %d", status))
		return bundleMode, nil
	}
	var report vulnReadyz
	if err := json.Unmarshal(body, &report); err != nil {
		r.fail("vulnerability data", "unreadable /readyz: "+err.Error())
		return bundleMode, nil
	}
	progress, _ := parseImportProgress(body)
	result := vulnDatabaseResultFor(report, bundleMode)
	if result.status != statusPass {
		var pods podList
		if err := k.getJSON(ctx, &pods, "pods", "--selector", releaseSelector(k.release)+",app.kubernetes.io/component=vulndb-refresh"); err == nil {
			if p := firstImportProgressFor(pods, k.release, bundleMode); p != "" {
				result.detail += "; first import: " + p
			}
			now := time.Now()
			if state, err := readFirstImportFor(ctx, k, pods, now, bundleMode); err == nil && state.failures > 0 {
				if len(state.sources) == 0 {
					result.detail = "no import runs: " + strings.TrimPrefix(result.detail, "importing: ")
				}
				failed := state.resultForMode(now, false, bundleMode)
				result.detail += "; first import: " + state.unfinished(now)
				result.fix = failed.fix
				if failed.status == statusFail {
					result.status = statusFail
				}
			}
		}
	}
	r.add(result)
	for _, feed := range report.VendorSources {
		if !feed.Healthy {
			r.add(feed.resultFor(bundleMode))
		}
	}
	if report.ReleaseIndex != nil {
		r.add(report.ReleaseIndex.resultFor(time.Now(), bundleMode))
	}
	return bundleMode, progress
}

var platformInitContainers = []string{"ca-bundle", "wait-for-schema"}

// firstImportProgress describes the newest Pod of the first import Job of
// release: the sources (the dbrefresh containers) that finished, that run,
// and that wait. It is empty when no such Pod runs.
func firstImportProgress(pods podList, release string) string {
	return firstImportProgressFor(pods, release, false)
}

func firstImportProgressFor(pods podList, release string, bundleMode bool) string {
	var newest *pod
	for i := range pods.Items {
		p := &pods.Items[i]
		if !isVulnImportJob(p.jobName(), release, bundleMode) || p.Status.Phase != "Pending" && p.Status.Phase != "Running" {
			continue
		}
		if newest == nil || p.Metadata.CreationTimestamp.After(newest.Metadata.CreationTimestamp) {
			newest = p
		}
	}
	if newest == nil {
		return ""
	}

	var done, running, waiting []string
	for _, c := range append(slices.Clone(newest.Status.InitContainerStatuses), newest.Status.ContainerStatuses...) {
		switch {
		case slices.Contains(platformInitContainers, c.Name):
		case c.State.Terminated != nil && c.State.Terminated.ExitCode == 0:
			done = append(done, c.Name)
		case c.State.Running != nil:
			running = append(running, fmt.Sprintf("%s (since %s)", c.Name, c.State.Running.StartedAt.UTC().Format(time.RFC3339)))
		default:
			waiting = append(waiting, c.Name)
		}
	}
	var parts []string
	if len(running) > 0 {
		parts = append(parts, "running "+strings.Join(running, ", "))
	}
	if len(waiting) > 0 {
		parts = append(parts, "waiting "+strings.Join(waiting, ", "))
	}
	if len(done) > 0 {
		parts = append(parts, "done "+strings.Join(done, ", "))
	}
	return strings.Join(parts, "; ")
}

// keyedImportRelease is how much of the release name the chart keeps in the
// name of a first import CronJob with a key, so that its Jobs have a valid
// name.
const keyedImportRelease = 23

// isFirstImportJob reports whether job is the first import Job of release.
// The CronJob <release>-vulndb-first-import, or with the hex digits of its key
// at the end, names its Jobs with the digits of their schedule time. An older chart has one Job, <release>-vulndb-refresh, cut
// to 52 characters, then a dash and 10 hex characters of a digest of its Pod.
func isFirstImportJob(job, release string) bool {
	run, found := strings.CutPrefix(job, name(release, "vulndb-first-import")+"-")
	if !found {
		run, found = strings.CutPrefix(job, strings.TrimSuffix(release[:min(len(release), keyedImportRelease)], "-")+"-vulndb-first-import-")
	}
	if found {
		if key, rest, keyed := strings.Cut(run, "-"); keyed && len(key) >= 8 && strings.Trim(key, "0123456789abcdef") == "" {
			run = rest
		}
		return run != "" && strings.Trim(run, "0123456789") == ""
	}
	base := name(release, "vulndb-refresh")
	if len(base) > 52 {
		base = strings.TrimSuffix(base[:52], "-")
	}
	digest, found := strings.CutPrefix(job, base+"-")
	return found && len(digest) == 10 && strings.Trim(digest, "0123456789abcdef") == ""
}

// isBundleImportJob reports whether job is a Job of the vulndb-bundle CronJob,
// either <release>-vulndb-bundle-<ts> or keyed with 8 hex digits.
func isBundleImportJob(job, release string) bool {
	run, found := strings.CutPrefix(job, name(release, "vulndb-bundle")+"-")
	if !found {
		run, found = strings.CutPrefix(job, strings.TrimSuffix(release[:min(len(release), keyedImportRelease)], "-")+"-vulndb-bundle-")
	}
	if !found {
		return false
	}
	if key, rest, keyed := strings.Cut(run, "-"); keyed && len(key) >= 8 && strings.Trim(key, "0123456789abcdef") == "" {
		run = rest
	}
	return run != "" && strings.Trim(run, "0123456789") == ""
}

func isVulnImportJob(job, release string, bundleMode bool) bool {
	if isFirstImportJob(job, release) {
		return true
	}
	return bundleMode && isBundleImportJob(job, release)
}

func checkAIGateway(ctx context.Context, k *kube, r *report) {
	const check = "ai gateway"
	var config manifestObject
	if err := k.getJSON(ctx, &config, "configmap", name(k.release, "config")); err != nil {
		r.fail(check, fmt.Sprintf("read the release configuration: %v", err))
		return
	}
	if config.Data["BROKER_VENDOR_URL"] == "" {
		r.skip(check, "the chart does not configure a broker token vendor")
		return
	}

	status, body, err := getForwarded(ctx, k, "deployment/"+name(k.release, "ai-gateway"), "8081", "/public-key")
	switch {
	case err != nil:
		r.add(checkResult{check: check, status: statusFail, detail: err.Error(), fix: "nullify selfhosted logs ai-gateway"})
	case status != http.StatusOK:
		r.add(checkResult{check: check, status: statusFail, detail: fmt.Sprintf("token vendor /public-key answered %d: %s", status, cell(string(body))), fix: "nullify selfhosted logs ai-gateway"})
	default:
		r.pass(check, "token vendor /public-key ok")
	}
}

// errNoForward means that kubectl opened no tunnel to the release, so nothing is
// known about the server.
var errNoForward = errors.New("no tunnel to the release")

// wantsHTTPS is the answer of a Go server with TLS to a request without it.
const wantsHTTPS = "Client sent an HTTP request to an HTTPS server"

// getForwarded sends a GET through a port-forward to a release object. A server
// with the internal TLS gets the request again over TLS.
func getForwarded(ctx context.Context, k *kube, target, port, path string) (int, []byte, error) {
	address, stop, err := portForward(ctx, k, target, port)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %w", errNoForward, err)
	}
	defer stop()
	status, body, err := getLocal(ctx, "http://"+address+path)
	if status == http.StatusBadRequest && strings.Contains(string(body), wantsHTTPS) {
		status, body, err = getLocal(ctx, "https://"+address+path)
	}
	if err != nil {
		return 0, nil, fmt.Errorf("GET %s on %s: %w", path, target, err)
	}
	return status, body, nil
}

// getLocal sends a GET to the local end of a port-forward. The Kubernetes API
// proves which Pod is at the other end, and the certificate names the Service and
// not this address, so the certificate is not checked.
func getLocal(ctx context.Context, address string) (int, []byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return 0, nil, err
	}
	transport := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // the tunnel ends in the Pod that the Kubernetes API selected
	response, err := (&http.Client{Timeout: 30 * time.Second, Transport: transport}).Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	return response.StatusCode, body, err
}

// Sources of a certificate: what renews it.
const (
	sourceCertManager = "certManager"
	sourceCNPG        = "cloudnativepg"
	sourceNullify     = "nullify"
	sourceCustomer    = "customer"
)

// certificateRenewal is when a certificate that still has not been renewed gets
// a warning, and how to renew it.
type certificateRenewal struct {
	limit time.Duration
	fix   string
}

// certificateRenewals has a renewal for each source. The limit of a controller is
// shorter than the time before the end at which it renews: cert-manager renews the
// Temporal certificates 15 days before the end.
var certificateRenewals = map[string]certificateRenewal{
	sourceCertManager: {limit: 10 * 24 * time.Hour, fix: "kubectl describe certificate and kubectl describe certificaterequest show why cert-manager did not renew it"},
	sourceCNPG:        {limit: 7 * 24 * time.Hour, fix: "the log of the CloudNativePG operator shows why it did not renew it"},
	sourceNullify: {limit: 30 * 24 * time.Hour,
		fix: "delete the Secret, make a new one with nullify selfhosted secrets init --apply, and restart the workloads of the release: it does not answer until they run again"},
	sourceCustomer: {limit: 30 * 24 * time.Hour, fix: "renew the certificate, and replace the old one"},
}

// errNoCertificatePEM is the error of a file without a certificate.
var errNoCertificatePEM = errors.New("no PEM certificate")

// pemCertificates returns each certificate of a PEM file.
func pemCertificates(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, errNoCertificatePEM
	}
	return certs, nil
}

func endsFirst(a, b *x509.Certificate) int { return a.NotAfter.Compare(b.NotAfter) }

// certificateResult judges a certificate by its expiry and by what renews it.
func certificateResult(check string, cert *x509.Certificate, source string, now time.Time) checkResult {
	renewal := certificateRenewals[source]
	left := cert.NotAfter.Sub(now)
	detail := fmt.Sprintf("%s expires %s", firstNonEmpty(cert.Subject.CommonName, cert.Subject.String()), cert.NotAfter.UTC().Format(time.DateOnly))
	switch {
	case left <= 0:
		return checkResult{check: check, status: statusFail, detail: detail + " (expired)", fix: renewal.fix}
	case left < renewal.limit:
		return checkResult{check: check, status: statusWarn, detail: fmt.Sprintf("%s (%d days left)", detail, int(left.Hours()/24)), fix: renewal.fix}
	}
	return checkResult{check: check, status: statusPass, detail: detail}
}

// caBundleResult judges the CAs of a bundle. An ended CA next to a valid one is
// usual while a CA is replaced, so it is a warning.
func caBundleResult(check string, cas []*x509.Certificate, source string, now time.Time) checkResult {
	result := certificateResult(check, slices.MinFunc(cas, endsFirst), source, now)
	if last := slices.MaxFunc(cas, endsFirst); result.status == statusFail && last.NotAfter.After(now) {
		result.status = statusWarn
		result.detail += "; another CA of the bundle is valid until " + last.NotAfter.UTC().Format(time.DateOnly)
		result.fix = "remove the expired CA when no server uses a certificate that it signed"
	}
	return result
}

// checkCertificates checks each certificate that the release serves or uses: those
// of its Ingresses, else the ones that its hosts serve, those of the servers inside
// the cluster, and the CAs that it trusts.
func checkCertificates(ctx context.Context, k *kube, values *chartValues, now time.Time, r *report) {
	const check = "certificates"
	before := len(r.results)
	secrets := slices.Clone(values.facts.TLSSecrets)
	if values.facts.TLSSecrets == nil {
		r.notChecked(check, "the chart does not list the Secrets with a certificate", upgradeForFacts)
	}
	if values.Ingress.Mode == "ingress" && values.TLS.Mode != "upstream" {
		ingress, err := ingressCertificates(ctx, k, values)
		if err != nil {
			r.fail("ingress certificate", err.Error())
		}
		secrets = append(secrets, ingress...)
	} else {
		checkServedCertificates(ctx, k.opts.network(), values, now, r)
	}

	slices.SortStableFunc(secrets, func(a, b tlsSecretFact) int { return strings.Compare(a.Secret, b.Secret) })
	for _, secret := range secrets {
		checkCertificateSecret(ctx, k, secret, now, r)
	}
	checkTrustedCAs(ctx, k, values, now, r)
	if len(r.results) == before {
		r.skip(check, "the release has no certificate of its own")
	}
}

// ingressCertificateSource is what renews the certificate of the public hosts.
func (v *chartValues) ingressCertificateSource() string {
	if v.TLS.Mode == "certManager" {
		return sourceCertManager
	}
	return sourceCustomer
}

// ingressCertificates are the TLS Secrets of the Ingresses of the release.
func ingressCertificates(ctx context.Context, k *kube, values *chartValues) ([]tlsSecretFact, error) {
	var ingresses struct {
		Items []struct {
			Spec struct {
				TLS []struct {
					SecretName string `json:"secretName"`
				} `json:"tls"`
			} `json:"spec"`
		} `json:"items"`
	}
	if err := k.getJSON(ctx, &ingresses, "ingress", "--selector", releaseSelector(k.release)); err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for _, ingress := range ingresses.Items {
		for _, tls := range ingress.Spec.TLS {
			if tls.SecretName != "" {
				names[tls.SecretName] = true
			}
		}
	}
	var secrets []tlsSecretFact
	for _, secret := range sortedKeys(names) {
		secrets = append(secrets, tlsSecretFact{Secret: secret, Keys: []string{"tls.crt"}, Use: "Ingress", Source: values.ingressCertificateSource()})
	}
	return secrets, nil
}

func checkCertificateSecret(ctx context.Context, k *kube, secret tlsSecretFact, now time.Time, r *report) {
	var object struct {
		Data map[string]string `json:"data"`
	}
	if err := k.getJSON(ctx, &object, "secret", secret.Secret); err != nil {
		r.add(checkResult{check: "certificate " + secret.Secret, status: statusFail, detail: secret.Use + ": " + err.Error(), fix: certificateRenewals[secret.Source].fix})
		return
	}
	for _, key := range secret.Keys {
		check := "certificate " + secret.Secret + " " + key
		data, err := base64.StdEncoding.DecodeString(object.Data[key])
		if err != nil {
			r.fail(check, err.Error())
			continue
		}
		certs, err := pemCertificates(data)
		switch {
		case err != nil:
			r.fail(check, err.Error())
		case key == "ca.crt":
			r.add(caBundleResult(check, certs, secret.Source, now))
		default:
			r.add(certificateResult(check, slices.MinFunc(certs, endsFirst), secret.Source, now))
		}
	}
}

// checkTrustedCAs checks the CAs of advanced.trust.
func checkTrustedCAs(ctx context.Context, k *kube, values *chartValues, now time.Time, r *report) {
	add := func(option, bundle string) {
		check := "certificate " + option
		cas, err := pemCertificates([]byte(bundle))
		if err != nil {
			r.fail(check, err.Error())
			return
		}
		r.add(caBundleResult(check, cas, sourceCustomer, now))
	}
	trust := values.Advanced.Trust
	if trust.CABundle != "" {
		add("advanced.trust.caBundle", trust.CABundle)
	}
	if trust.CAConfigMap == "" {
		return
	}

	const option = "advanced.trust.caConfigMap"
	var object struct {
		Data map[string]string `json:"data"`
	}
	if err := k.getJSON(ctx, &object, "configmap", trust.CAConfigMap); err != nil {
		r.fail("certificate "+option, err.Error())
		return
	}
	add(option, strings.Join(mapValues(object.Data), "\n"))
}

// pendingJobs names the Job Pods that are Pending too long. A Pod that cannot
// start, such as one whose image does not pull, is stuck; every other one
// waits for capacity, which a busy small cluster does on its own.
func pendingJobs(pods podList, now time.Time) (stuck, waiting []string) {
	for _, p := range pods.Items {
		age := now.Sub(p.Metadata.CreationTimestamp)
		if p.Status.Phase != "Pending" || p.Metadata.DeletionTimestamp != nil || age <= jobPendingLimit {
			continue
		}
		entry := fmt.Sprintf("%s (%s)", firstNonEmpty(p.Metadata.Labels["job-name"], p.Metadata.Name), age.Round(time.Minute))
		if reason := startFailure(p); reason != "" {
			stuck = append(stuck, entry+": "+reason)
			continue
		}
		waiting = append(waiting, entry)
	}
	return stuck, waiting
}

// startFailure returns the reason why a container of the Pod cannot start, or
// "" when the Pod only waits.
func startFailure(p pod) string {
	for _, c := range slices.Concat(p.Status.InitContainerStatuses, p.Status.ContainerStatuses) {
		if c.State.Waiting != nil && !slices.Contains([]string{"", "ContainerCreating", "PodInitializing"}, c.State.Waiting.Reason) {
			return c.State.Waiting.Reason
		}
	}
	return ""
}

func checkPendingJobs(ctx context.Context, k *kube, values *chartValues, now time.Time, r *report) {
	var pods podList
	namespace := values.jobsNamespace(k.namespace)
	out, err := k.kubectl(ctx, "get", "pods", "--namespace", namespace, "--field-selector", "status.phase=Pending", "-o", "json")
	if err == nil {
		err = json.Unmarshal(out, &pods)
	}
	if err != nil {
		r.fail("pending jobs", err.Error())
		return
	}
	stuck, waiting := pendingJobs(pods, now)
	if len(stuck) > 0 {
		r.add(checkResult{check: "pending jobs", status: statusFail, detail: "cannot start in " + namespace + ": " + strings.Join(stuck, ", "),
			fix: k.in(namespace).kubectlHint("describe pod <Pod>") + " shows why: image pull, Secret or RuntimeClass"})
		return
	}
	if len(waiting) > 0 {
		r.add(checkResult{check: "pending jobs", status: statusWarn, detail: "waiting over 10 minutes in " + namespace + ": " + strings.Join(waiting, ", "),
			fix: "add nodes, or lower advanced.jobs.maxConcurrent; " + k.in(namespace).kubectlHint("describe pod <Pod>") + " shows what a Pod waits for (capacity, ResourceQuota or a volume)"})
		return
	}
	r.pass("pending jobs", "no Job Pod in "+namespace+" pending over 10 minutes")
}

// volumeResult judges a volume by the share of its capacity in use.
func volumeResult(check string, used, capacity uint64) checkResult {
	if capacity == 0 {
		return checkResult{check: check, status: statusWarn, detail: "capacity unknown"}
	}
	ratio := float64(used) / float64(capacity)
	detail := fmt.Sprintf("%.0f%% used (%s of %s)", ratio*100, gib(used), gib(capacity))
	fix := "set a larger size for this volume in the values and run nullify selfhosted upgrade: it changes nothing and prints the steps that grow the volume"
	switch {
	case ratio >= volumeFailRatio:
		return checkResult{check: check, status: statusFail, detail: detail, fix: fix}
	case ratio >= volumeWarnRatio:
		return checkResult{check: check, status: statusWarn, detail: detail, fix: fix}
	}
	return checkResult{check: check, status: statusPass, detail: detail}
}

func gib(bytes uint64) string {
	return fmt.Sprintf("%.1fGi", float64(bytes)/(1<<30))
}

// kubeletSummary is the part of the kubelet stats summary that names volume
// usage.
type kubeletSummary struct {
	Pods []struct {
		Volume []struct {
			CapacityBytes uint64 `json:"capacityBytes"`
			UsedBytes     uint64 `json:"usedBytes"`
			PVCRef        *struct {
				Name      string `json:"name"`
				Namespace string `json:"namespace"`
			} `json:"pvcRef"`
		} `json:"volume"`
	} `json:"pods"`
}

// checkVolumes reads the usage of every PVC of the release Pods from the
// kubelet stats of their nodes through the API server proxy. For a claim without
// stats, it asks a container that mounts it.
func checkVolumes(ctx context.Context, k *kube, pods podList, r *report) {
	claims := map[string]bool{}
	nodes := map[string]bool{}
	for _, p := range pods.Items {
		if p.Status.Phase == "Succeeded" || p.Status.Phase == "Failed" || cmp.Or(p.Metadata.Namespace, k.namespace) != k.namespace {
			continue
		}
		for _, volume := range p.Spec.Volumes {
			if volume.PersistentVolumeClaim == nil {
				continue
			}
			claims[volume.PersistentVolumeClaim.ClaimName] = true
			if p.Spec.NodeName != "" {
				nodes[p.Spec.NodeName] = true
			}
		}
	}
	if len(claims) == 0 {
		r.skip("volumes", "no PVC in the release")
		return
	}

	var problems []string
	for _, node := range sortedKeys(nodes) {
		out, err := k.kubectl(ctx, "get", "--raw", "/api/v1/nodes/"+node+"/proxy/stats/summary")
		var summary kubeletSummary
		if err == nil {
			err = json.Unmarshal(out, &summary)
		}
		if err != nil {
			problems = append(problems, "the kubelet stats of node "+node+": "+err.Error())
			continue
		}
		for _, p := range summary.Pods {
			for _, volume := range p.Volume {
				if volume.PVCRef == nil || volume.PVCRef.Namespace != k.namespace || !claims[volume.PVCRef.Name] {
					continue
				}
				delete(claims, volume.PVCRef.Name)
				r.add(volumeResult("volume "+volume.PVCRef.Name, volume.UsedBytes, volume.CapacityBytes))
			}
		}
	}

	sizes := claimSizes(ctx, k, claims)
	for _, claim := range sortedKeys(claims) {
		used, capacity, err := mountedUsage(ctx, k, pods, claim)
		if err != nil {
			problems = append(problems, claim+": "+err.Error())
			continue
		}
		delete(claims, claim)
		result := volumeResult("volume "+claim, used, capacity)
		if size := sizes[claim]; size > 0 && capacity > size+size/10 {
			result.detail += fmt.Sprintf("; the claim is %s, and the volume shares the disk of its node", gib(size))
			result.fix = "free or add disk space on the node of this volume"
		}
		r.add(result)
	}
	if len(claims) > 0 {
		r.notChecked("volumes not read", "the use of "+strings.Join(sortedKeys(claims), ", ")+" is not known: "+strings.Join(problems, "; "),
			"watch them with the tools of your storage; your account reads the use with get on nodes/proxy or create on pods/exec")
	}
}

// claimSizes returns the capacity of the claims. It is empty when the claims
// cannot be read: only a note about a shared disk needs it.
func claimSizes(ctx context.Context, k *kube, claims map[string]bool) map[string]uint64 {
	if len(claims) == 0 {
		return nil
	}
	var list struct {
		Items []struct {
			Metadata objectMeta `json:"metadata"`
			Status   struct {
				Capacity map[string]string `json:"capacity"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := k.getJSON(ctx, &list, "persistentvolumeclaims"); err != nil {
		return nil
	}
	sizes := map[string]uint64{}
	for _, item := range list.Items {
		if size, err := parseMemory(item.Status.Capacity["storage"]); err == nil && size > 0 {
			sizes[item.Metadata.Name] = uint64(size)
		}
	}
	return sizes
}

var errNotMounted = errors.New("no running container mounts it")

// mountedUsage asks a running container that mounts claim for the use of its file
// system.
func mountedUsage(ctx context.Context, k *kube, pods podList, claim string) (used, capacity uint64, err error) {
	pod, container, path := pods.mountOf(claim)
	if pod == "" {
		return 0, 0, errNotMounted
	}
	out, err := k.execOutput(ctx, pod, container, "df", "-Pk", path)
	if err != nil {
		return 0, 0, err
	}
	return parseDF(out)
}

// mountOf returns a running container that mounts claim, and the path.
func (l podList) mountOf(claim string) (pod, container, path string) {
	for _, p := range l.Items {
		volumes := map[string]bool{}
		for _, volume := range p.Spec.Volumes {
			if volume.PersistentVolumeClaim != nil && volume.PersistentVolumeClaim.ClaimName == claim {
				volumes[volume.Name] = true
			}
		}
		for _, c := range p.Spec.Containers {
			running := slices.ContainsFunc(p.Status.ContainerStatuses, func(s containerStatus) bool { return s.Name == c.Name && s.State.Running != nil })
			for _, mount := range c.VolumeMounts {
				if running && volumes[mount.Name] {
					return p.Metadata.Name, c.Name, mount.MountPath
				}
			}
		}
	}
	return "", "", ""
}

// parseDF reads the use of the file system in the last line of df -Pk.
func parseDF(out []byte) (used, capacity uint64, err error) {
	fields := strings.Fields(lastLines(out, 1))
	if len(fields) < 6 {
		return 0, 0, fmt.Errorf("%w: df printed %q", ErrCommand, cell(string(out)))
	}
	blocks, blocksErr := strconv.ParseUint(fields[1], 10, 64)
	usedBlocks, usedErr := strconv.ParseUint(fields[2], 10, 64)
	if err := errors.Join(blocksErr, usedErr); err != nil {
		return 0, 0, fmt.Errorf("read the output of df: %w", err)
	}
	return usedBlocks << 10, blocks << 10, nil
}

// checkGitMirror checks that the router of the git mirror exists and that each
// shard is ready. checkVolumes reads the volumes of the shards.
func checkGitMirror(ctx context.Context, k *kube, r *report) {
	const check = "gitmirror"
	router := name(k.release, "gitmirror-router")
	out, err := k.kubectlIn(ctx, "get", "deployment", router, "--ignore-not-found", "--output=name")
	if err != nil {
		r.fail(check, err.Error())
		return
	}
	if strings.TrimSpace(string(out)) == "" {
		r.skip(check, "not installed")
		return
	}

	var shards rolloutItem
	if err := k.getJSON(ctx, &shards, "statefulset", name(k.release, "gitmirror-shard")); err != nil {
		r.fail(check, err.Error())
		return
	}
	wanted := 1
	if shards.Spec.Replicas != nil {
		wanted = *shards.Spec.Replicas
	}
	detail := fmt.Sprintf("%d of %d shards ready", shards.Status.ReadyReplicas, wanted)
	if shards.Status.ReadyReplicas < max(wanted, 1) {
		r.add(checkResult{check: check, status: statusFail, detail: detail, fix: "nullify selfhosted logs gitmirror-shard"})
		return
	}
	r.pass(check, detail)
}
