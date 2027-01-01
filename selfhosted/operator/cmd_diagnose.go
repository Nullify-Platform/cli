package operator

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/nullify-platform/cli/selfhosted/redact"
)

// Event is one Kubernetes event of the release namespaces.
type Event struct {
	Namespace string    `json:"namespace"`
	Type      string    `json:"type"`
	Reason    string    `json:"reason"`
	Object    string    `json:"object"`
	Message   string    `json:"message"`
	Count     int       `json:"count"`
	LastSeen  time.Time `json:"lastSeen"`
}

type eventList struct {
	Items []struct {
		Metadata struct {
			Namespace string `json:"namespace"`
		} `json:"metadata"`
		Type           string `json:"type"`
		Reason         string `json:"reason"`
		Message        string `json:"message"`
		Count          int    `json:"count"`
		LastTimestamp  string `json:"lastTimestamp"`
		EventTime      string `json:"eventTime"`
		InvolvedObject struct {
			Kind string `json:"kind"`
			Name string `json:"name"`
		} `json:"involvedObject"`
	} `json:"items"`
}

// PodProblem is a pod of the release that is not ready, with the end of the
// log of its failing container.
type PodProblem struct {
	Namespace string   `json:"namespace"`
	Pod       string   `json:"pod"`
	Component string   `json:"component,omitempty"`
	Reasons   []string `json:"reasons"`
	// Log is the end of the log of the container that is not ready, of its
	// last run that ended when it restarts, with credentials redacted.
	Log []string `json:"log,omitempty"`
}

// Diagnosis is the data of diagnose. The health checks are the checks of
// the envelope.
type Diagnosis struct {
	Pods   []PodProblem `json:"pods"`
	Events []Event      `json:"events"`
	// Errors are the reads of the cluster that failed. The pods and events
	// are then not complete.
	Errors []string `json:"errors,omitempty"`
}

func diagnoseCommand(s *settings) *cobra.Command {
	since := time.Hour
	logLines := 30
	cmd := &cobra.Command{
		Use:   "diagnose",
		Short: "Run the health checks and explain each pod that is not ready, with recent warnings",
		Long: "diagnose runs the checks of nullify selfhosted health, then lists each pod of the release that is not ready\n" +
			"with its reasons and the end of the log of its container that is not ready (credentials redacted), and the\n" +
			"warning events of the release namespaces in --since. It changes nothing and exits 1 when a check fails.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			ctx, stop := interruptible(cmd.Context())
			defer stop()
			if values, _, err := installedValues(ctx, k); err == nil {
				k = k.withJobs(values)
			} else if jobs := jobsNamespaceOf(ctx, k); jobs != k.namespace {
				copyK := *k
				copyK.jobsNamespace = jobs
				k = &copyK
			}
			checksErr := healthCheck(ctx, k)
			if interruption(ctx) != nil {
				return checksErr
			}

			diagnosis := diagnose(ctx, k, s.now().Add(-since), logLines)
			if err := checksInterrupted(ctx); err != nil {
				return err
			}
			if err := emit(cmd, diagnosis, func(w io.Writer) error { return printDiagnosis(w, diagnosis) }); err != nil {
				return err
			}
			if len(diagnosis.Errors) > 0 {
				return errors.Join(checksErr, fmt.Errorf("%w: %s", ErrDiagnosisIncomplete, strings.Join(diagnosis.Errors, "; ")))
			}
			return checksErr
		},
	}
	cmd.Flags().DurationVar(&since, "since", since, "window of the warning events")
	cmd.Flags().IntVar(&logLines, "log-lines", logLines, "log lines of each failing container")
	return cmd
}

// diagnose reads the pods of the release that are not ready and the warning
// events since since. It records each read that fails in Errors.
func diagnose(ctx context.Context, k *kube, since time.Time, logLines int) Diagnosis {
	diagnosis := Diagnosis{Pods: []PodProblem{}, Events: []Event{}}
	if pods, err := releasePods(ctx, k); err != nil {
		diagnosis.Errors = append(diagnosis.Errors, "read the pods: "+err.Error())
	} else {
		seen := map[string]bool{}
		for _, p := range pods.Items {
			seen[p.Metadata.Namespace+"/"+p.Metadata.Name] = true
		}
		jobNamespaces := []string{}
		if k.jobsNamespace != "" {
			jobNamespaces = append(jobNamespaces, k.jobsNamespace)
		}
		recipeNS := k.namespace + "-recipe-sandbox"
		if !slices.Contains(jobNamespaces, recipeNS) && recipeNS != k.namespace {
			if _, nsErr := k.kubectl(ctx, "get", "namespace", recipeNS, "--output=name"); nsErr == nil {
				jobNamespaces = append(jobNamespaces, recipeNS)
			}
		}
		for _, ns := range jobNamespaces {
			var jobPods podList
			if err := k.in(ns).getJSON(ctx, &jobPods, "pods", "--selector", jobOwnerLabel+"="+k.release); err == nil {
				for _, p := range jobPods.Items {
					if p.Metadata.Namespace == "" {
						p.Metadata.Namespace = ns
					}
					key := p.Metadata.Namespace + "/" + p.Metadata.Name
					if !seen[key] {
						seen[key] = true
						pods.Items = append(pods.Items, p)
					}
				}
			}
		}
		diagnosis.Pods = podProblems(ctx, k, pods, logLines)
	}
	events, err := releaseEvents(ctx, k, since, true)
	if err != nil {
		diagnosis.Errors = append(diagnosis.Errors, "read the events: "+err.Error())
	}
	diagnosis.Events = events
	return diagnosis
}

// podProblems returns the pods that are not ready, with their reasons and the
// end of the log of the container that is not ready.
func podProblems(ctx context.Context, k *kube, pods podList, logLines int) []PodProblem {
	problems := []PodProblem{}
	for _, p := range pods.Items {
		if p.Status.Phase == "Succeeded" || podReady(p) {
			continue
		}
		problem := PodProblem{Namespace: p.Metadata.Namespace, Pod: p.Metadata.Name, Component: p.Metadata.Labels["app.kubernetes.io/component"], Reasons: []string{}}
		for _, status := range append(append([]containerStatus{}, p.Status.InitContainerStatuses...), p.Status.ContainerStatuses...) {
			if status.State.Waiting != nil {
				problem.Reasons = append(problem.Reasons, status.Name+": "+strings.TrimSpace(status.State.Waiting.Reason+" "+status.State.Waiting.Message))
			}
			for _, ended := range []*endedRun{status.State.Terminated, status.LastState.Terminated} {
				if !status.Ready && ended != nil && ended.ExitCode != 0 {
					problem.Reasons = append(problem.Reasons, fmt.Sprintf("%s: the run ended with exit code %d %s", status.Name, ended.ExitCode, ended.Reason))
				}
			}
		}
		for _, condition := range p.Status.Conditions {
			if condition.Status != "True" && condition.Message != "" {
				problem.Reasons = append(problem.Reasons, condition.Type+": "+condition.Message)
			}
		}
		for i, reason := range problem.Reasons {
			problem.Reasons[i] = redact.Text(reason)
		}
		if len(problem.Reasons) == 0 {
			problem.Reasons = append(problem.Reasons, "phase "+p.Status.Phase)
		}
		if failing, previous := failingContainer(p); failing.Name != "" && logLines > 0 {
			log, err := containerLog(ctx, k, p, failing.Name, logLines, previous)
			if err == nil && len(log) == 0 && !previous && failing.LastState.Terminated != nil {
				log, err = containerLog(ctx, k, p, failing.Name, logLines, true)
			}
			if err != nil {
				problem.Reasons = append(problem.Reasons, failing.Name+": read the log: "+redact.Text(err.Error()))
			}
			problem.Log = log
		}
		problems = append(problems, problem)
	}
	return problems
}

// containerLog returns the end of the log of a container, with credentials
// redacted.
func containerLog(ctx context.Context, k *kube, p pod, container string, logLines int, previous bool) ([]string, error) {
	args := []string{"logs", p.Metadata.Name, "-c", container, fmt.Sprintf("--tail=%d", logLines), "--limit-bytes=65536"}
	if previous {
		args = append(args, "--previous")
	}
	out, err := k.in(p.Metadata.Namespace).kubectlIn(ctx, args...)
	if err != nil {
		return nil, err
	}
	return lines(bytes.TrimSpace(redactBundleOutput(out))), nil
}

// failingContainer returns the container whose log says why the Pod is not
// ready, and whether that is the log of its previous run: the first one that
// failed, else the first one that runs and is not ready.
func failingContainer(p pod) (failing containerStatus, previous bool) {
	var running containerStatus
	for _, status := range slices.Concat(p.Status.InitContainerStatuses, p.Status.ContainerStatuses) {
		switch {
		case status.State.Waiting != nil && status.LastState.Terminated != nil:
			return status, true
		case status.State.Terminated != nil && status.State.Terminated.ExitCode != 0:
			return status, false
		case status.State.Running != nil && !status.Ready && running.Name == "":
			running = status
		}
	}
	return running, false
}

func podReady(p pod) bool {
	for _, condition := range p.Status.Conditions {
		if condition.Type == "Ready" {
			return condition.Status == "True"
		}
	}
	return false
}

func printDiagnosis(w io.Writer, d Diagnosis) error {
	_, _ = fmt.Fprintln(w)
	for _, failure := range d.Errors {
		_, _ = fmt.Fprintf(w, "Not complete: %s\n", failure)
	}
	if len(d.Pods) == 0 && len(d.Errors) == 0 {
		_, _ = fmt.Fprintln(w, "Every pod of the release is ready.")
	}
	for _, p := range d.Pods {
		printPodProblem(w, p)
	}
	if len(d.Events) > 0 {
		_, _ = fmt.Fprintln(w, "\nWarning events:")
		return printEvents(w, d.Events)
	}
	return nil
}

func printPodProblem(w io.Writer, p PodProblem) {
	_, _ = fmt.Fprintf(w, "Pod %s/%s (%s) is not ready:\n", p.Namespace, p.Pod, firstNonEmpty(p.Component, "no component"))
	for _, reason := range p.Reasons {
		_, _ = fmt.Fprintf(w, "  - %s\n", reason)
	}
	for _, line := range p.Log {
		_, _ = fmt.Fprintf(w, "    | %s\n", line)
	}
}

func eventsCommand(s *settings) *cobra.Command {
	since := time.Hour
	var warnings bool
	cmd := &cobra.Command{
		Use:   "events",
		Short: "List the recent Kubernetes events of the release namespace and its Job namespace",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			events, readErr := releaseEvents(cmd.Context(), k, s.now().Add(-since), warnings)
			if readErr != nil && len(events) == 0 {
				return readErr
			}
			return errors.Join(readErr, emit(cmd, events, func(w io.Writer) error { return printEvents(w, events) }))
		},
	}
	cmd.Flags().DurationVar(&since, "since", since, "only events seen in this window")
	cmd.Flags().BoolVar(&warnings, "warnings", false, "only warning events")
	return cmd
}

// releaseEvents reads the events of the release namespace and of its Job
// namespace that were seen after since, newest last. With an error it returns
// the events of the namespaces that it could read.
func releaseEvents(ctx context.Context, k *kube, since time.Time, warningsOnly bool) ([]Event, error) {
	namespaces := []string{k.namespace}
	if jobs := jobsNamespaceOf(ctx, k); jobs != k.namespace {
		namespaces = append(namespaces, jobs)
	}
	events := []Event{}
	var failed []error
	for _, namespace := range namespaces {
		args := []string{"events"}
		if warningsOnly {
			args = append(args, "--field-selector", "type=Warning")
		}
		var list eventList
		if err := k.in(namespace).getJSON(ctx, &list, args...); err != nil {
			failed = append(failed, fmt.Errorf("namespace %s: %w", namespace, err))
			continue
		}
		for _, item := range list.Items {
			seen, _ := time.Parse(time.RFC3339, firstNonEmpty(item.LastTimestamp, item.EventTime))
			if !seen.IsZero() && seen.Before(since) {
				continue
			}
			events = append(events, Event{
				Namespace: item.Metadata.Namespace,
				Type:      item.Type,
				Reason:    item.Reason,
				Object:    item.InvolvedObject.Kind + "/" + item.InvolvedObject.Name,
				Message:   redact.Text(strings.TrimSpace(item.Message)),
				Count:     item.Count,
				LastSeen:  seen,
			})
		}
	}
	sort.SliceStable(events, func(i, j int) bool { return events[i].LastSeen.Before(events[j].LastSeen) })
	return events, errors.Join(failed...)
}

func printEvents(w io.Writer, events []Event) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "LAST SEEN\tNAMESPACE\tTYPE\tREASON\tOBJECT\tMESSAGE")
	for _, e := range events {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", e.LastSeen.UTC().Format(time.RFC3339), e.Namespace, e.Type, e.Reason, e.Object, cell(e.Message))
	}
	return tw.Flush()
}

func rolloutCommand(s *settings) *cobra.Command {
	cmd := &cobra.Command{Use: "rollout", Short: "Follow the rollout of the workloads of the release"}
	timeout := 10 * time.Minute
	status := &cobra.Command{
		Use:   "status",
		Short: "Wait until every Deployment, StatefulSet and DaemonSet of the release has rolled out",
		Long: "status runs kubectl rollout status for each Deployment, StatefulSet and DaemonSet of the release, one\n" +
			"after the other, and prints one check row each. It exits 1 when one does not roll out in --timeout.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			ctx, stop := interruptible(cmd.Context())
			defer stop()
			waitTimeout := timeout
			if !cmd.Flags().Changed("timeout") {
				if envTimeout := settingFromEnv(s.timeout, "K8S_TIMEOUT", ""); envTimeout != "" {
					if parsed, parseErr := time.ParseDuration(envTimeout); parseErr == nil && parsed > 0 {
						waitTimeout = parsed
					}
				}
			}
			namespaces := []string{k.namespace}
			if jobs := jobsNamespaceOf(ctx, k); jobs != "" && jobs != k.namespace {
				namespaces = append(namespaces, jobs)
			}
			r := &report{out: cmd.OutOrStdout(), table: true}
			defer r.flush()
			type targetWorkload struct {
				namespace string
				name      string
			}
			var workloads []targetWorkload
			for _, ns := range namespaces {
				out, err := k.in(ns).kubectlIn(ctx, "get", "deployment,statefulset,daemonset", "--selector", releaseSelector(k.release), "--output=name")
				if err != nil {
					if ns != k.namespace {
						continue
					}
					return err
				}
				for _, w := range strings.Fields(string(out)) {
					workloads = append(workloads, targetWorkload{namespace: ns, name: w})
				}
			}
			if len(workloads) == 0 {
				r.fail("rollout", "release "+k.release+" has no workloads in namespace "+k.namespace)
			}
			for _, workload := range workloads {
				if err := checksInterrupted(ctx); err != nil {
					return err
				}
				checkName := workload.name
				if workload.namespace != k.namespace {
					checkName = workload.namespace + "/" + workload.name
				}
				if _, err := k.in(workload.namespace).kubectlIn(ctx, "rollout", "status", workload.name, "--timeout="+waitTimeout.String()); err != nil {
					if interruptErr := checksInterrupted(ctx); interruptErr != nil {
						return interruptErr
					}
					r.add(checkResult{check: checkName, status: statusFail, detail: err.Error(), fix: "nullify selfhosted diagnose"})
					continue
				}
				r.pass(checkName, "rolled out")
			}
			return r.result()
		},
	}
	status.Flags().DurationVar(&timeout, "timeout", timeout, "wait this long for each workload")
	cmd.AddCommand(status)
	return cmd
}

func certsCommand(s *settings) *cobra.Command {
	cmd := &cobra.Command{Use: "certs", Short: "Check the certificates of the release"}
	cmd.AddCommand(&cobra.Command{
		Use:   "status",
		Short: "Check the expiry of the TLS certificates that the release serves and uses",
		Long: "status reads every certificate of the TLS Secrets of the release (ingress, PostgreSQL, object store, Temporal and\n" +
			"the internal servers) and of advanced.trust. When a load balancer or a Gateway ends TLS, it reads the certificate\n" +
			"that each host serves to this machine. An expired certificate fails. A certificate that you or secrets init made\n" +
			"gets a warning 30 days before its end, and one that a controller renews only when the renewal is late: 10 days\n" +
			"before the end with cert-manager and 7 days with CloudNativePG.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			values, err := installedRelease(cmd.Context(), k)
			if err != nil {
				return err
			}
			r := &report{out: cmd.OutOrStdout(), table: true}
			defer r.flush()
			checkCertificates(cmd.Context(), k, values, s.now(), r)
			return r.result()
		},
	})
	return cmd
}

// watchHealth runs the health checks at each interval until the context
// ends. With --output json it prints one envelope per run.
func (s *settings) watchHealth(ctx context.Context, cmd *cobra.Command, k *kube, interval time.Duration) error {
	sink, jsonMode := jsonOutput(cmd)
	if jsonMode {
		sink.streamed = true
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if jsonMode {
			run := &jsonSink{}
			k.stdout = run
			err := healthCheck(ctx, k, checkGitHubRelay)
			if interruption(ctx) != nil {
				return nil
			}
			envelope := run.envelope(s.commandName(cmd), s.failed(cmd, nil, err))
			envelope.Data = map[string]string{"checkedAt": s.now().UTC().Format(time.RFC3339)}
			if err := writeEnvelope(sink.stdout, envelope); err != nil {
				return err
			}
		} else {
			_, _ = fmt.Fprintf(k.stdout, "\n%s\n", s.now().UTC().Format(time.RFC3339))
			if err := healthCheck(ctx, k, checkGitHubRelay); errors.Is(err, ErrInterrupted) {
				_, _ = fmt.Fprintln(k.stderr, err)
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

// Answers of releaseNamespace.
const (
	namespaceAbsent = iota
	namespaceShared
	namespaceOwned
)

// releaseNamespace reports whether namespace ns exists and whether the
// release created it, as the purge script of the chart decides: a purge
// deletes only a namespace that the release created.
func (k *kube) releaseNamespace(ctx context.Context, ns string) (int, error) {
	out, err := k.kubectl(ctx, "get", "namespace", ns, "--ignore-not-found",
		`-o=jsonpath={.metadata.labels.app\.kubernetes\.io/instance}/{.metadata.labels.app\.kubernetes\.io/name}/{.metadata.annotations.meta\.helm\.sh/release-namespace}`)
	switch {
	case err != nil:
		return namespaceAbsent, fmt.Errorf("read namespace %s: %w", ns, err)
	case len(bytes.TrimSpace(out)) == 0:
		return namespaceAbsent, nil
	case string(bytes.TrimSpace(out)) == k.release+"/nullify/"+k.namespace:
		return namespaceOwned, nil
	}
	return namespaceShared, nil
}

// UninstallPlan is the data of uninstall without --apply.
type UninstallPlan struct {
	Context   string   `json:"context"`
	Release   string   `json:"release"`
	Namespace string   `json:"namespace"`
	Installed bool     `json:"installed"`
	Purge     bool     `json:"purge"`
	Deletes   []string `json:"deletes"`
	Keeps     []string `json:"keeps"`
	// ConfirmRelease is the value of --confirm-release that confirms the
	// uninstall of this install.
	ConfirmRelease string `json:"confirmRelease"`
}

// previewUninstall prints what uninstall --apply would delete and keep.
func previewUninstall(cmd *cobra.Command, k *kube, purge, deleteNamespace, deleteDatabase bool) error {
	record, err := k.installRecord(cmd.Context())
	if err != nil {
		return err
	}
	if record == recordFacts {
		if err := refuseGitOpsChange(cmd.Context(), k); err != nil {
			return err
		}
	}
	installed := record == recordHelm
	values := &chartValues{}
	if installed {
		if values, _, err = installedValues(cmd.Context(), k); err != nil {
			return err
		}
	}
	data := []string{"the generated Secrets (wrapping and encryption keys, and the install id that the licence names) of " + k.release, purgedVolumes(values)}
	var taskNamespaces []string
	for _, ns := range []string{values.jobsNamespace(k.namespace), k.namespace + "-recipe-sandbox"} {
		owned, err := k.releaseNamespace(cmd.Context(), ns)
		if err != nil {
			return err
		}
		if owned != namespaceAbsent {
			taskNamespaces = append(taskNamespaces, "namespace "+ns)
		}

		switch {
		case owned == namespaceAbsent:
		case !purge:
			data = append(data, "namespace "+ns+", with its finished Jobs and the objects that are not of release "+k.release)
		case owned == namespaceOwned:
			data = append(data, "namespace "+ns)
		case owned == namespaceShared:
			data = append(data, "the Jobs of release "+k.release+" in namespace "+ns+" (the release did not create the namespace, so the namespace and its other objects stay)")
		}
	}
	confirmation, err := k.confirmation(cmd.Context())
	if err != nil {
		return err
	}
	plan := UninstallPlan{Context: k.context, ConfirmRelease: confirmation, Release: k.release, Namespace: k.namespace, Installed: installed, Purge: purge, Deletes: []string{}, Keeps: []string{}}
	if installed {
		plan.Deletes = append(plan.Deletes, "Helm release "+k.release+" and its workloads")
		if len(taskNamespaces) > 0 {
			plan.Deletes = append(plan.Deletes, "the task Jobs that release "+k.release+" still runs in "+strings.Join(taskNamespaces, " and ")+": running scans end")
		}
	}
	classes, err := priorityClassesLeft(cmd.Context(), k)
	if err != nil {
		return err
	}
	if len(classes) > 0 {
		plan.Keeps = append(plan.Keeps, "the PriorityClasses "+strings.Join(classes, ", ")+": helm uninstall does not delete them. When no other release of the cluster uses them, delete them with "+
			k.kubectlHint("delete priorityclass "+strings.Join(classes, " ")))
	}
	plan.Deletes = append(plan.Deletes, "the pipeline worker Deployments of every build (worker versioning keeps them on helm uninstall)")
	if purge {
		plan.Deletes = append(plan.Deletes, data...)
		if deleteNamespace {
			plan.Deletes = append(plan.Deletes, "namespace "+k.namespace+" (the release namespace)")
		}
	} else {
		plan.Keeps = append(plan.Keeps, data...)
		if installed {
			kept, deleted, err := releaseClusters(cmd.Context(), k)
			if warning := deletedClusterWarning(deleted, err); warning != "" {
				_, _ = fmt.Fprintln(k.stderr, warning)
			}
			for _, cluster := range deleted {
				if deleteDatabase {
					plan.Deletes = append(plan.Deletes, "the CloudNativePG database "+cluster+" and its volumes, which this chart version does not keep")
				} else {
					plan.Keeps = append(plan.Keeps, "the CloudNativePG database "+cluster+": this chart version deletes it, so uninstall --apply stops before any change unless you add --delete-database")
				}
			}
			for _, cluster := range kept {
				plan.Keeps = append(plan.Keeps, "the CloudNativePG database "+cluster+", whose Pods still run")
			}
		}
		plan.Keeps = append(plan.Keeps, "the PersistentVolumes of the kept claims and their cloud disks, which still cost money")
	}
	plan.Keeps = append(plan.Keeps, keptData(cmd.Context(), k, values, installed, deleteNamespace)...)
	return emit(cmd, plan, func(w io.Writer) error {
		if !installed && !purge {
			_, err := fmt.Fprintf(w, "Release %s is not installed in namespace %s: nothing to uninstall.\n", k.release, k.namespace)
			return err
		}
		_, _ = fmt.Fprintln(w, "uninstall --apply would delete:")
		for _, item := range plan.Deletes {
			_, _ = fmt.Fprintf(w, "  - %s\n", item)
		}
		if len(plan.Keeps) > 0 {
			_, _ = fmt.Fprintln(w, "and keep:")
			for _, item := range plan.Keeps {
				_, _ = fmt.Fprintf(w, "  - %s\n", item)
			}
		}
		_, _ = fmt.Fprintln(w, "Preview only: nothing changed.")
		return k.printConfirmation(cmd.Context(), w)
	})
}
