package operator

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/nullify-platform/cli/selfhosted/internal/redact"
)

// crashLoopRestarts is the number of restarts after which the install
// shows why a container crashes.
const crashLoopRestarts = 3

// temporalSchemaMissing is in the log of a Temporal server that started
// before the Temporal schema Job made its tables.
const temporalSchemaMissing = `relation "schema_version" does not exist`

// temporalSchemaNote is the key of the note on the Temporal schema Job in the
// hints that the install has shown.
const temporalSchemaNote = "note/temporal-schema"

// crashingContainer is a container of the release in CrashLoopBackOff.
type crashingContainer struct {
	pod       string
	container string
	restarts  int
}

func (c crashingContainer) key() string { return c.pod + "/" + c.container }

// crashLoops returns the containers of the release that wait in
// CrashLoopBackOff after crashLoopRestarts restarts or more.
func crashLoops(pods podList) []crashingContainer {
	var crashing []crashingContainer
	for _, p := range pods.Items {
		for _, status := range append(append([]containerStatus{}, p.Status.InitContainerStatuses...), p.Status.ContainerStatuses...) {
			waiting := status.State.Waiting
			if waiting != nil && waiting.Reason == "CrashLoopBackOff" && status.RestartCount >= crashLoopRestarts {
				crashing = append(crashing, crashingContainer{pod: p.Metadata.Name, container: status.Name, restarts: status.RestartCount})
			}
		}
	}
	return crashing
}

// vulnDataImport returns the sources that the first vulnerability data
// import (a Job of the CronJob <release>-vulndb-first-import, or the Job
// <release>-vulndb-refresh-<digest> of an older chart; not a scheduled
// refresh) runs now, and when the oldest of them started.
func vulnDataImport(pods podList) ([]string, time.Time) {
	var sources []string
	var started time.Time
	for _, p := range pods.Items {
		job := p.Metadata.Labels["job-name"]
		first := strings.Contains(job, "-vulndb-refresh-") || strings.Contains(job, "-vulndb-first-import-")
		if p.Metadata.Labels["app.kubernetes.io/component"] != vulnDataImportComponent || !first || p.Status.Phase != "Pending" && p.Status.Phase != "Running" {
			continue
		}
		for _, status := range append(append([]containerStatus{}, p.Status.InitContainerStatuses...), p.Status.ContainerStatuses...) {
			if status.Name == "ca-bundle" || status.Name == "wait-for-schema" || status.State.Running == nil {
				continue
			}
			sources = append(sources, status.Name)
			if started.IsZero() || status.State.Running.StartedAt.Before(started) {
				started = status.State.Running.StartedAt
			}
		}
	}
	return sources, started
}

// lastError returns the last line of a log that reports an error, else the
// last line. A JSON line gives its message and its error.
func lastError(log string) string {
	lines := strings.Split(strings.TrimSpace(log), "\n")
	pick := lines[len(lines)-1]
	for i := len(lines) - 1; i >= 0; i-- {
		lower := strings.ToLower(lines[i])
		if strings.Contains(lower, "error") || strings.Contains(lower, "fatal") || strings.Contains(lower, "panic") {
			pick = lines[i]
			break
		}
	}
	var entry struct {
		Msg   string `json:"msg"`
		Error string `json:"error"`
	}
	if json.Unmarshal([]byte(pick), &entry) == nil && entry.Msg != "" {
		pick = entry.Msg
		if entry.Error != "" {
			pick += ": " + entry.Error
		}
	}
	return redact.Text(strings.TrimSpace(pick))
}

// rolloutNotes shows each new crash loop of the release once, with the last
// error of the container, and returns the note on the first vulnerability
// data import for the progress line. The Temporal servers restart until the
// Temporal schema Job ends, which is normal in a first install, so they get
// one note and no error.
func rolloutNotes(ctx context.Context, k *kube, out io.Writer, shown map[string]bool, now time.Time) string {
	pods, err := releasePods(ctx, k)
	if err != nil {
		return ""
	}
	for _, c := range crashLoops(pods) {
		if shown[c.key()] {
			continue
		}
		cause := "the log is empty"
		if log, err := k.kubectlIn(ctx, "logs", c.pod, "-c", c.container, "--previous", "--tail=50", "--limit-bytes=65536"); err == nil && strings.TrimSpace(string(log)) != "" {
			if strings.Contains(string(log), temporalSchemaMissing) {
				if !shown[temporalSchemaNote] {
					shown[temporalSchemaNote] = true
					_, _ = fmt.Fprintf(out, "  the Temporal servers restart until the Job %s-temporal-schema-* makes their tables; this is normal in a first install, and you do not have to do anything. If it does not end, nullify selfhosted diagnose shows the Pod of the Job\n", k.release)
				}
				continue
			}
			cause = lastError(string(log))
		}
		shown[c.key()] = true
		_, _ = fmt.Fprintf(out, "  pod %s: container %s crashed %d times: %s\n", c.pod, c.container, c.restarts, cause)
		_, _ = fmt.Fprintf(out, "    the wait continues. To stop, press Ctrl-C, fix the cause and run setup again; nullify selfhosted diagnose shows the log\n")
	}
	sources, started := vulnDataImport(pods)
	if len(sources) == 0 {
		return ""
	}
	return fmt.Sprintf(" (vuln-database is ready after the first vulnerability data import: %s, running for %s)", strings.Join(sources, ", "), now.Sub(started).Round(time.Minute))
}
