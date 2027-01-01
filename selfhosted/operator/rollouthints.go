package operator

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/nullify-platform/cli/selfhosted/redact"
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

// vulnDataImport returns the sources that the Pods of the first vulnerability
// data import run now, and when the oldest of them started.
func vulnDataImport(pods podList) ([]string, time.Time) {
	var sources []string
	var started time.Time
	for _, p := range pods.Items {
		if p.Status.Phase != "Pending" && p.Status.Phase != "Running" {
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

type logJSONEntry struct {
	Level   string `json:"level"`
	Msg     string `json:"msg"`
	Message string `json:"message"`
	Error   string `json:"error"`
	Err     string `json:"err"`
}

func parseLogJSONLine(line string) (text string, isError bool, ok bool) {
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, "{") {
		return "", false, false
	}
	var entry logJSONEntry
	if err := json.Unmarshal([]byte(trimmed), &entry); err != nil {
		return "", false, false
	}
	msg := firstNonEmpty(entry.Msg, entry.Message)
	errText := firstNonEmpty(entry.Error, entry.Err)
	level := strings.ToLower(entry.Level)
	isError = level == "error" || level == "fatal" || level == "panic" || level == "dpanic" || errText != ""
	switch {
	case msg != "" && errText != "":
		text = msg + ": " + errText
	case msg != "":
		text = msg
	case errText != "":
		text = errText
	default:
		return "", isError, false
	}
	return text, isError, true
}

// lastError returns the last line of a log that reports an error, else the
// last complete line. A JSON line gives its message and its error.
func lastError(log string) string {
	reported, last := scanLog(log)
	return firstNonEmpty(reported, last)
}

// reportedError returns the last line of a log that reports an error, or
// nothing when no line does.
func reportedError(log string) string {
	reported, _ := scanLog(log)
	return reported
}

// jsonError and jsonNote start the text of a JSON log line, with and without
// an error.
const (
	jsonError = "\x01 "
	jsonNote  = "\x02 "
)

// decodeLogLines replaces each JSON line of a log with its message and its
// error. A mask on the JSON itself can cut the line, which then has no message.
func decodeLogLines(log string) string {
	lines := strings.Split(log, "\n")
	for i, line := range lines {
		text, isError, ok := parseLogJSONLine(strings.TrimSpace(line))
		if !ok {
			continue
		}
		start := jsonNote
		if isError {
			start = jsonError
		}
		lines[i] = start + strings.ReplaceAll(text, "\n", " ")
	}
	return strings.Join(lines, "\n")
}

// scanLog returns the last line of a log that reports an error, and the last
// complete line.
func scanLog(log string) (reported, last string) {
	lines := strings.Split(strings.TrimSpace(maskLog(decodeLogLines(log))), "\n")
	fallback := ""
	lastNonEmpty := ""
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		if lastNonEmpty == "" {
			lastNonEmpty = line
		}
		if text, isError := strings.CutPrefix(line, jsonError); isError {
			return redact.Text(strings.TrimSpace(text)), ""
		}
		if text, isNote := strings.CutPrefix(line, jsonNote); isNote {
			fallback = firstNonEmpty(fallback, text)
			continue
		}
		if strings.HasPrefix(line, "{") {
			continue
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, "error") || strings.Contains(lower, "fatal") || strings.Contains(lower, "panic") {
			return redact.Text(line), ""
		}
		if fallback == "" {
			fallback = line
		}
	}
	return "", redact.Text(strings.TrimSpace(firstNonEmpty(fallback, lastNonEmpty)))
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
		log, err := k.kubectlIn(ctx, "logs", c.pod, "-c", c.container, "--previous", "--tail=50", "--limit-bytes=65536")
		switch {
		case err != nil:
			cause = "its log cannot be read: " + redact.Text(err.Error())
		case strings.TrimSpace(string(log)) != "":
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
		_, _ = fmt.Fprintf(out, "    the wait continues. To stop, press Ctrl-C, fix the cause and run the same command again; nullify selfhosted diagnose shows the log\n")
	}
	state := firstImportStateFor(jobList{}, pods, k.release, now, isVulnDataBundleMode(ctx, k))
	if len(state.sources) == 0 {
		return ""
	}
	return fmt.Sprintf(" (vuln-database is ready after the first vulnerability data import: %s, running for %s)", strings.Join(state.sources, ", "), now.Sub(state.started).Round(time.Minute))
}
