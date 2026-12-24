package operator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nullify-platform/cli/selfhosted/internal/redact"
)

// The limits of the commands that the CLI runs through kubectl exec. A connection through the Kubernetes API
// can stop without an error, and kubectl exec then never returns. Tests shorten them.
var (
	// execLimit bounds a command that answers at once or has its own time limit.
	execLimit = 5 * time.Minute
	// tocLimit bounds one read of the table of contents of a dump.
	tocLimit = 3 * time.Minute
	// tocExitDelay is how long kubectl can stay after the result of a command is complete.
	tocExitDelay = 5 * time.Second
	// streamStall is how long a dump or a restore can move no data before the CLI acts.
	streamStall = 10 * time.Minute
	// streamProgress is the time between the progress lines of a dump or a restore.
	streamProgress = 30 * time.Second
)

const (
	tocAttempts = 3
	tocMarker   = "nullify-status:"
	// tocScript captures the table of contents of the dump on stdin, drains the rest of stdin in the background,
	// and prints the output and exit code of pg_restore so that a failed connection is not taken for a bad dump.
	// Buffering pg_restore output and draining stdin concurrently avoids deadlocking stdin/stdout pipes when
	// pg_restore stops reading after the header, while still emitting the marker if the cluster transport does
	// not deliver stdin EOF.
	tocScript = `out=$( pg_restore --list 2>&1); status=$?; ` + drainStdin + `; printf '%s\n\n` + tocMarker + `%s\n' "$out" "$status"; wait`
	// drainStdin reads the rest of stdin in the background. When a command ends before it has read its stdin,
	// the connection stays blocked by that rest, and the exit code of the command does not arrive.
	drainStdin = `exec 3<&0; cat <&3 >/dev/null 2>&1 & exec 3<&-`
	// restoreStrikes is how many checks in a row must find no running restore before the CLI stops to wait.
	restoreStrikes = 3
)

// tocHeads are how many bytes of a dump the CLI sends to read its table of contents, which is at the start of
// the file. It sends more only when pg_restore reports the end of the file.
var tocHeads = []int64{1 << 20, 16 << 20, 256 << 20}

// tocScriptCommand is the toolbox command that reads a table of contents.
func tocScriptCommand() []string {
	return []string{"sh", "-c", tocScript}
}

// dumpTOC returns the table of contents of the dump at path, which pg_restore reads in the toolbox. It wraps
// ErrConnectionLost when the connection failed in each attempt, and ErrInvalidBackup when pg_restore cannot
// read the dump.
func (t *toolbox) dumpTOC(ctx context.Context, path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	for i, head := range tocHeads {
		toc, status, err := t.dumpHeadTOC(ctx, path, head)
		if err != nil {
			return "", err
		}
		if status == 0 {
			return toc, nil
		}
		cut := head < info.Size() && (strings.Contains(toc, "end of file") || strings.Contains(toc, "too short"))
		if !cut || i == len(tocHeads)-1 {
			return "", fmt.Errorf("%w: pg_restore cannot read the dump: %s", ErrInvalidBackup, lastError(toc))
		}
	}
	return "", nil
}

// dumpHeadTOC runs pg_restore --list on the first bytes of the dump, and again when the connection fails. It
// returns the output and the exit code of pg_restore.
func (t *toolbox) dumpHeadTOC(ctx context.Context, path string, head int64) (string, int, error) {
	var err error
	for attempt := 1; attempt <= tocAttempts; attempt++ {
		if attempt > 1 {
			_, _ = fmt.Fprintf(t.k.stderr, "nullify selfhosted: the connection to toolbox Pod %s failed: %v; trying again (attempt %d of %d)\n", t.pod, err, attempt, tocAttempts)
			if sleepErr := sleep(ctx, dumpRetryDelay); sleepErr != nil {
				return "", 0, errors.Join(err, sleepErr)
			}
		}
		var toc string
		var status int
		if toc, status, err = t.tryHeadTOC(ctx, path, head, tocAttemptEnv(attempt)); err == nil {
			return toc, status, nil
		}
		if ctx.Err() != nil {
			return "", 0, err
		}
	}
	return "", 0, fmt.Errorf("%w: %d attempts to read the dump in toolbox Pod %s failed, the last with: %w", ErrConnectionLost, tocAttempts, t.pod, err)
}

// tocAttemptEnv returns extra kubectl environment overrides for one TOC read attempt.
// When the first attempt fails and the caller has not pinned KUBECTL_REMOTE_COMMAND_WEBSOCKETS,
// the second attempt falls back to SPDY in case the cluster or proxy drops WebSocket stdin streams.
func tocAttemptEnv(attempt int) map[string]string {
	if attempt == 2 {
		if _, pinned := os.LookupEnv("KUBECTL_REMOTE_COMMAND_WEBSOCKETS"); !pinned {
			return map[string]string{"KUBECTL_REMOTE_COMMAND_WEBSOCKETS": "false"}
		}
	}
	return nil
}

func (t *toolbox) tryHeadTOC(ctx context.Context, path string, head int64, env map[string]string) (string, int, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = file.Close() }()

	limited, cancel := context.WithTimeout(ctx, tocLimit)
	defer cancel()
	out := &markerWriter{found: func() { time.AfterFunc(tocExitDelay, cancel) }}
	execErr := t.execEnv(limited, env, io.LimitReader(file, head), out, tocScriptCommand()...)

	if toc, status, ok := out.result(); ok {
		return toc, status, nil
	}
	switch {
	case ctx.Err() != nil:
		return "", 0, ctx.Err()
	case limited.Err() != nil:
		return "", 0, fmt.Errorf("%w: no answer in %s", ErrTimeout, tocLimit)
	case execErr != nil:
		return "", 0, execErr
	}
	return "", 0, fmt.Errorf("%w: the connection to the toolbox Pod ended before the answer was complete", ErrCommand)
}

// markerWriter keeps the output of a command and calls found once when the line of tocMarker is complete.
type markerWriter struct {
	mu    sync.Mutex
	out   strings.Builder
	found func()
}

func (w *markerWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.out.Write(p)
	if w.found != nil {
		if _, rest, ok := strings.Cut(w.out.String(), "\n"+tocMarker); ok && strings.Contains(rest, "\n") {
			w.found()
			w.found = nil
		}
	}
	return len(p), nil
}

func (w *markerWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.out.String()
}

// result returns the output before the line of tocMarker and the exit code in that line, when it arrived.
func (w *markerWriter) result() (string, int, bool) {
	before, rest, ok := strings.Cut(w.String(), "\n"+tocMarker)
	if !ok {
		return "", 0, false
	}
	status, err := strconv.Atoi(strings.TrimSpace(rest))
	return before, status, err == nil
}

// loadDump streams a dump of size bytes into command, which runs restoreScript. It returns when the script tells
// the exit code of psql, also when the connection stays open after that, and gives the error that psql wrote.
func (t *toolbox) loadDump(ctx context.Context, dump io.Reader, size int64, what string, command ...string) error {
	limited, cancel := context.WithCancel(ctx)
	defer cancel()
	out := &markerWriter{found: func() { time.AfterFunc(tocExitDelay, cancel) }}
	said := &markerWriter{}
	k := *t.k
	k.stderr = io.MultiWriter(t.k.stderr, said)
	box := *t
	box.k = &k

	err := box.execStream(limited, dump, size, out, what, t.restoreStalled(), command...)
	_, status, ended := out.result()
	switch {
	case ended && status == 0:
		return nil
	case ended:
		return fmt.Errorf("%w: psql stopped with exit %d: %s", ErrCommand, status, firstPsqlError(said.String()))
	case err != nil:
		return err
	}
	return fmt.Errorf("%w: the connection to toolbox Pod %s ended before the result of the restore arrived", ErrConnectionLost, t.pod)
}

// firstPsqlError returns the first error of a load, which is its cause. The tools that write to psql report a
// broken pipe after an error of psql, and end the SQL with the invalid command restore_failed after one of their own.
func firstPsqlError(log string) string {
	var other []string
	for _, line := range strings.Split(log, "\n") {
		if strings.Contains(line, "Broken pipe") {
			continue
		}
		for _, mark := range []string{"ERROR: ", "FATAL: ", "pg-tool: ", "pg_restore: error: "} {
			if strings.Contains(line, mark) {
				return redact.Text(strings.TrimSpace(line))
			}
		}
		if !strings.HasPrefix(line, "nullify selfhosted: ") && !strings.Contains(line, `\restore_failed`) {
			other = append(other, line)
		}
	}
	return firstNonEmpty(lastError(strings.Join(other, "\n")), "psql gave no error text")
}

// countReader and countWriter count the bytes that a stream moves.
type countReader struct {
	io.Reader
	moved *atomic.Int64
}

func (r countReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.moved.Add(int64(n))
	return n, err
}

type countWriter struct {
	io.Writer
	moved *atomic.Int64
}

func (w countWriter) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	w.moved.Add(int64(n))
	return n, err
}

// execStream runs a command that streams a dump, and prints its progress as what. When the stream moves no data
// for streamStall, and each streamProgress after it sent all of stdin, it calls stalled, and stops the command
// with the error that stalled returns. size is the number of bytes of stdin, or 0 for a stream whose size nobody
// knows, such as a dump.
func (t *toolbox) execStream(ctx context.Context, stdin io.Reader, size int64, stdout io.Writer, what string, stalled func(context.Context) error, command ...string) error {
	streamCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var moved atomic.Int64
	if stdin != nil {
		stdin = countReader{stdin, &moved}
	}

	watched := make(chan struct{})
	go func() {
		defer close(watched)
		watchStream(streamCtx, t.k.stderr, &moved, size, what, func(err error) { cancel(err) }, stalled)
	}()
	err := t.exec(streamCtx, stdin, countWriter{stdout, &moved}, command...)
	stopped := context.Cause(streamCtx)
	cancel(nil)
	<-watched

	if err != nil && stopped != nil && ctx.Err() == nil {
		return stopped
	}
	return err
}

func watchStream(ctx context.Context, out io.Writer, moved *atomic.Int64, size int64, what string, stop func(error), stalled func(context.Context) error) {
	ticker := time.NewTicker(min(streamProgress, streamStall))
	defer ticker.Stop()
	started, changed, last := time.Now(), time.Now(), int64(0)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		now := moved.Load()
		if now != last {
			last, changed = now, time.Now()
		}
		_, _ = fmt.Fprintf(out, "nullify selfhosted: %s: %s\n", what, streamStatus(now, size, time.Since(started)))
		if sent := size > 0 && now >= size; !sent && time.Since(changed) < streamStall {
			continue
		}
		if err := stalled(ctx); err != nil {
			stop(err)
			return
		}
		changed = time.Now()
	}
}

// streamStatus tells how far a stream of size bytes is, or of an unknown size when size is 0. A restore can need
// more time for the indexes than for the data, and moves nothing in that time.
func streamStatus(moved, size int64, elapsed time.Duration) string {
	after := " after " + elapsed.Round(time.Second).String()
	switch {
	case size == 0:
		return fmt.Sprintf("%d MiB%s", moved>>20, after)
	case moved < size:
		return fmt.Sprintf("%d of %d MiB sent%s", moved>>20, size>>20, after)
	}
	return fmt.Sprintf("all %d MiB sent%s; PostgreSQL loads the last rows and builds the indexes, which can take longer than the rest", size>>20, after)
}

// dumpStalled stops a dump that moves no data.
func dumpStalled(context.Context) error {
	return fmt.Errorf("%w: %w: the dump moved no data for %s", ErrConnectionLost, ErrTimeout, streamStall)
}

// restoreStalled returns the check of a restore that reads no more of the dump. psql can build indexes for a
// long time after it has all the data, so the restore stops only when no psql runs in the toolbox Pod
// restoreStrikes times in a row, or when the Pod gives no answer for restoreStrikes times streamStall.
func (t *toolbox) restoreStalled() func(context.Context) error {
	const running = `for f in /proc/[0-9]*/comm; do if read -r name <"$f" && [ "$name" = psql ]; then echo running; exit 0; fi; done 2>/dev/null; echo ended`
	strikes, silentSince := 0, time.Time{}
	return func(ctx context.Context) error {
		out, err := t.output(ctx, "sh", "-c", running)
		if err != nil {
			if silentSince.IsZero() {
				silentSince = time.Now()
			}
			if time.Since(silentSince) < restoreStrikes*streamStall {
				return nil
			}
			return fmt.Errorf("%w: toolbox Pod %s does not answer, and the result of the restore did not arrive: %w", ErrConnectionLost, t.pod, err)
		}
		silentSince = time.Time{}
		if strings.TrimSpace(string(out)) == "running" {
			strikes = 0
			return nil
		}
		if strikes++; strikes < restoreStrikes {
			return nil
		}
		return fmt.Errorf("%w: the restore does not run any more in toolbox Pod %s, and its result did not arrive", ErrConnectionLost, t.pod)
	}
}
