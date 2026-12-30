package operator

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// lockedBuffer is a buffer that the signal goroutine and the test write at
// the same time.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// slowRollouts installs a kubectl that lists three stopped Deployments and
// whose rollout status takes the given number of seconds. It returns the
// call log.
func slowRollouts(t *testing.T, seconds int) string {
	t.Helper()
	dir := t.TempDir()
	deployments := `{"items":[` +
		`{"metadata":{"name":"nullify-api","annotations":{"nullify.io/replicas-before-restore":"2"}},"spec":{"replicas":0}},` +
		`{"metadata":{"name":"nullify-web","annotations":{"nullify.io/replicas-before-restore":"1"}},"spec":{"replicas":0}},` +
		`{"metadata":{"name":"nullify-worker","annotations":{"nullify.io/replicas-before-restore":"1"}},"spec":{"replicas":0}}]}`
	script := "#!/usr/bin/env bash\n" +
		"printf '%s\\n' \"$(basename \"$0\") $*\" >>\"$FAKE_DIR/calls.log\"\n" +
		"case \"$*\" in\n" +
		"  *'get deployments'*) printf '%s' '" + deployments + "' ;;\n" +
		"  *'get cronjobs'*) printf '%s' '{\"items\":[]}' ;;\n" +
		"  *'rollout status'*) exec sleep " + strconv.Itoa(seconds) + " ;;\n" +
		"esac\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "kubectl"), []byte(script), 0o700))
	t.Setenv("FAKE_DIR", dir)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return filepath.Join(dir, "calls.log")
}

func rolloutCalls(t *testing.T, calls string) []string {
	t.Helper()
	return callsWith(t, calls, "rollout status")
}

// callsWith returns the logged calls that contain text.
func callsWith(t *testing.T, calls, text string) []string {
	t.Helper()
	return slices.DeleteFunc(loggedCalls(t, calls), func(call string) bool { return !strings.Contains(call, text) })
}

func TestResumeWorkloadsWaitsOnceForAllDeployments(t *testing.T) {
	calls := slowRollouts(t, 2)
	k := testKube()

	err := resumeWorkloads(t.Context(), k, "1s")

	require.ErrorIs(t, err, ErrTimeout)
	require.Equal(t, []string{kubectlProd + "rollout status deployment/nullify-api --timeout=1s"}, rolloutCalls(t, calls))
	require.Contains(t, k.stderr.(*bytes.Buffer).String(), "waiting for deployment/nullify-api to be ready (1 of 3, up to 1s)")
}

func TestASecondSignalStopsTheCleanup(t *testing.T) {
	signals := make(chan os.Signal, 2)
	replaceSignals(t, signals)
	calls := slowRollouts(t, 60)
	stderr := &lockedBuffer{}
	k := testKube()
	k.stderr = stderr
	sig := catchSignals(t.Context(), stderr, operationUpgrade)
	defer sig.stop()

	signals <- os.Interrupt
	<-sig.run.Done()
	require.True(t, sig.interrupted())
	require.NoError(t, sig.cleanup.Err())
	done := make(chan error, 1)
	go func() {
		done <- resumeWorkloads(sig.cleanup, k, "45m")
	}()
	require.Eventually(t, func() bool {
		log, err := os.ReadFile(calls)
		return err == nil && bytes.Contains(log, []byte("rollout status"))
	}, 10*time.Second, 10*time.Millisecond)

	started := time.Now()
	signals <- os.Interrupt
	err := <-done

	require.ErrorIs(t, err, ErrCommand)
	require.Less(t, time.Since(started), 10*time.Second)
	require.ErrorIs(t, context.Cause(sig.cleanup), ErrInterrupted)
	require.Contains(t, stderr.String(), "a second interrupt: stopping now")
	require.Len(t, rolloutCalls(t, calls), 1)
}
