package operator

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// tocAnswer is what the toolbox answers to tocScript.
func tocAnswer(toc string, status int) string {
	return fmt.Sprintf("%s\n%s%d\n", toc, tocMarker, status)
}

// setForTest changes a limit for one test.
func setForTest[T any](t *testing.T, target *T, value T) {
	t.Helper()
	old := *target
	*target = value
	t.Cleanup(func() { *target = old })
}

// execKubectl answers each kubectl exec with the script in $EXEC_SCRIPT, with the number of the call in $n, and
// passes other calls to the fake kubectl.
const execKubectl = `#!/usr/bin/env bash
if [[ "$*" == *" owners="* ]]; then
  echo 17
  exit 0
fi
if [[ "$*" == *" exec "* ]]; then
  n=$(( $(cat "$FAKE_DIR/execs" 2>/dev/null || echo 0) + 1 ))
  echo "$n" >"$FAKE_DIR/execs"
  eval "$EXEC_SCRIPT"
fi
exec "$FAKE_DIR/base/kubectl" "$@"
`

func fakeExec(t *testing.T, script string, responses ...response) string {
	t.Helper()
	dir := filepath.Dir(fakeTools(t, responses))
	require.NoError(t, os.Mkdir(filepath.Join(dir, "base"), 0o700))
	require.NoError(t, os.Rename(filepath.Join(dir, "kubectl"), filepath.Join(dir, "base", "kubectl")))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "kubectl"), []byte(execKubectl), 0o700))
	t.Setenv("EXEC_SCRIPT", script)
	return dir
}

func execCalls(t *testing.T, dir string) int {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "execs"))
	require.NoError(t, err)
	n, err := strconv.Atoi(string(bytes.TrimSpace(raw)))
	require.NoError(t, err)
	return n
}

func TestBackupVerifyEndsOnAFailedConnection(t *testing.T) {
	const good = `printf '215; 1259 16385 TABLE public findings\n\nnullify-status:0\n'; `
	const reset = `echo 'error: websocket: i/o timeout' >&2; exit 1`
	tests := []struct {
		name      string
		script    string
		wantErr   error
		notErr    error
		want      string
		wantCalls int
	}{
		{name: "a hang ends with the time limit", script: `exec sleep 60`, wantErr: ErrConnectionLost, want: "not checked", wantCalls: 3},
		{name: "a hang after the answer is a pass", script: good + `exec sleep 60`, want: "pg_restore lists 1 entries", wantCalls: 1},
		{name: "a dropped connection is tried again", script: `if (( n < 3 )); then ` + reset + `; fi; ` + good + `exit 0`, want: "pg_restore lists 1 entries", wantCalls: 3},
		{name: "a connection that always drops is not a bad dump", script: reset, wantErr: ErrConnectionLost, want: "This does not mean that the dump is bad", wantCalls: 3},
		{name: "an incomplete answer is tried again", script: `if (( n < 2 )); then printf '215; 12'; exit 0; fi; ` + good + `exit 0`, want: "pg_restore lists 1 entries", wantCalls: 2},
		{name: "a corrupt dump fails at once", script: `printf 'pg_restore: error: did not find magic string in file header\n\nnullify-status:1\n'; exit 1`,
			wantErr: ErrChecksFailed, notErr: ErrConnectionLost, want: "pg_restore cannot read the dump: pg_restore: error: did not find magic string", wantCalls: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setForTest(t, &tocLimit, 2*time.Second)
			setForTest(t, &tocExitDelay, 100*time.Millisecond)
			setForTest(t, &dumpRetryDelay, 0)
			dir := rollbackBackup(t)
			fake := fakeExec(t, tt.script,
				response{match: "helm*get values*", out: "{}"},
				response{match: "kubectl*get configmap nullify-operator*", out: operator},
				response{match: "kubectl*get deployment nullify-api*", out: `{"spec":{"template":{"spec":{"initContainers":[{"name":"wait-for-schema","image":"schema-runner"}]}}}}`})
			var out bytes.Buffer

			err := verifyBackup(t.Context(), testKube(), dir, "", &out)

			require.ErrorIs(t, err, tt.wantErr)
			if tt.notErr != nil {
				require.NotErrorIs(t, err, tt.notErr)
			}
			require.Contains(t, out.String(), tt.want)
			require.Equal(t, tt.wantCalls, execCalls(t, fake))
		})
	}
}

func TestASignalStopsBackupVerifyAndDeletesItsToolboxPod(t *testing.T) {
	signals := make(chan os.Signal, 1)
	replaceSignals(t, signals)
	fake := fakeExec(t, `exec sleep 60`,
		response{match: "helm*get values*", out: "{}"},
		response{match: "kubectl*get configmap nullify-operator*", out: operator},
		response{match: "kubectl*get deployment nullify-api*", out: `{"spec":{"template":{"spec":{"initContainers":[{"name":"wait-for-schema","image":"schema-runner"}]}}}}`})
	ctx, stop := interruptible(t.Context())
	defer stop()
	go func() {
		for {
			if _, err := os.Stat(filepath.Join(fake, "execs")); err == nil {
				signals <- os.Interrupt
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	var out bytes.Buffer

	err := verifyBackup(ctx, testKube(), rollbackBackup(t), "", &out)

	require.ErrorIs(t, err, ErrInterrupted)
	require.Contains(t, out.String(), "not checked: the check was stopped")
	require.Equal(t, 1, execCalls(t, fake))
	require.Contains(t, strings.Join(loggedCalls(t, filepath.Join(fake, "calls.log")), "\n"), "delete pod nullify-toolbox-")
}

func TestAnUpgradeBackupThatCannotBeCheckedStopsTheUpgrade(t *testing.T) {
	setForTest(t, &tocLimit, 500*time.Millisecond)
	setForTest(t, &dumpRetryDelay, 0)
	fakeExec(t, `exec sleep 60`,
		response{match: "helm*get values*", out: "{}"},
		response{match: "kubectl*get configmap nullify-operator*", out: operator},
		response{match: "kubectl*get deployment nullify-api*", out: `{"spec":{"template":{"spec":{"initContainers":[{"name":"wait-for-schema","image":"schema-runner"}]}}}}`})

	err := verifyUpgradeBackup(t.Context(), testKube(), backupOptions{output: rollbackBackup(t)})

	require.ErrorIs(t, err, ErrBackupUnverified)
	require.ErrorIs(t, err, ErrConnectionLost)
	require.ErrorContains(t, err, "make the connection to the cluster stable")
	require.ErrorContains(t, err, "--backup-skip-databases")

	stopped, cancel := context.WithCancelCause(t.Context())
	cancel(ErrInterrupted)
	err = verifyUpgradeBackup(stopped, testKube(), backupOptions{output: rollbackBackup(t)})
	require.ErrorIs(t, err, ErrInterrupted)
	require.ErrorContains(t, err, "The check was stopped")
	require.NotContains(t, err.Error(), "storage")
}

func TestDumpTOCSendsMoreOnlyWhenTheHeadIsTooShort(t *testing.T) {
	setForTest(t, &tocHeads, []int64{4, 1 << 20})
	fake := fakeExec(t, `size=$(wc -c); if (( size < 10 )); then printf 'pg_restore: error: could not read from input file: end of file\n\nnullify-status:1\n'; exit 1; fi; printf 'toc\n\nnullify-status:0\n'; exit 0`)
	path := filepath.Join(t.TempDir(), "dump")
	require.NoError(t, os.WriteFile(path, []byte("0123456789"), 0o600))
	box := &toolbox{k: testKube(), pod: "box"}

	toc, err := box.dumpTOC(t.Context(), path)

	require.NoError(t, err)
	require.Equal(t, "toc\n", toc)
	require.Equal(t, 2, execCalls(t, fake))

	require.NoError(t, os.WriteFile(path, []byte("01234567"), 0o600))
	_, err = box.dumpTOC(t.Context(), path)
	require.ErrorIs(t, err, ErrInvalidBackup, "a dump that ends early is bad")
}

func TestAStalledDumpStops(t *testing.T) {
	setForTest(t, &streamStall, 200*time.Millisecond)
	fakeExec(t, `printf part; exec sleep 60`)
	var out lockedBuffer
	// A slow machine can need longer than streamStall to start the command.
	stalled := func(ctx context.Context) error {
		if out.String() == "" {
			return nil
		}
		return dumpStalled(ctx)
	}

	err := (&toolbox{k: testKube(), pod: "box"}).execStream(t.Context(), nil, &out, "dump", stalled, "pg_dump")

	require.ErrorIs(t, err, ErrConnectionLost)
	require.Equal(t, "part", out.String())
}

func TestARestoreWaitsForPsqlAndStopsWhenItIsGone(t *testing.T) {
	setForTest(t, &streamStall, 100*time.Millisecond)
	// The restore and the checks can start at the same time, so the script knows a check by its command.
	const quiet = `if [[ "$*" == *"/proc/"* ]]; then echo x >>"$FAKE_DIR/checks"; else cat >/dev/null; `
	box := &toolbox{k: testKube(), pod: "box"}

	fakeExec(t, quiet+`sleep 2; exit 0; fi; echo running; exit 0`)
	require.NoError(t, box.execStream(t.Context(), bytes.NewReader([]byte("dump")), new(bytes.Buffer), "restore", box.restoreStalled(), "psql"))

	fake := fakeExec(t, quiet+`exec sleep 60; fi; echo ended; exit 0`)
	err := box.execStream(t.Context(), bytes.NewReader([]byte("dump")), new(bytes.Buffer), "restore", box.restoreStalled(), "psql")
	require.ErrorIs(t, err, ErrConnectionLost)
	require.Len(t, mustRead(t, filepath.Join(fake, "checks")), restoreStrikes*len("x\n"))
}

func TestAnExecWithoutAnAnswerStops(t *testing.T) {
	setForTest(t, &execLimit, 300*time.Millisecond)
	fakeExec(t, `exec sleep 60`)

	_, err := (&toolbox{k: testKube(), pod: "box"}).output(t.Context(), "nc")

	require.ErrorIs(t, err, ErrTimeout)
	require.ErrorContains(t, err, "no answer from Pod box")
}
