package operator

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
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
			testHome(t)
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
	testHome(t)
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
	testHome(t)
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

	err := (&toolbox{k: testKube(), pod: "box"}).execStream(t.Context(), nil, 0, &out, "dump", stalled, "pg_dump")

	require.ErrorIs(t, err, ErrConnectionLost)
	require.Equal(t, "part", out.String())
}

func TestARestoreWaitsForPsqlAndStopsWhenItIsGone(t *testing.T) {
	setForTest(t, &streamStall, 100*time.Millisecond)
	// The restore and the checks can start at the same time, so the script knows a check by its command.
	const quiet = `if [[ "$*" == *"/proc/"* ]]; then echo x >>"$FAKE_DIR/checks"; else cat >/dev/null; `
	box := &toolbox{k: testKube(), pod: "box"}

	fakeExec(t, quiet+`sleep 2; exit 0; fi; echo running; exit 0`)
	require.NoError(t, box.execStream(t.Context(), bytes.NewReader([]byte("dump")), 4, new(bytes.Buffer), "restore", box.restoreStalled(), "psql"))

	fake := fakeExec(t, quiet+`exec sleep 60; fi; echo ended; exit 0`)
	err := box.execStream(t.Context(), bytes.NewReader([]byte("dump")), 4, new(bytes.Buffer), "restore", box.restoreStalled(), "psql")
	require.ErrorIs(t, err, ErrConnectionLost)
	require.Len(t, mustRead(t, filepath.Join(fake, "checks")), restoreStrikes*len("x\n"))
}

// TestARestoreEndsWhenPsqlEnded runs restores whose connection stays open after the result, which a kubectl exec
// does when something of the dump is left to send.
func TestARestoreEndsWhenPsqlEnded(t *testing.T) {
	setForTest(t, &tocExitDelay, 100*time.Millisecond)
	const missing = `psql:<stdin>:3780: ERROR:  role "owner" does not exist`
	tests := []struct {
		name    string
		restore string
		wantErr error
		want    string
	}{
		{name: "psql stopped with an error", restore: `echo '` + missing + `' >&2; echo 'pg_restore: error: Broken pipe' >&2; printf '\nnullify-status:3\n'; exec sleep 60`, wantErr: ErrCommand, want: "psql stopped with exit 3: " + missing},
		{name: "psql loaded the dump", restore: `printf '\nnullify-status:0\n'; exec sleep 60`, want: "%!s(<nil>)"},
		{name: "pg-tool refused the dump", restore: `echo 'pg-tool: the archive is from PostgreSQL 18 and the server is version 17' >&2; echo 'psql:<stdin>:9: error: invalid command \restore_failed' >&2; echo 'pg_restore: error: could not write to output file: Broken pipe' >&2; printf '\nnullify-status:3\n'; exit 3`, wantErr: ErrCommand, want: "exit 3: pg-tool: the archive is from PostgreSQL 18"},
		{name: "the server went away", restore: `echo 'psql:<stdin>:9: error: connection to server was lost' >&2; echo 'pg_restore: error: could not write to output file: Broken pipe' >&2; printf '\nnullify-status:2\n'; exit 2`, wantErr: ErrCommand, want: "exit 2: psql:<stdin>:9: error: connection to server was lost"},
		{name: "psql was killed", restore: `printf '\nnullify-status:137\n'; exit 137`, wantErr: ErrCommand, want: "psql stopped with exit 137: psql gave no error text"},
		{name: "the connection ended without a result", restore: `exit 0`, wantErr: ErrConnectionLost, want: "ended before the result of the restore arrived"},
		{name: "the connection ended with an error and without a result", restore: `exit 1`, wantErr: ErrCommand, want: "exit 1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeExec(t, `if [[ "$*" == *"pg_restore --list"* ]]; then printf ';\n\nnullify-status:0\n'; exit 0; fi; `+tt.restore)
			dir := t.TempDir()
			require.NoError(t, os.Mkdir(filepath.Join(dir, "databases"), 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "databases", "app.dump"), []byte("dump"), 0o600))
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			k := testKube()

			err := restoreDatabase(ctx, k, &toolbox{k: k, pod: "box"}, &chartValues{}, dir, "app")

			require.NoError(t, ctx.Err(), "the restore waits for the connection")
			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, fmt.Sprintf("%s", err), tt.want)
		})
	}
}

// TestARestoreThatSentTheDumpLooksForPsql checks that the CLI does not wait for streamStall when psql is gone.
func TestARestoreThatSentTheDumpLooksForPsql(t *testing.T) {
	setForTest(t, &streamProgress, 100*time.Millisecond)
	tests := []struct {
		name    string
		check   string
		restore string
		wantErr error
	}{
		{name: "psql is gone", check: `echo ended; exit 0`, restore: `exec sleep 60`, wantErr: ErrConnectionLost},
		{name: "psql builds an index", check: `echo running; exit 0`, restore: `sleep 2; exit 0`},
		{name: "the Pod does not answer for a moment", check: `exit 1`, restore: `sleep 2; exit 0`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeExec(t, `if [[ "$*" == *"/proc/"* ]]; then `+tt.check+`; fi; cat >/dev/null; `+tt.restore)
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			box := &toolbox{k: testKube(), pod: "box"}

			err := box.execStream(ctx, bytes.NewReader([]byte("dump")), 4, new(bytes.Buffer), "restore", box.restoreStalled(), "psql")

			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

// TestARestoreWaitsForAPodThatDoesNotAnswer checks a Pod that stops to answer after a long load.
func TestARestoreWaitsForAPodThatDoesNotAnswer(t *testing.T) {
	setForTest(t, &streamStall, 100*time.Millisecond)
	fakeExec(t, `exit 1`)
	stalled := (&toolbox{k: testKube(), pod: "box"}).restoreStalled()
	time.Sleep((restoreStrikes + 1) * streamStall)

	require.NoError(t, stalled(t.Context()), "the first check without an answer")
	time.Sleep((restoreStrikes + 1) * streamStall)

	err := stalled(t.Context())
	require.ErrorIs(t, err, ErrConnectionLost)
	require.ErrorContains(t, err, "toolbox Pod box does not answer")
}

// TestRestoreScriptTellsThatPsqlEnded gives psql more of a dump than it reads, and keeps stdin open.
func TestRestoreScriptTellsThatPsqlEnded(t *testing.T) {
	bin := t.TempDir()
	for name, script := range map[string]string{"pg_restore": "#!/bin/sh\nexec cat\n", "psql": "#!/bin/sh\nhead -c 10 >/dev/null\nexit 3\n"} {
		require.NoError(t, os.WriteFile(filepath.Join(bin, name), []byte(script), 0o700))
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", "-c", restoreScript, "sh", "app", "", "")
	cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	ended := make(chan struct{})
	out := &markerWriter{found: func() { close(ended) }}
	cmd.Stdout = out
	require.NoError(t, cmd.Start())

	_, err = stdin.Write(bytes.Repeat([]byte("line\n"), 1<<19))
	require.NoError(t, err, "the script reads what psql leaves")
	select {
	case <-ended:
	case <-ctx.Done():
	}
	require.NoError(t, stdin.Close())
	err = cmd.Wait()

	require.Contains(t, out.String(), "\n"+tocMarker+"3\n")
	require.ErrorContains(t, err, "exit status 3")
}

func TestARestoreTellsHowFarItIs(t *testing.T) {
	setForTest(t, &streamProgress, 100*time.Millisecond)
	fakeExec(t, `if [[ "$*" == *"pg_restore --list"* ]]; then printf ';\n\nnullify-status:0\n'; exit 0; fi; cat >/dev/null; sleep 1; printf '\nnullify-status:0\n'; exit 0`,
		response{match: "kubectl*get deployment *", out: `{"spec":{"template":{"spec":{"initContainers":[{"name":"wait-for-schema","image":"schema-runner"}]}}}}`})
	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, "databases"), 0o700))
	for _, database := range []string{"app", "work"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, "databases", database+".dump"), make([]byte, 3<<20), 0o600))
	}
	var stderr lockedBuffer
	k := testKube()
	k.stderr = &stderr

	require.NoError(t, restoreDatabases(t.Context(), k, &chartValues{}, dir, []string{"app", "work"}))

	require.Regexp(t, `(?s)restoring database app \(1 of 2\)\n.*restore of database app: all 3 MiB sent after .*restored database app in \d+s\n`+
		`.*restoring database work \(2 of 2\)\n.*restore of database work: all 3 MiB sent after .*restored database work in \d+s\n`, stderr.String())
}

func TestStreamStatus(t *testing.T) {
	for _, tt := range []struct {
		name        string
		moved, size int64
		want        string
	}{
		{name: "a dump has no known size", moved: 130 << 20, want: "130 MiB after 30s"},
		{name: "a restore that sends the dump", moved: 130 << 20, size: 1777 << 20, want: "130 of 1777 MiB sent after 30s"},
		{name: "a restore that sent the dump", moved: 1777 << 20, size: 1777 << 20,
			want: "all 1777 MiB sent after 30s; PostgreSQL loads the last rows and builds the indexes, which can take longer than the rest"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, streamStatus(tt.moved, tt.size, 30*time.Second+200*time.Millisecond))
		})
	}
}

func TestAnExecWithoutAnAnswerStops(t *testing.T) {
	setForTest(t, &execLimit, 300*time.Millisecond)
	fakeExec(t, `exec sleep 60`)

	_, err := (&toolbox{k: testKube(), pod: "box"}).output(t.Context(), "nc")

	require.ErrorIs(t, err, ErrTimeout)
	require.ErrorContains(t, err, "no answer from Pod box")
}

func TestTOCScriptDrainsStdinWithoutDeadlock(t *testing.T) {
	binDir := t.TempDir()
	stub := "#!/bin/sh\nhead -c 65536 >/dev/null\ni=1\nwhile [ \"$i\" -le 4000 ]; do\n  printf '215; 1259 16385 TABLE public table_%d owner\\n' \"$i\"\n  i=$((i + 1))\ndone\n"
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "pg_restore"), []byte(stub), 0o700))

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "sh", "-c", tocScript)
	cmd.Env = append(os.Environ(), "PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	require.NoError(t, cmd.Start())

	// Write the entire payload before reading stdout so a script that prints
	// before draining stdin would fill both 64 KiB pipes and deadlock.
	payload := bytes.Repeat([]byte("A"), 2<<20)
	_, err = stdin.Write(payload)
	require.NoError(t, err)
	require.NoError(t, stdin.Close())

	outBytes, err := io.ReadAll(stdout)
	require.NoError(t, err)
	require.NoError(t, cmd.Wait(), "stderr: %s", stderr.String())

	toc, rest, ok := strings.Cut(string(outBytes), "\n"+tocMarker)
	require.True(t, ok, "missing tocMarker in output")
	require.Equal(t, "0", strings.TrimSpace(rest))
	require.Contains(t, toc, "table_1 owner")
	require.Contains(t, toc, "table_4000 owner")
}

func TestTOCScriptEmitsMarkerWhenStdinStaysOpen(t *testing.T) {
	binDir := t.TempDir()
	stub := "#!/bin/sh\ndd bs=1 count=16 >/dev/null 2>&1\nprintf '215; 1259 16385 TABLE public findings owner\\n'\n"
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "pg_restore"), []byte(stub), 0o700))

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "sh", "-c", tocScript)
	cmd.Env = append(os.Environ(), "PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)

	require.NoError(t, cmd.Start())
	_, err = stdin.Write(bytes.Repeat([]byte("P"), 64))
	require.NoError(t, err)

	// Keep stdin open (simulating a transport that does not deliver stdin EOF)
	// and confirm the marker still arrives promptly.
	got := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		chunk := make([]byte, 4096)
		for {
			n, readErr := stdout.Read(chunk)
			if n > 0 {
				buf.Write(chunk[:n])
				if strings.Contains(buf.String(), "\n"+tocMarker+"0\n") {
					got <- buf.String()
					return
				}
			}
			if readErr != nil {
				got <- buf.String()
				return
			}
		}
	}()

	select {
	case out := <-got:
		require.Contains(t, out, "\n"+tocMarker+"0\n")
	case <-time.After(3 * time.Second):
		t.Fatal("tocScript did not emit status marker while stdin remained open")
	}

	require.NoError(t, stdin.Close())
	require.NoError(t, cmd.Wait())
}

func TestDumpHeadTOCFallsBackToSPDYOnRetry(t *testing.T) {
	setForTest(t, &dumpRetryDelay, 0)
	t.Setenv("KUBECTL_REMOTE_COMMAND_WEBSOCKETS", "")
	require.NoError(t, os.Unsetenv("KUBECTL_REMOTE_COMMAND_WEBSOCKETS"))

	path := filepath.Join(t.TempDir(), "dump")
	require.NoError(t, os.WriteFile(path, []byte("PGDMP"), 0o600))

	fake := fakeExec(t, `printf '%s\n' "${KUBECTL_REMOTE_COMMAND_WEBSOCKETS:-<unset>}" >>"$FAKE_DIR/ws.log"; echo 'error: read tcp: connection reset by peer' >&2; exit 1`)
	box := &toolbox{k: testKube(), pod: "box"}

	_, err := box.dumpTOC(t.Context(), path)
	require.ErrorIs(t, err, ErrConnectionLost)
	require.Equal(t, []string{"<unset>", "false", "<unset>"}, strings.Split(strings.TrimSpace(string(mustRead(t, filepath.Join(fake, "ws.log")))), "\n"))

	t.Run("respects explicit caller env", func(t *testing.T) {
		t.Setenv("KUBECTL_REMOTE_COMMAND_WEBSOCKETS", "true")
		fakePinned := fakeExec(t, `printf '%s\n' "${KUBECTL_REMOTE_COMMAND_WEBSOCKETS:-<unset>}" >>"$FAKE_DIR/ws.log"; echo 'error: read tcp: connection reset by peer' >&2; exit 1`)
		_, err := box.dumpTOC(t.Context(), path)
		require.ErrorIs(t, err, ErrConnectionLost)
		require.Equal(t, []string{"true", "true", "true"}, strings.Split(strings.TrimSpace(string(mustRead(t, filepath.Join(fakePinned, "ws.log")))), "\n"))
	})
}

// TestTheFirstConnectionOfABackupIsShort loses the answer to the first queries
// of a new Pod, as a NetworkPolicy that applies late does.
func TestTheFirstConnectionOfABackupIsShort(t *testing.T) {
	setForTest(t, &dumpRetryDelay, 0)
	for _, tt := range []struct {
		name, script string
		limit        time.Duration
		wantErr      error
		wantCalls    int
		want         string
	}{
		{name: "an answer", script: "exit 0", limit: time.Minute, wantCalls: 1},
		{name: "the first connection hangs", script: "if (( n < 2 )); then exec sleep 60; fi; exit 0", limit: 3 * time.Second, wantCalls: 2, want: "no answer in 3s; trying again (attempt 2 of 5)"},
		{name: "a refused connection", script: "if (( n < 3 )); then echo 'connection refused' >&2; exit 2; fi; exit 0", limit: time.Minute, wantCalls: 3, want: "connection refused"},
		{name: "no answer at all", script: "echo 'no route' >&2; exit 2", limit: time.Minute, wantErr: ErrCommand, wantCalls: firstQueryAttempts, want: "no route"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			setForTest(t, &firstQueryLimit, tt.limit)
			dir := fakeExec(t, tt.script)
			var stderr bytes.Buffer
			k := testKube()
			k.stderr = &stderr

			err := (&toolbox{k: k, pod: "box"}).waitDatabase(t.Context(), &chartValues{}, "nullify")

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantCalls, execCalls(t, dir))
			require.Contains(t, stderr.String(), tt.want)
		})
	}
}
