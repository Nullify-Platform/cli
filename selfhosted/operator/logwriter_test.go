package operator

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

const (
	keyBegin = "-----BEGIN PRIVATE KEY-----"
	keyEnd   = "-----END PRIVATE KEY-----"
	keyLine1 = "bWFkZS11cC1rZXktbGluZS1vbmUtZm9yLWEtdGVzdA"
	keyLine2 = "bWFkZS11cC1rZXktbGluZS10d28="
)

// TestLogWriterMasksAKeyThatArrivesInParts writes each part on its own, as
// kubectl does.
func TestLogWriterMasksAKeyThatArrivesInParts(t *testing.T) {
	for _, tt := range []struct {
		name  string
		parts []string
		want  string
	}{
		{name: "a line in each part", parts: []string{"start\n", keyBegin + "\n", keyLine1 + "\n", keyLine2 + "\n", keyEnd + "\n", "ready\n"}, want: "start\n[REDACTED]\nready\n"},
		{name: "parts that end inside a line", parts: []string{"load " + keyBegin[:9], keyBegin[9:] + "\n" + keyLine1[:7], keyLine1[7:] + "\n" + keyEnd, "\nready\n"}, want: "load [REDACTED]\nready\n"},
		{name: "the lines of two Pods mix", parts: []string{"[pod/a/api] " + keyBegin + "\n", "[pod/b/api] ready\n", "[pod/a/api] " + keyLine1 + "\n", "[pod/a/api] " + keyEnd + "\n", "[pod/a/api] ready\n"}, want: "[pod/a/api] [REDACTED]\n[pod/b/api] ready\n[pod/a/api] ready\n"},
		{name: "a time before each line", parts: []string{"10:00 " + keyBegin + "\n", "10:00 " + keyLine1 + "\n", "10:00 " + keyEnd + "\n", "10:01 ready now\n"}, want: "10:00 [REDACTED]\n10:01 ready now\n"},
		{name: "the log starts inside the key", parts: []string{keyLine1 + "\n", keyLine2 + "\n", keyEnd + "\n", "ready\n"}, want: "[REDACTED]\nready\n"},
		{name: "the log ends inside the key", parts: []string{keyBegin + "\n", keyLine1}, want: "[REDACTED]\n[REDACTED]"},
		{name: "one JSON line in each part", parts: []string{`{"msg":"a"}` + "\n", `{"msg":"b"}` + "\n"}, want: `{"msg":"a"}` + "\n" + `{"msg":"b"}` + "\n"},
		{name: "a message that names the first line only", parts: []string{"no " + keyBegin + " found\n", "try the next file\n", "ready\n"}, want: "no [REDACTED]\ntry the next file\nready\n"},
		{name: "encrypted, with a time before each line", parts: []string{"10:00 " + keyBegin + "\n", "10:00 Proc-Type: 4,ENCRYPTED\n", "10:00 DEK-Info: AES-256-CBC,00FF\n", "10:00 \n", "10:00 " + keyLine1 + "\n", "10:00 " + keyEnd + "\n", "ready now\n"}, want: "10:00 [REDACTED]\nready now\n"},
		{name: "a JSON record for each line", parts: []string{`{"msg":"` + keyBegin + `"}` + "\n", `{"msg":"` + keyLine1 + `"}` + "\n", `{"msg":"` + keyEnd + `"}` + "\n"}, want: `{"msg":"[REDACTED]` + "\n" + `"}` + "\n"},
		{name: "an error after a message that names the first line", parts: []string{"no " + keyBegin + "\n", "open nullify/configuration-of-the-api failed\n", "id " + keyLine1 + "\n"}, want: "no [REDACTED]\nopen nullify/configuration-of-the-api failed\nid [REDACTED]\n"},
		{name: "text before a last line without a key", parts: []string{"expected " + keyEnd + " here\n"}, want: "expected [REDACTED] here\n"},
		{name: "more lines than a key has", parts: append(slices.Repeat([]string{keyLine1 + "\n"}, heldLines+1), "ready now\n"), want: strings.Repeat(keyLine1+"\n", heldLines+1) + "ready now\n"},
		{name: "an encoded line that is no key", parts: []string{keyLine1 + "\n", "ready now\n"}, want: keyLine1 + "\nready now\n"},
		{name: "an encoded line at the end", parts: []string{"id\n", keyLine1 + "\n"}, want: "id\n" + keyLine1 + "\n"},
		{name: "a key on one line", parts: []string{"a " + keyBegin + keyLine1 + keyEnd + " b\n", "ready\n"}, want: "a [REDACTED] b\nready\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			w := &logWriter{out: &out}

			for _, part := range tt.parts {
				n, err := w.Write([]byte(part))
				require.NoError(t, err)
				require.Equal(t, len(part), n)
			}
			w.flush()

			require.Equal(t, tt.want, out.String())
		})
	}
}

// TestCommandsMaskAKeyInALog runs the commands that show the log of a Pod. The
// log has a whole key, and starts inside another one.
func TestCommandsMaskAKeyInALog(t *testing.T) {
	const log = keyLine2 + "00\n" + keyEnd + "\nerror: bad key " + keyBegin + "\n" + keyLine1 + "\n" + keyEnd + "\nconnected\n"
	const pods = `{"items":[{"metadata":{"name":"nullify-api-1","namespace":"nullify","labels":{"app.kubernetes.io/component":"api"}},"spec":{"containers":[{"name":"api"}]},"status":{"phase":"Running","containerStatuses":[{"name":"api","ready":false,"restartCount":3,"state":{"waiting":{"reason":"CrashLoopBackOff"}},"lastState":{"terminated":{"exitCode":1}}}]}}]}`
	bundle := filepath.Join(t.TempDir(), "bundle.tar.gz")
	for _, tt := range []struct {
		name string
		args []string
		pods string
		read func(t *testing.T, stdout string) string
	}{
		{name: "logs", args: []string{"logs", "api"}, pods: "pod/nullify-api-1\n", read: printed},
		{name: "diagnose", args: []string{"diagnose"}, pods: pods, read: printed},
		{name: "support-bundle", args: []string{"support-bundle", "--full", "--file", bundle}, pods: pods, read: func(t *testing.T, _ string) string { return bundleText(t, bundle) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			fakeTools(t, []response{
				{match: "helm*list*", out: installed},
				{match: "kubectl*logs *", out: log},
				{match: "kubectl*get pods*", out: tt.pods},
				{match: "kubectl*get *", out: `{"items":[]}`},
			})

			stdout, _, _ := runSelfhosted(t, Options{}, append(tt.args, "--kube-context", "east")...)

			text := tt.read(t, stdout)
			require.Contains(t, text, "connected")
			require.NotContains(t, text, keyLine1)
			require.NotContains(t, text, keyLine2)
		})
	}
}

func printed(_ *testing.T, stdout string) string { return stdout }

func bundleText(t *testing.T, path string) string {
	t.Helper()
	file, err := os.Open(path)
	require.NoError(t, err)
	defer func() { _ = file.Close() }()
	unzipped, err := gzip.NewReader(file)
	require.NoError(t, err)

	var text bytes.Buffer
	archive := tar.NewReader(unzipped)
	_, err = archive.Next()
	for ; err == nil; _, err = archive.Next() {
		_, copyErr := io.Copy(&text, archive)
		require.NoError(t, copyErr)
	}
	require.ErrorIs(t, err, io.EOF)
	return text.String()
}

// TestLogWriterReleasesHeldLinesInAFollowedLog writes a part each second, and
// then nothing more.
func TestLogWriterReleasesHeldLinesInAFollowedLog(t *testing.T) {
	record := func(text string) string { return `{"msg":"` + text + `"}` + "\n" }
	for _, tt := range []struct {
		name  string
		parts []string
		quiet time.Duration
		want  string
	}{
		{name: "before the time", parts: []string{"no " + keyBegin + "\n", "use the default\n"}, quiet: time.Second, want: "no [REDACTED]\n"},
		{name: "the log is quiet", parts: []string{"no " + keyBegin + "\n", "use the default\n"}, quiet: time.Minute, want: "no [REDACTED]\nuse the default\n"},
		{name: "a line each second", parts: []string{"no " + keyBegin + "\n", "one a\n", "two b\n", "three c\n", "four d\n"}, quiet: 0, want: "no [REDACTED]\none a\ntwo b\nthree c\nfour d\n"},
		{name: "a pause inside a key", parts: []string{record(keyBegin), record(keyLine1), record("a b"), record("a b"), record(keyLine1), record(keyEnd)}, quiet: time.Minute,
			want: `{"msg":"[REDACTED]` + "\n" + record("[REDACTED]") + record("a b") + record("a b") + record("[REDACTED]") + record("[REDACTED]")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var out bytes.Buffer
				w := &logWriter{out: &out}

				for _, part := range tt.parts {
					_, err := w.Write([]byte(part))
					require.NoError(t, err)
					time.Sleep(time.Second)
				}
				time.Sleep(tt.quiet)
				synctest.Wait()

				require.Equal(t, tt.want, out.String())
			})
		})
	}
}

func TestLastErrorMasksAKey(t *testing.T) {
	for _, tt := range []struct {
		name, log, want string
	}{
		{name: "the log ends inside a key", log: "starting\n" + keyBegin + "\n" + keyLine1, want: "[REDACTED]"},
		{name: "an error after a message that names the first line", log: "no " + keyBegin + "\nerror: no file\n", want: "error: no file"},
		{name: "a JSON error that names the first line", log: `{"level":"error","msg":"no ` + keyBegin + ` in the file"}` + "\n" + `{"level":"info","msg":"stop"}`, want: "no [REDACTED]"},
		{name: "a key in JSON lines", log: `{"level":"info","msg":"` + keyBegin + `"}` + "\n" + `{"level":"info","msg":"` + keyLine1 + `"}`, want: "[REDACTED]"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, lastError(tt.log))
		})
	}
}
