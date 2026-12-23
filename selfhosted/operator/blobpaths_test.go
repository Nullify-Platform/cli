package operator

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestCheckObjectStorePaths proves that doctor names each kind of Pod that
// cannot download a signed URL, and never prints the signature.
func TestCheckObjectStorePaths(t *testing.T) {
	const (
		signed      = "http://nullify-minio.nullify.svc:9000/a/probe?X-Amz-Signature=secret"
		unreachable = "wget: can't connect to remote host (10.0.1.2): Operation timed out"
		remote      = "command terminated with exit code 1"
		again       = "run nullify selfhosted doctor --in-cluster again"
	)
	passed := func(pod string) checkResult {
		return checkResult{check: blobPathsCheck, status: statusPass, detail: pod + " downloads a signed object store URL"}
	}
	failed := func(pod, cause string) checkResult {
		return checkResult{check: blobPathsCheck, status: statusFail, fix: blobPathsFix, detail: pod + " cannot download a signed object store URL: " + cause}
	}
	tests := []struct {
		name     string
		workload response
		task     response
		sandbox  response
		want     []checkResult
	}{
		{name: "every Pod reaches the store", workload: response{out: signed}, task: response{out: "blob-path-ok\n"}, sandbox: response{out: "blob-path-ok\n"},
			want: []checkResult{passed("a workload Pod"), passed("a task Job Pod"), passed("a sandbox Pod")}},
		{name: "the task Job Pod does not reach the store", workload: response{out: signed}, task: response{out: unreachable}, sandbox: response{out: "blob-path-ok\n"},
			want: []checkResult{passed("a workload Pod"), failed("a task Job Pod", "the download failed: "+unreachable), passed("a sandbox Pod")}},
		{name: "the sandbox Pod does not reach the store", workload: response{out: signed}, task: response{out: "blob-path-ok\n"}, sandbox: response{out: unreachable},
			want: []checkResult{passed("a workload Pod"), passed("a task Job Pod"), failed("a sandbox Pod", "the download failed: "+unreachable)}},
		{name: "the workload Pod does not reach the store",
			workload: response{exit: 1, stderr: "k8s preflight: Get \"" + signed + "\": i/o timeout\n" + remote},
			want:     []checkResult{failed("a workload Pod", "")}},
		{name: "an image without the flag", workload: response{exit: 1, stderr: "flag provided but not defined: -probe-url\ncommand terminated with exit code 2"},
			want: []checkResult{{check: blobPathsCheck, status: statusWarn, detail: "not checked with this release: ", fix: "upgrade the release, then " + again}}},
		{name: "a lost connection to the Kubernetes API says nothing about the store", workload: response{exit: 1, stderr: "error: unable to upgrade connection"},
			want: []checkResult{{check: blobPathsCheck, status: statusWarn, detail: "a workload Pod is not tested: ", fix: "correct the cause and " + again}}},
		{name: "a Pod whose log cannot be read", workload: response{out: signed}, task: response{exit: 1, stderr: "Forbidden"}, sandbox: response{out: "blob-path-ok\n"},
			want: []checkResult{passed("a workload Pod"),
				{check: blobPathsCheck, status: statusWarn, detail: "a task Job Pod is not tested: ", fix: "correct the cause and " + again}, passed("a sandbox Pod")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.workload.match = "kubectl*exec nullify-*k8s-preflight -probe-url"
			tt.task.match = "kubectl*--namespace nullify-jobs logs nullify-blob-path-probe-task-*"
			tt.sandbox.match = "kubectl*--namespace nullify-jobs logs nullify-blob-path-probe-sandbox-*"
			deployment := strings.Replace(apiDeployment, `"containers":`, `"initContainers":[{"name":"wait-for-schema","image":"schema-runner"}],"containers":`, 1)
			log := fakeTools(t, append([]response{tt.workload, tt.task, tt.sandbox, {match: "kubectl*get deployment nullify-api*", out: deployment}}, sandboxProbeCluster...))
			values, err := decodeValues(mustMap(t, `{"objectStore":{"mode":"internal"}}`))
			require.NoError(t, err)
			k := testKube()
			r := &report{table: true}

			checkObjectStorePaths(t.Context(), k, values, r)

			require.Len(t, r.results, len(tt.want))
			for i, want := range tt.want {
				got := r.results[i]
				require.Equal(t, want.check, got.check)
				require.Equal(t, want.status, got.status)
				require.Contains(t, got.detail, want.detail)
				require.Equal(t, want.fix, got.fix)
				require.NotContains(t, got.detail, "X-Amz-Signature")
			}
			require.NotContains(t, strings.Join(loggedCalls(t, log), "\n")+k.stderr.(*bytes.Buffer).String(), "X-Amz-Signature")
		})
	}
}

// TestBlobPathProbeScript proves that the script reports a download, and the
// reason of a failure without the signature of the URL.
func TestBlobPathProbeScript(t *testing.T) {
	tests := []struct {
		name    string
		wget    string
		wantErr error
		wantNot string
	}{
		{name: "downloaded", wget: "printf content", wantNot: "content"},
		{name: "refused", wget: `echo "wget: $7 refused" >&2; exit 1`, wantErr: ErrObjectStorePath, wantNot: "Signature"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bin := t.TempDir()
			for tool, body := range map[string]string{"wget": tt.wget, "sleep": "exit 0"} {
				require.NoError(t, os.WriteFile(filepath.Join(bin, tool), []byte("#!/bin/sh\n"+body+"\n"), 0o700))
			}
			command := exec.CommandContext(t.Context(), "sh", "-c", blobPathProbeScript)
			command.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "BLOB_URL=http://store/a?X-Amz-Signature=secret")

			output, err := command.Output()

			require.NoError(t, err)
			require.ErrorIs(t, blobPathError(string(output)), tt.wantErr)
			require.NotContains(t, string(output), tt.wantNot)
		})
	}
}
