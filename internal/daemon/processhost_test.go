//go:build !windows

package daemon

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/procports"
)

const processHostTestEnv = "NULLIFY_TEST_PROCESS_HOST"

// TestProcessHostProcess plays `nullify daemon` for the process host tests.
// It runs only as a child of those tests: as the process host, as the
// command runner, or as a command that listens on a loopback port.
func TestProcessHostProcess(t *testing.T) {
	if os.Getenv(processHostTestEnv) == "" {
		t.Skip("runs only as a child of the process host tests")
	}
	args := os.Args[slices.Index(os.Args, "--")+1:]
	switch args[0] {
	case "process-host":
		_ = ServeProcessHost(args[1], os.Stdin, os.Stdout)
		os.Exit(0)
	case "process-run":
		os.Exit(RunInProcessHost(args[1], args[3:]))
	case "listen":
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			os.Exit(2)
		}
		fmt.Println(ln.Addr().(*net.TCPAddr).Port)
		time.Sleep(time.Minute)
		os.Exit(0)
	}
	os.Exit(2)
}

func testProcessHost(t *testing.T) *processHost {
	t.Helper()
	t.Setenv(processHostTestEnv, "1")
	host := newProcessHost([]string{os.Args[0], "-test.run=^TestProcessHostProcess$", "--"})
	t.Cleanup(host.Stop)
	return host
}

func TestProcessHostRunsCommandsUnderOneProcess(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	tests := []struct {
		name     string
		script   string
		wantCode int
		wantOut  string
	}{
		{name: "the output of the command", script: "echo hello", wantCode: 0, wantOut: "hello\n"},
		{name: "the exit code of the command", script: "echo failed >&2; exit 3", wantCode: 3, wantOut: "failed\n"},
		{name: "a command is a child of the host", script: "echo $PPID", wantCode: 0, wantOut: "{host}\n"},
		{name: "the folder and environment of the caller", script: "pwd; echo $GREETING", wantCode: 0, wantOut: "{dir}\nhi\n"},
		{name: "a command that a signal ends", script: "kill -TERM $$", wantCode: -1, wantOut: ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			host := testProcessHost(t)
			path, args, err := host.Wrap("/bin/sh", []string{"sh", "-c", tc.script})
			require.NoError(t, err)
			cmd := exec.Command(path)
			cmd.Args, cmd.Dir, cmd.Env = args, dir, append(os.Environ(), "GREETING=hi")

			out, _ := cmd.CombinedOutput()

			want := strings.NewReplacer("{host}", strconv.Itoa(host.PID()), "{dir}", dir).Replace(tc.wantOut)
			require.Equal(t, want, string(out))
			require.Equal(t, tc.wantCode, cmd.ProcessState.ExitCode())
		})
	}
}

func TestProcessHostTreeHoldsThePortsOfItsCommands(t *testing.T) {
	tests := []struct {
		name      string
		stopFirst bool
		wantFound bool
	}{
		{name: "a command that listens on loopback", stopFirst: false, wantFound: true},
		{name: "the host after it stops", stopFirst: true, wantFound: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			host := testProcessHost(t)
			path, args, err := host.Wrap(os.Args[0], []string{os.Args[0], "-test.run=^TestProcessHostProcess$", "--", "listen"})
			require.NoError(t, err)
			cmd := exec.Command(path)
			cmd.Args = args
			stdout, err := cmd.StdoutPipe()
			require.NoError(t, err)
			require.NoError(t, cmd.Start())
			t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
			line, err := bufio.NewReader(stdout).ReadString('\n')
			require.NoError(t, err)
			port, err := strconv.Atoi(strings.TrimSpace(line))
			require.NoError(t, err)

			stops := map[bool]func(){true: host.Stop, false: func() {}}
			stops[tc.stopFirst]()
			ports, err := procports.Loopback(host.PID())

			require.NoError(t, err)
			require.Equal(t, tc.wantFound, slices.Contains(ports, port))
		})
	}
}
