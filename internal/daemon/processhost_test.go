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
	"syscall"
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
	case "detach", "supervise":
		child := exec.Command(os.Args[0], "-test.run=^TestProcessHostProcess$", "--", "listen")
		child.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		out, err := child.StdoutPipe()
		if err != nil || child.Start() != nil {
			os.Exit(2)
		}
		line, _ := bufio.NewReader(out).ReadString('\n')
		fmt.Print(line)
		if args[0] == "supervise" {
			_ = child.Wait()
		}
		os.Exit(0)
	case "listen":
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			os.Exit(2)
		}
		fmt.Println(ln.Addr().(*net.TCPAddr).Port)
		for {
			conn, err := ln.Accept()
			if err != nil {
				os.Exit(0)
			}
			_ = conn.Close()
		}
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

// listenUnderHost starts the test listener in mode under host and returns
// its port.
func listenUnderHost(t *testing.T, host *processHost, mode string) int {
	t.Helper()
	path, args, err := host.Wrap(os.Args[0], []string{os.Args[0], "-test.run=^TestProcessHostProcess$", "--", mode})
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
	return port
}

// requireStopEnds starts the test listener in mode under a host, stops the
// host and checks that the listener stops too.
func requireStopEnds(t *testing.T, mode string) {
	t.Helper()
	host := testProcessHost(t)
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(listenUnderHost(t, host, mode)))
	conn, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	_ = conn.Close()

	host.Stop()

	require.Eventually(t, func() bool {
		_, err := net.DialTimeout("tcp", addr, time.Second)
		return err != nil
	}, 10*time.Second, 50*time.Millisecond)
}

func TestProcessHostStopEndsItsCommands(t *testing.T) {
	tests := []struct {
		name string
		mode string
	}{
		{name: "a command that still runs", mode: "listen"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			requireStopEnds(t, tc.mode)
		})
	}
}

func TestProcessHostStartsAgainAfterAFailedStart(t *testing.T) {
	tests := []struct {
		name     string
		firstErr bool
		wantOut  string
	}{
		{name: "a host that did not start is started on the next command", firstErr: true, wantOut: "hello\n"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tmp := shortTempDir(t)
			t.Setenv("TMPDIR", tmp)
			host := testProcessHost(t)
			good := host.self
			host.self = []string{"/bin/sh", "-c", "exit 1", "--"}
			_, _, err := host.Wrap("/bin/sh", []string{"sh", "-c", "echo hello"})
			require.Equal(t, tc.firstErr, err != nil)
			require.Eventually(t, func() bool {
				entries, err := os.ReadDir(tmp)
				return err == nil && len(entries) == 0
			}, 10*time.Second, 5*time.Millisecond, "the failed host must end and remove its folder")

			host.self = good
			path, args, err := host.Wrap("/bin/sh", []string{"sh", "-c", "echo hello"})
			require.NoError(t, err)
			cmd := exec.Command(path)
			cmd.Args = args
			out, err := cmd.Output()

			require.NoError(t, err)
			require.Equal(t, tc.wantOut, string(out))
		})
	}
}
