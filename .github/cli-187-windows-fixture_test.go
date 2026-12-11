//go:build windows

package selfupdate

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestNativeSwapHelper(t *testing.T) {
	dir := os.Getenv("CLI187_FIXTURE_CHILD")
	if dir == "" {
		return
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "ready"), nil, 0o600))
	require.Eventually(t, func() bool {
		_, err := os.Stat(filepath.Join(dir, "finish"))
		return err == nil
	}, 10*time.Second, 25*time.Millisecond)
}

func TestNativeSwapWithRunningExecutable(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "fixture.exe")
	source, err := os.Executable()
	require.NoError(t, err)
	image, err := os.ReadFile(source)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(exe, image, 0o700))
	staged := filepath.Join(dir, "staged.exe")
	require.NoError(t, os.WriteFile(staged, []byte("isolated replacement"), 0o700))

	child := exec.Command(exe, "-test.run=^TestNativeSwapHelper$")
	child.Env = append(os.Environ(), "CLI187_FIXTURE_CHILD="+dir)
	require.NoError(t, child.Start())
	finished := make(chan struct{})
	var childErr error
	go func() {
		childErr = child.Wait()
		close(finished)
	}()
	t.Cleanup(func() {
		select {
		case <-finished:
		default:
			_ = child.Process.Kill()
			<-finished
		}
	})
	require.Eventually(t, func() bool {
		_, err := os.Stat(filepath.Join(dir, "ready"))
		return err == nil
	}, 8*time.Second, 25*time.Millisecond)

	require.NoError(t, swapExecutable(staged, exe))
	current, err := os.ReadFile(exe)
	require.NoError(t, err)
	require.Equal(t, "isolated replacement", string(current))
	backups, err := filepath.Glob(exe + ".old-*")
	require.NoError(t, err)
	require.Len(t, backups, 1)
	prior, err := os.ReadFile(backups[0])
	require.NoError(t, err)
	require.Equal(t, image, prior)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "finish"), nil, 0o600))

	select {
	case <-finished:
		require.NoError(t, childErr)
	case <-time.After(8 * time.Second):
		t.Fatal("The original process did not finish after replacement")
	}
}

func TestNativeMoveRetriesSharingViolation(t *testing.T) {
	dir := t.TempDir()
	from := filepath.Join(dir, "from.exe")
	to := filepath.Join(dir, "to.exe")
	require.NoError(t, os.WriteFile(from, []byte("source bytes"), 0o600))
	fromPath, err := syscall.UTF16PtrFromString(from)
	require.NoError(t, err)
	toPath, err := syscall.UTF16PtrFromString(to)
	require.NoError(t, err)
	handle, err := syscall.CreateFile(fromPath, syscall.GENERIC_READ, syscall.FILE_SHARE_READ, nil,
		syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	require.NoError(t, err)
	defer func() {
		if handle != syscall.InvalidHandle {
			_ = syscall.CloseHandle(handle)
		}
	}()
	require.True(t, errors.Is(syscall.MoveFile(fromPath, toPath), syscall.Errno(32)))

	moved := make(chan error, 1)
	go func() {
		moved <- moveExecutable(from, to)
	}()
	select {
	case early := <-moved:
		t.Fatalf("The move returned while the restrictive handle was open: %v", early)
	case <-time.After(250 * time.Millisecond):
	}
	require.NoError(t, syscall.CloseHandle(handle))
	handle = syscall.InvalidHandle
	select {
	case err := <-moved:
		require.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("The move did not finish after the handle closed")
	}
	data, err := os.ReadFile(to)
	require.NoError(t, err)
	require.Equal(t, "source bytes", string(data))
}
