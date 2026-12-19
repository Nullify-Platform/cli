package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultHeartbeatInterval is the interval between keepalive ping frames.
	DefaultHeartbeatInterval = 10 * time.Second

	// DefaultHeartbeatTimeout is the maximum silence before treating a stream as dead.
	DefaultHeartbeatTimeout = 25 * time.Second
)

// StdioOptions configures the stateless SSH stdio bridge.
type StdioOptions struct {
	SocketPath        string
	BaseDir           string
	AutoStart         bool
	HeartbeatInterval time.Duration
	HeartbeatTimeout  time.Duration
	StartDaemon       func(ctx context.Context) error
}

// ServeStdio bridges NDJSON frames between stdin/stdout and the local daemon
// Unix socket. When AutoStart is true and the daemon is not running, it starts
// the daemon before dialing.
func ServeStdio(ctx context.Context, opts StdioOptions, stdin io.Reader, stdout io.Writer) error {
	baseDir := opts.BaseDir
	if baseDir == "" {
		var err error
		baseDir, err = DefaultBaseDir()
		if err != nil {
			return err
		}
	}
	sockPath := opts.SocketPath
	if sockPath == "" {
		sockPath = SocketPath(baseDir)
	}
	hbInterval := opts.HeartbeatInterval
	if hbInterval <= 0 {
		hbInterval = DefaultHeartbeatInterval
	}
	hbTimeout := opts.HeartbeatTimeout
	if hbTimeout <= 0 {
		hbTimeout = DefaultHeartbeatTimeout
	}

	conn, err := dialOrAutoStart(ctx, sockPath, baseDir, opts.AutoStart, opts.StartDaemon)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	bridgeCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	var unblockedStdin atomic.Bool

	// Unblock reads from conn and stdin when bridgeCtx ends.
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-bridgeCtx.Done()
		_ = conn.Close()
		if unblockReader(stdin) {
			unblockedStdin.Store(true)
		}
	}()

	sockWriter := NewWriter(conn)
	outWriter := NewWriter(stdout)
	sockReader := NewReader(conn, MaxLine)
	inReader := NewReader(stdin, MaxLine)

	var lastInbound atomic.Int64
	lastInbound.Store(time.Now().UnixNano())

	errCh := make(chan error, 3)

	// Daemon Unix socket -> stdout.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			env, err := sockReader.Next()
			if err != nil {
				errCh <- err
				return
			}
			if err := outWriter.WriteContext(bridgeCtx, env); err != nil {
				errCh <- err
				return
			}
		}
	}()

	// stdin -> Daemon Unix socket (handling ping/pong locally).
	inDone := make(chan struct{})
	go func() {
		defer close(inDone)
		for {
			env, err := inReader.Next()
			if err != nil {
				errCh <- err
				return
			}
			lastInbound.Store(time.Now().UnixNano())

			switch env.Type {
			case TypePing:
				if err := outWriter.WriteContext(bridgeCtx, Envelope{
					V:    ProtocolVersion,
					ID:   env.ID,
					Type: TypePong,
				}); err != nil {
					errCh <- err
					return
				}
				continue
			case TypePong:
				continue
			}

			if err := sockWriter.WriteContext(bridgeCtx, env); err != nil {
				errCh <- err
				return
			}
		}
	}()

	// Periodic heartbeat pings + dead peer detection.
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(hbInterval)
		defer ticker.Stop()
		for {
			select {
			case <-bridgeCtx.Done():
				errCh <- bridgeCtx.Err()
				return
			case now := <-ticker.C:
				last := time.Unix(0, lastInbound.Load())
				if now.Sub(last) > hbTimeout {
					errCh <- ErrHeartbeatTimeout
					return
				}
				if err := outWriter.WriteContext(bridgeCtx, Envelope{
					V:    ProtocolVersion,
					Type: TypePing,
				}); err != nil {
					errCh <- err
					return
				}
			}
		}
	}()

	err = <-errCh
	cancel()
	wg.Wait()
	if unblockedStdin.Load() {
		<-inDone
	}
	if errors.Is(ctx.Err(), context.Canceled) || errors.Is(err, io.EOF) || errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

func unblockReader(r io.Reader) bool {
	if r == nil {
		return true
	}
	if d, ok := r.(interface{ SetReadDeadline(time.Time) error }); ok {
		if err := d.SetReadDeadline(time.Now()); err == nil {
			return true
		}
	}
	if c, ok := r.(io.Closer); ok && r != os.Stdin {
		_ = c.Close()
		return true
	}
	return false
}

func dialOrAutoStart(
	ctx context.Context,
	sockPath, baseDir string,
	autoStart bool,
	starter func(context.Context) error,
) (net.Conn, error) {
	dialer := net.Dialer{Timeout: 2 * time.Second}
	conn, err := dialer.DialContext(ctx, "unix", sockPath)
	if err == nil {
		return conn, nil
	}
	if !autoStart {
		return nil, fmt.Errorf("%w: %v", ErrDaemonNotRunning, err)
	}

	if starter != nil {
		if sErr := starter(ctx); sErr != nil {
			return nil, fmt.Errorf("auto-start daemon: %w", sErr)
		}
	} else {
		if _, sErr := StartBackground(ctx, "", baseDir); sErr != nil {
			return nil, fmt.Errorf("auto-start daemon: %w", sErr)
		}
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, err = dialer.DialContext(ctx, "unix", sockPath)
		if err == nil {
			return conn, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	return nil, fmt.Errorf("%w: %v", ErrDaemonNotRunning, err)
}
