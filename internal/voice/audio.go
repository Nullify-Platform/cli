// Package voice runs a duplex Assistant conversation through the AI gateway.
package voice

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"runtime"

	"github.com/nullify-platform/cli/internal/childenv"
)

// Audio exchanges signed 16-bit little-endian mono PCM at 16 kHz in and 24 kHz out.
// Capture runs until cancellation. Play must queue samples without blocking capture.
// Interrupt drops queued audio and stops playback. Run serializes Play and Interrupt.
type Audio interface {
	Capture(context.Context, func([]byte) error) error
	Play(context.Context, []byte) error
	Interrupt()
}

type device struct {
	path   string
	cancel context.CancelFunc
	queue  chan []byte
	done   chan error
}

// SystemAudio selects the default SoX input and output devices without opening them.
func SystemAudio() (Audio, error) {
	path, err := exec.LookPath("sox")
	if err != nil {
		return nil, errors.New("install SoX to use voice, or type your question")
	}
	return &device{path: path}, nil
}

func (d *device) command(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, d.path, append([]string{"-q", "--buffer", "1024"}, args...)...)
	cmd.Env = childenv.New(runtime.GOOS, "XDG_RUNTIME_DIR", "PULSE_SERVER").Filter(os.Environ())
	return cmd
}

func (d *device) Capture(ctx context.Context, send func([]byte) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := d.command(ctx, "-d", "-t", "raw", "-r", "16000", "-b", "16", "-e", "signed-integer", "-L", "-c", "1", "-")
	mic, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	defer func() { cancel(); _ = cmd.Wait() }()

	buf := make([]byte, 1024)
	for {
		if _, err := io.ReadFull(mic, buf); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return errors.New("microphone unavailable, check the default input and microphone permissions")
		}
		if err := send(buf); err != nil {
			return err
		}
	}
}

func (d *device) Play(ctx context.Context, pcm []byte) error {
	if d.cancel == nil {
		ctx, cancel := context.WithCancel(ctx)
		cmd := d.command(ctx, "-t", "raw", "-r", "24000", "-b", "16", "-e", "signed-integer", "-L", "-c", "1", "-", "-d")
		output, err := cmd.StdinPipe()
		if err != nil {
			cancel()
			return err
		}
		if err := cmd.Start(); err != nil {
			cancel()
			return err
		}

		queue, done := make(chan []byte, 128), make(chan error, 1)
		d.queue, d.done, d.cancel = queue, done, cancel
		go func() {
			defer close(done)
			defer func() { _ = output.Close(); _ = cmd.Wait() }()
			for {
				select {
				case <-ctx.Done():
					return
				case frame := <-queue:
					if _, err := output.Write(frame); err != nil {
						done <- errors.New("speaker unavailable, check the default audio output")
						return
					}
				}
			}
		}()
	}
	select {
	case err := <-d.done:
		return err
	case d.queue <- pcm:
		return nil
	default:
		return errors.New("speaker playback fell behind")
	}
}

func (d *device) Interrupt() {
	if d.cancel != nil {
		d.cancel()
		for range d.done {
		}
		d.cancel = nil
	}
}
