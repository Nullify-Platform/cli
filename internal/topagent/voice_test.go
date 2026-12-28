package topagent

import (
	"context"
	"errors"
	"io"
	"os/exec"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestStripMarkdownForSpeech(t *testing.T) {
	input := "\x1b[32m## Summary\x1b[0m\n\n" +
		"- Checked **3 sessions** in `acme/api` ([details](https://app.nullify.ai/sessions/1))\n" +
		"- Fixed _SQL injection_ in `query.go`\n\n" +
		"```go\nfunc main() { fmt.Println(\"hello\") }\n```\n\n" +
		"> Ready to deploy!"

	got := StripMarkdownForSpeech(input)
	require.NotContains(t, got, "\x1b")
	require.NotContains(t, got, "##")
	require.NotContains(t, got, "**")
	require.NotContains(t, got, "`")
	require.NotContains(t, got, "https://")
	require.NotContains(t, got, "fmt.Println")
	require.Contains(t, got, "Summary")
	require.Contains(t, got, "Checked 3 sessions in acme/api (details)")
	require.Contains(t, got, "Code block omitted.")
	require.Contains(t, got, "Ready to deploy!")
}

func TestSystemSpeakerPlatformDetection(t *testing.T) {
	t.Setenv(EnvTTSCommand, "")

	spk, err := NewSystemSpeaker(SpeakerConfig{
		GOOS: "darwin",
		LookPath: func(name string) (string, error) {
			if name == "say" {
				return "/usr/bin/say", nil
			}
			return "", errors.New("not found")
		},
		Voice: "Samantha",
		Rate:  190,
	})
	require.NoError(t, err)
	require.Equal(t, "say", spk.Backend())
	sayArgs, sayStdin := spk.buildArgs("Hello world")
	require.Equal(t, []string{"-v", "Samantha", "-r", "190", "-f", "-"}, sayArgs)
	require.Equal(t, "Hello world", sayStdin)

	spkLinux, err := NewSystemSpeaker(SpeakerConfig{
		GOOS: "linux",
		LookPath: func(name string) (string, error) {
			if name == "spd-say" {
				return "/usr/bin/spd-say", nil
			}
			return "", errors.New("not found")
		},
	})
	require.NoError(t, err)
	require.Equal(t, "spd-say", spkLinux.Backend())

	_, err = NewSystemSpeaker(SpeakerConfig{
		GOOS: "linux",
		LookPath: func(string) (string, error) {
			return "", errors.New("not found")
		},
	})
	require.ErrorIs(t, err, ErrTTSUnavailable)
}

func TestSystemSpeakerNonBlockingAndBargeInCancel(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses POSIX sleep binary")
	}
	sleepBin, err := exec.LookPath("sleep")
	require.NoError(t, err)

	spk, err := NewSystemSpeaker(SpeakerConfig{
		Command: sleepBin,
		LookPath: func(string) (string, error) {
			return sleepBin, nil
		},
		CommandContext: func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
			return exec.CommandContext(ctx, sleepBin, "30")
		},
	})
	require.NoError(t, err)

	start := time.Now()
	require.NoError(t, spk.Speak(context.Background(), "**Speaking** now!"))
	require.Less(t, time.Since(start), 2*time.Second, "Speak must return immediately without blocking")
	require.True(t, spk.Speaking())

	// Barge-in cancellation stops playback promptly.
	cancelStart := time.Now()
	spk.Stop()
	require.Less(t, time.Since(cancelStart), 2*time.Second)
	require.False(t, spk.Speaking())

	// Calling Stop again when idle is a safe no-op.
	spk.Stop()
	require.False(t, spk.Speaking())
}

func TestCommandListenerAndFallback(t *testing.T) {
	t.Setenv(EnvSTTCommand, "")
	require.Nil(t, NewCommandListener(""))

	if runtime.GOOS == "windows" {
		t.Skip("uses POSIX echo command")
	}
	listener := NewCommandListener("printf 'list running sessions\\n'")
	require.NotNil(t, listener)
	got, err := listener.Listen(context.Background())
	require.NoError(t, err)
	require.Equal(t, "list running sessions", got)
}

func TestSystemSpeakerFlagInjectionPrevention(t *testing.T) {
	t.Setenv(EnvTTSCommand, "")
	payload := "-f/etc/passwd -o /tmp/out.aiff -w /tmp/out.wav"

	// say passes text over stdin via "-f -", never as a positional arg.
	saySpk, err := NewSystemSpeaker(SpeakerConfig{
		Command:  "say",
		LookPath: func(string) (string, error) { return "/usr/bin/say", nil },
	})
	require.NoError(t, err)
	args, stdinText := saySpk.buildArgs(payload)
	require.Equal(t, []string{"-f", "-"}, args)
	require.Equal(t, payload, stdinText)
	require.NotContains(t, args, payload)

	// espeak-ng passes text over stdin via "--stdin", never as a positional arg.
	espeakSpk, err := NewSystemSpeaker(SpeakerConfig{
		Command:  "espeak-ng",
		LookPath: func(string) (string, error) { return "/usr/bin/espeak-ng", nil },
	})
	require.NoError(t, err)
	args, stdinText = espeakSpk.buildArgs(payload)
	require.Equal(t, []string{"--stdin"}, args)
	require.Equal(t, payload, stdinText)
	require.NotContains(t, args, payload)

	// spd-say and generic backends separate options from text with "--".
	spdSpk, err := NewSystemSpeaker(SpeakerConfig{
		Command:  "spd-say",
		LookPath: func(string) (string, error) { return "/usr/bin/spd-say", nil },
	})
	require.NoError(t, err)
	args, stdinText = spdSpk.buildArgs(payload)
	require.Equal(t, []string{"--wait", "--", payload}, args)
	require.Empty(t, stdinText)

	if runtime.GOOS == "windows" {
		return
	}
	catBin, err := exec.LookPath("cat")
	require.NoError(t, err)

	var capturedArgs []string
	var capturedCmd *exec.Cmd
	var mu sync.Mutex
	realSay, err := NewSystemSpeaker(SpeakerConfig{
		Command:  "say",
		LookPath: func(string) (string, error) { return "/usr/bin/say", nil },
		CommandContext: func(ctx context.Context, _ string, a ...string) *exec.Cmd {
			mu.Lock()
			capturedArgs = append([]string(nil), a...)
			cmd := exec.CommandContext(ctx, catBin)
			capturedCmd = cmd
			mu.Unlock()
			return cmd
		},
	})
	require.NoError(t, err)
	require.NoError(t, realSay.Speak(context.Background(), "-f/etc/passwd"))
	require.NoError(t, realSay.Wait(context.Background()))

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []string{"-f", "-"}, capturedArgs)
	require.NotNil(t, capturedCmd)
	require.NotNil(t, capturedCmd.Stdin)
	// Confirm stdin was populated and consumed cleanly by cat.
	remaining, rerr := io.ReadAll(capturedCmd.Stdin)
	require.NoError(t, rerr)
	require.Empty(t, remaining)
}

func TestSystemSpeakerConcurrentSpeakDoesNotOrphanProcess(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses POSIX sleep binary")
	}
	sleepBin, err := exec.LookPath("sleep")
	require.NoError(t, err)

	spk, err := NewSystemSpeaker(SpeakerConfig{
		Command:  sleepBin,
		LookPath: func(string) (string, error) { return sleepBin, nil },
		CommandContext: func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
			return exec.CommandContext(ctx, sleepBin, "30")
		},
	})
	require.NoError(t, err)

	var wg sync.WaitGroup
	for i := range 6 {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			_ = spk.Speak(context.Background(), "hello concurrent speech")
			if n%2 == 0 {
				spk.Stop()
			}
		}(i)
	}
	wg.Wait()
	spk.Stop()
	require.False(t, spk.Speaking())
}
