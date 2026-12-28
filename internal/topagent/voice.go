package topagent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"github.com/charmbracelet/x/ansi"
)

const (
	// EnvTTSCommand overrides the system TTS command when set.
	EnvTTSCommand = "NULLIFY_TTS_CMD"
	// EnvSTTCommand configures an optional speech-to-text dictation command hook.
	EnvSTTCommand = "NULLIFY_STT_CMD"
)

var (
	// ErrTTSUnavailable indicates that no system speech synthesizer was found.
	ErrTTSUnavailable = errors.New("no text-to-speech binary available")
	// ErrSTTUnavailable indicates that no speech-to-text command hook is configured.
	ErrSTTUnavailable = errors.New("speech-to-text command is not configured")

	reFencedCode   = regexp.MustCompile("(?s)```[^`]*```")
	reInlineCode   = regexp.MustCompile("`([^`]+)`")
	reMarkdownImg  = regexp.MustCompile(`!\[([^\]]*)\]\([^)]+\)`)
	reMarkdownLink = regexp.MustCompile(`\[([^\]]+)\]\([^)]+\)`)
	reHeading      = regexp.MustCompile(`(?m)^[ \t]{0,3}#{1,6}[ \t]+`)
	reBlockquote   = regexp.MustCompile(`(?m)^[ \t]*>[ \t]?`)
	reListBullet   = regexp.MustCompile(`(?m)^[ \t]*([-*+]|\d+\.)[ \t]+`)
	reHRule        = regexp.MustCompile(`(?m)^[ \t]*([-*_]){3,}[ \t]*$`)
	reTableSep     = regexp.MustCompile(`(?m)^[ \t]*\|?([ \t]*:?-+:?[ \t]*\|)+[ \t]*:?-+:?[ \t]*\|?[ \t]*$`)
	reEmphasis     = regexp.MustCompile(`(\*\*|__|~~|\*|_)`)
	reHTMLTag      = regexp.MustCompile(`<[^>]+>`)
	reMultiSpace   = regexp.MustCompile(`[ \t]{2,}`)
	reMultiNewline = regexp.MustCompile(`\n{2,}`)
)

// StripMarkdownForSpeech turns markdown and terminal-styled output into clean,
// natural plain text suitable for speech synthesis.
func StripMarkdownForSpeech(text string) string {
	s := ansi.Strip(text)
	s = strings.ReplaceAll(s, "\r\n", "\n")

	s = reFencedCode.ReplaceAllString(s, " Code block omitted. ")
	s = reMarkdownImg.ReplaceAllString(s, "$1")
	s = reMarkdownLink.ReplaceAllString(s, "$1")
	s = reInlineCode.ReplaceAllString(s, "$1")
	s = reTableSep.ReplaceAllString(s, "")
	s = reHRule.ReplaceAllString(s, "")
	s = reHeading.ReplaceAllString(s, "")
	s = reBlockquote.ReplaceAllString(s, "")
	s = reListBullet.ReplaceAllString(s, "")
	s = reEmphasis.ReplaceAllString(s, "")
	s = reHTMLTag.ReplaceAllString(s, "")

	lines := strings.Split(s, "\n")
	cleaned := make([]string, 0, len(lines))
	for _, line := range lines {
		line = strings.ReplaceAll(line, "|", ", ")
		line = reMultiSpace.ReplaceAllString(strings.TrimSpace(line), " ")
		if line != "" {
			cleaned = append(cleaned, line)
		}
	}
	joined := strings.Join(cleaned, "\n")
	joined = reMultiNewline.ReplaceAllString(joined, "\n")
	joined = strings.ReplaceAll(joined, "\n", ". ")
	joined = strings.ReplaceAll(joined, ".. ", ". ")
	joined = strings.ReplaceAll(joined, ":. ", ": ")
	joined = strings.ReplaceAll(joined, "?. ", "? ")
	joined = strings.ReplaceAll(joined, "!. ", "! ")
	return strings.TrimSpace(reMultiSpace.ReplaceAllString(joined, " "))
}

// SpeakerConfig configures a SystemSpeaker.
type SpeakerConfig struct {
	// Command overrides automatic platform TTS binary detection (e.g. "say" or "espeak-ng").
	Command string
	// Voice selects a named voice when supported by the TTS backend.
	Voice string
	// Rate sets words per minute when positive.
	Rate int
	// LookPath overrides exec.LookPath for testing.
	LookPath func(string) (string, error)
	// GOOS overrides runtime.GOOS for testing.
	GOOS string
	// CommandContext overrides exec.CommandContext for testing.
	CommandContext func(ctx context.Context, name string, args ...string) *exec.Cmd
}

// SystemSpeaker runs non-blocking local TTS (macOS say / Linux espeak-ng or
// spd-say) with immediate barge-in cancellation.
type SystemSpeaker struct {
	bin        string
	backend    string
	voice      string
	rate       int
	cmdContext func(ctx context.Context, name string, args ...string) *exec.Cmd

	speakMu sync.Mutex
	mu      sync.Mutex
	seq     uint64
	active  *speechProcess
}

type speechProcess struct {
	cancel context.CancelFunc
	cmd    *exec.Cmd
	done   chan struct{}
	err    error
}

// NewSystemSpeaker detects an available local TTS binary and builds a SystemSpeaker.
func NewSystemSpeaker(cfg SpeakerConfig) (*SystemSpeaker, error) {
	lookPath := cfg.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	goos := cfg.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	cmdContext := cfg.CommandContext
	if cmdContext == nil {
		cmdContext = exec.CommandContext
	}

	bin, backend, err := resolveTTSBinary(cfg.Command, goos, lookPath)
	if err != nil {
		return nil, err
	}
	return &SystemSpeaker{
		bin:        bin,
		backend:    backend,
		voice:      strings.TrimSpace(cfg.Voice),
		rate:       cfg.Rate,
		cmdContext: cmdContext,
	}, nil
}

func resolveTTSBinary(override, goos string, lookPath func(string) (string, error)) (string, string, error) {
	if cmd := strings.TrimSpace(override); cmd != "" {
		path, err := lookPath(cmd)
		if err != nil {
			return "", "", fmt.Errorf("%w: %s", ErrTTSUnavailable, cmd)
		}
		return path, ttsBackendName(cmd), nil
	}
	if envCmd := strings.TrimSpace(os.Getenv(EnvTTSCommand)); envCmd != "" {
		path, err := lookPath(envCmd)
		if err != nil {
			return "", "", fmt.Errorf("%w: %s", ErrTTSUnavailable, envCmd)
		}
		return path, ttsBackendName(envCmd), nil
	}

	var candidates []string
	switch goos {
	case "darwin":
		candidates = []string{"say"}
	case "linux":
		candidates = []string{"espeak-ng", "spd-say", "espeak"}
	default:
		candidates = []string{"say", "espeak-ng", "spd-say"}
	}
	for _, name := range candidates {
		if path, err := lookPath(name); err == nil {
			return path, ttsBackendName(name), nil
		}
	}
	return "", "", ErrTTSUnavailable
}

func ttsBackendName(bin string) string {
	lower := strings.ToLower(bin)
	switch {
	case strings.HasSuffix(lower, "/say") || lower == "say":
		return "say"
	case strings.Contains(lower, "spd-say"):
		return "spd-say"
	case strings.Contains(lower, "espeak"):
		return "espeak"
	default:
		return "generic"
	}
}

// Backend returns the detected speech backend name (say, espeak, spd-say, or generic).
func (s *SystemSpeaker) Backend() string {
	if s == nil {
		return ""
	}
	return s.backend
}

// Speak strips markdown from text and starts speaking asynchronously.
// Any utterance already in progress is cancelled immediately (barge-in).
func (s *SystemSpeaker) Speak(ctx context.Context, text string) error {
	if s == nil {
		return nil
	}
	clean := StripMarkdownForSpeech(text)
	if clean == "" {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	s.speakMu.Lock()
	defer s.speakMu.Unlock()

	s.Stop()

	s.mu.Lock()
	seq := s.seq
	s.mu.Unlock()

	speakCtx, cancel := context.WithCancel(ctx)
	args, stdinText := s.buildArgs(clean)
	cmd := s.cmdContext(speakCtx, s.bin, args...)
	if stdinText != "" {
		cmd.Stdin = strings.NewReader(stdinText)
	}
	if err := cmd.Start(); err != nil {
		cancel()
		return fmt.Errorf("start speech synthesizer %s: %w", s.backend, err)
	}

	proc := &speechProcess{
		cancel: cancel,
		cmd:    cmd,
		done:   make(chan struct{}),
	}

	s.mu.Lock()
	if s.seq != seq {
		s.mu.Unlock()
		cancel()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
		close(proc.done)
		return nil
	}
	displaced := s.active
	s.active = proc
	s.mu.Unlock()

	if displaced != nil {
		displaced.cancel()
		if displaced.cmd != nil && displaced.cmd.Process != nil {
			_ = displaced.cmd.Process.Kill()
		}
		<-displaced.done
	}

	go func() {
		defer close(proc.done)
		defer cancel()
		proc.err = cmd.Wait()
		s.mu.Lock()
		if s.active == proc {
			s.active = nil
		}
		s.mu.Unlock()
	}()
	return nil
}

// Stop immediately cancels any active TTS playback (barge-in) and waits for the
// child process to exit cleanly.
func (s *SystemSpeaker) Stop() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.seq++
	proc := s.active
	s.active = nil
	s.mu.Unlock()
	if proc == nil {
		return
	}
	proc.cancel()
	if proc.cmd != nil && proc.cmd.Process != nil {
		_ = proc.cmd.Process.Kill()
	}
	<-proc.done
}

// Speaking reports whether an utterance is currently playing.
func (s *SystemSpeaker) Speaking() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active != nil
}

// Wait blocks until the current utterance finishes or ctx is cancelled.
func (s *SystemSpeaker) Wait(ctx context.Context) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	proc := s.active
	s.mu.Unlock()
	if proc == nil {
		return nil
	}
	select {
	case <-proc.done:
		return proc.err
	case <-ctx.Done():
		s.Stop()
		return ctx.Err()
	}
}

func (s *SystemSpeaker) buildArgs(text string) (args []string, stdinText string) {
	switch s.backend {
	case "say":
		if s.voice != "" {
			args = append(args, "-v", s.voice)
		}
		if s.rate > 0 {
			args = append(args, "-r", strconv.Itoa(s.rate))
		}
		args = append(args, "-f", "-")
		return args, text
	case "espeak":
		if s.voice != "" {
			args = append(args, "-v", s.voice)
		}
		if s.rate > 0 {
			args = append(args, "-s", strconv.Itoa(s.rate))
		}
		args = append(args, "--stdin")
		return args, text
	case "spd-say":
		if s.voice != "" {
			args = append(args, "-t", s.voice)
		}
		args = append(args, "--wait", "--", text)
		return args, ""
	default:
		args = append(args, "--", text)
		return args, ""
	}
}

// CommandListener captures one spoken utterance by invoking a user-configured
// shell command hook (from --stt-cmd or NULLIFY_STT_CMD) and reading stdout.
type CommandListener struct {
	Command        string
	CommandContext func(ctx context.Context, name string, args ...string) *exec.Cmd
}

// NewCommandListener builds a CommandListener from cmdline or NULLIFY_STT_CMD.
// Returns nil when no STT command hook is configured so callers can fall back to keyboard input.
func NewCommandListener(cmdline string) *CommandListener {
	cmd := strings.TrimSpace(cmdline)
	if cmd == "" {
		cmd = strings.TrimSpace(os.Getenv(EnvSTTCommand))
	}
	if cmd == "" {
		return nil
	}
	return &CommandListener{Command: cmd}
}

// Listen executes the configured STT hook and returns the transcribed text.
func (l *CommandListener) Listen(ctx context.Context) (string, error) {
	if l == nil || strings.TrimSpace(l.Command) == "" {
		return "", ErrSTTUnavailable
	}
	cmdContext := l.CommandContext
	if cmdContext == nil {
		cmdContext = exec.CommandContext
	}
	shell, flag := "/bin/sh", "-c"
	if runtime.GOOS == "windows" {
		shell, flag = "cmd", "/C"
	}
	cmd := cmdContext(ctx, shell, flag, l.Command)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail != "" {
			return "", fmt.Errorf("speech-to-text hook failed: %s (%w)", detail, err)
		}
		return "", fmt.Errorf("speech-to-text hook failed: %w", err)
	}
	return strings.TrimSpace(stdout.String()), nil
}
