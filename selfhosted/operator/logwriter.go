package operator

import (
	"bytes"
	"io"
	"regexp"
	"strings"
	"time"
)

var (
	wholePrivateKey = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----.*?-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----`)
	privateKeyBegin = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----`)
	privateKeyEnd   = regexp.MustCompile(`-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----`)
	encodedLine     = regexp.MustCompile(`^(?:\S+\s+){0,3}[A-Za-z0-9+/=]{16,}$`)
	encodedEnd      = regexp.MustCompile(`^(?:\S+\s+){0,3}[A-Za-z0-9+/=]+$`)
	encodedText     = regexp.MustCompile(`[A-Za-z0-9+/=]{24,}`)
)

const (
	maskedKey = "[REDACTED]"
	// heldLines is more than the lines of a private key of 16384 bits.
	heldLines = 250
	// heldTime is longer than kubectl needs between two lines of one message.
	heldTime = 2 * time.Second
)

// logWriter masks the credentials in the log lines that it writes. kubectl
// writes a log in parts, and the lines of two Pods can mix, so it follows a
// private key of several lines for each Pod: it holds the lines that can belong
// to one until the last line of the key, heldLines lines or heldTime.
type logWriter struct {
	out  io.Writer
	now  func() time.Time
	line []byte
	keys map[string]*keyLines
}

// keyLines are the last lines of one Pod in a log, which can belong to a
// private key.
type keyLines struct {
	// open is true after the first line of a private key.
	open bool
	held []string
	last time.Time
}

// maskLog masks the credentials in a whole log.
func maskLog(log string) string {
	var out bytes.Buffer
	w := &logWriter{out: &out, now: time.Now}
	_, _ = w.Write([]byte(log))
	w.flush()
	return out.String()
}

func (w *logWriter) Write(p []byte) (int, error) {
	var text strings.Builder
	for _, source := range sortedKeys(w.keys) {
		if key := w.keys[source]; w.now().Sub(key.last) > heldTime {
			text.WriteString(key.release())
		}
	}
	w.line = append(w.line, p...)
	end := bytes.LastIndexByte(w.line, '\n') + 1
	for line := range strings.Lines(string(w.line[:end])) {
		text.WriteString(w.maskKey(line))
	}
	w.line = append([]byte(nil), w.line[end:]...)
	if err := w.print(text.String()); err != nil {
		return 0, err
	}
	return len(p), nil
}

// flush writes the last line when it has no line end, and the held lines.
func (w *logWriter) flush() {
	text := ""
	if len(w.line) > 0 {
		text = w.maskKey(string(w.line))
	}
	for _, source := range sortedKeys(w.keys) {
		text += w.keys[source].release()
	}
	w.line, w.keys = nil, nil
	_ = w.print(text)
}

func (w *logWriter) print(text string) error {
	if text == "" {
		return nil
	}
	text, newline := strings.CutSuffix(text, "\n")
	masked := redactBundleOutput([]byte(text))
	if newline {
		masked = append(masked, '\n')
	}
	_, err := w.out.Write(masked)
	return err
}

// release returns the held lines, because no last line of a private key came.
// After a first line, it masks the encoded text in them.
func (l *keyLines) release() string {
	text := strings.Join(l.held, "")
	if l.open {
		text = encodedText.ReplaceAllString(text, maskedKey)
	}
	l.open, l.held = false, nil
	return text
}

// maskKey returns what to write for a line of the log. That is nothing for a
// line that it holds.
func (w *logWriter) maskKey(line string) string {
	source, entry := "", line
	if before, after, found := strings.Cut(line, "] "); found && strings.HasPrefix(before, "[pod/") {
		source, entry = before+"] ", after
	}
	if w.keys == nil {
		w.keys = map[string]*keyLines{}
	}
	key := w.keys[source]
	if key == nil {
		key = &keyLines{}
		w.keys[source] = key
	}

	entry = wholePrivateKey.ReplaceAllString(entry, maskedKey)
	begin, end := privateKeyBegin.FindStringIndex(entry), privateKeyEnd.FindStringIndex(entry)
	if end != nil && (begin == nil || end[0] < begin[0]) {
		before, rest := entry[:end[0]], entry[end[1]:]
		switch {
		case key.open:
			before = ""
		case len(key.held) > 0:
			before = maskedKey
		default:
			before += maskedKey
		}
		key.open, key.held = false, nil
		if before == "" && strings.TrimSpace(rest) == "" {
			return ""
		}
		return w.maskKey(source + before + rest)
	}
	if begin != nil {
		held := key.release()
		key.open, key.last = true, w.now()
		return held + source + entry[:begin[0]] + maskedKey + "\n"
	}

	text := strings.TrimSpace(entry)
	if !key.open && !encodedLine.MatchString(text) && (len(key.held) == 0 || !encodedEnd.MatchString(text)) {
		return key.release() + source + entry
	}
	key.held, key.last = append(key.held, line), w.now()
	if len(key.held) > heldLines {
		return key.release()
	}
	return ""
}
