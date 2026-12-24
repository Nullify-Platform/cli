package operator

import (
	"bytes"
	"io"
	"regexp"
	"strings"
)

var (
	wholePrivateKey = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----.*?-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----`)
	privateKeyBegin = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----`)
	privateKeyEnd   = regexp.MustCompile(`-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----`)
	privateKeyBody  = regexp.MustCompile(`^(?:[A-Za-z0-9+/=_-]*|(?:Proc-Type|DEK-Info|Version|Comment|Hash): .*|.*\s[A-Za-z0-9+/=_-]{16,})$`)
	encodedLine     = regexp.MustCompile(`^[A-Za-z0-9+/=]{16,}$`)
	encodedEnd      = regexp.MustCompile(`^[A-Za-z0-9+/=]+$`)
)

const maskedKey = "[REDACTED]"

// logWriter masks the credentials in the log lines that it writes. kubectl
// writes a log in parts, and the lines of two Pods can mix, so it follows a
// private key of several lines for each Pod.
type logWriter struct {
	out  io.Writer
	line []byte
	keys map[string]*keyLines
}

// keyLines is the state of one Pod in a log.
type keyLines struct {
	// open is true after the first line of a private key.
	open bool
	// held are the last lines that can belong to a private key whose first
	// line is not in the log.
	held string
}

func (w *logWriter) Write(p []byte) (int, error) {
	w.line = append(w.line, p...)
	end := bytes.LastIndexByte(w.line, '\n') + 1
	if end == 0 {
		return len(p), nil
	}
	var text strings.Builder
	for line := range strings.Lines(string(w.line[:end])) {
		text.WriteString(w.maskKey(line))
	}
	w.line = append([]byte(nil), w.line[end:]...)
	if text.Len() == 0 {
		return len(p), nil
	}
	if _, err := w.out.Write(redactBundleOutput([]byte(text.String()))); err != nil {
		return 0, err
	}
	return len(p), nil
}

// flush writes the last line when it has no line end, and the lines that
// Write held.
func (w *logWriter) flush() {
	text := ""
	if len(w.line) > 0 {
		text = w.maskKey(string(w.line))
	}
	for _, source := range sortedKeys(w.keys) {
		text += w.keys[source].held
	}
	w.line, w.keys = nil, nil
	if text != "" {
		_, _ = w.out.Write(redactBundleOutput([]byte(text)))
	}
}

// maskKey returns what to write for a line of the log: nothing for a line
// inside a private key, and nothing yet for a line that can be inside one.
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
	text := strings.TrimSpace(entry)
	end := privateKeyEnd.FindStringIndex(entry)
	switch {
	case key.open && end != nil:
		key.open = false
		if entry = entry[end[1]:]; strings.TrimSpace(entry) == "" {
			return ""
		}
		return w.maskKey(source + entry)
	case key.open && privateKeyBody.MatchString(text):
		return ""
	case end != nil:
		key.held = ""
		return source + maskedKey + entry[end[1]:]
	case encodedLine.MatchString(text), key.held != "" && encodedEnd.MatchString(text):
		key.held += line
		return ""
	}

	held := key.held
	key.held, key.open = "", false
	if begin := privateKeyBegin.FindStringIndex(entry); begin != nil {
		key.open = true
		return held + source + entry[:begin[0]] + maskedKey + "\n"
	}
	return held + source + entry
}
