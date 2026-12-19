package termsafe

import (
	"bytes"
	"io"
	"sync"
	"unicode/utf8"
)

const maxPending = 64 << 10

// Writer writes Sanitize of streamed output to an underlying writer. It holds
// any incomplete trailing escape sequence or multi-byte UTF-8 rune across Write
// boundaries (up to 64 KiB) so control sequences split across chunks are still
// removed, while flushing normal text immediately.
type Writer struct {
	mu      sync.Mutex
	w       io.Writer
	pending []byte
}

// NewWriter returns a thread-safe sanitizing Writer wrapping w. Call Flush
// after the last write to emit or discard any trailing incomplete sequence.
func NewWriter(w io.Writer) *Writer {
	return &Writer{w: w}
}

// Write sanitizes complete text and sequences in p and writes them to the
// underlying writer.
func (s *Writer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.pending = append(s.pending, p...)
	end := completePrefixEnd(s.pending)
	if end == 0 && len(s.pending) >= maxPending {
		end = len(s.pending)
	}
	if end == 0 {
		return len(p), nil
	}

	out := Sanitize(string(s.pending[:end]))
	s.pending = append(s.pending[:0], s.pending[end:]...)
	if len(out) == 0 {
		return len(p), nil
	}
	if _, err := io.WriteString(s.w, out); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Flush sanitizes and writes any buffered trailing bytes.
func (s *Writer) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.pending) == 0 {
		return nil
	}
	out := Sanitize(string(s.pending))
	s.pending = s.pending[:0]
	if len(out) == 0 {
		return nil
	}
	_, err := io.WriteString(s.w, out)
	return err
}

// completePrefixEnd returns the length of the longest prefix of b that does
// not end in an incomplete escape sequence or partial UTF-8 rune.
func completePrefixEnd(b []byte) int {
	for i := 0; i < len(b); {
		c := b[i]
		if c == esc {
			next, done := scanEscapeComplete(b, i)
			if !done {
				return i
			}
			i = next
			continue
		}
		if c < 0x80 {
			i++
			continue
		}
		if !utf8.FullRune(b[i:]) {
			return i
		}
		r, size := utf8.DecodeRune(b[i:])
		switch r {
		case 0x9b:
			next, done := scanCSIComplete(b, i+size)
			if !done {
				return i
			}
			i = next
			continue
		case 0x90, 0x9d, 0x98, 0x9e, 0x9f:
			next, done := scanStringComplete(b, i+size)
			if !done {
				return i
			}
			i = next
			continue
		}
		i += size
	}
	return len(b)
}

func scanEscapeComplete(b []byte, i int) (int, bool) {
	if i+1 >= len(b) {
		return i, false
	}
	switch b[i+1] {
	case '[':
		return scanCSIComplete(b, i+2)
	case ']', 'P', 'X', '^', '_':
		return scanStringComplete(b, i+2)
	}
	j := i + 1
	for j < len(b) && b[j] >= 0x20 && b[j] <= 0x2f {
		j++
	}
	if j >= len(b) {
		return i, false
	}
	if b[j] >= 0x30 && b[j] <= 0x7e {
		return j + 1, true
	}
	return j, true
}

func scanCSIComplete(b []byte, i int) (int, bool) {
	for i < len(b) {
		c := b[i]
		switch {
		case c >= 0x40 && c <= 0x7e:
			return i + 1, true
		case c >= 0x20 && c <= 0x3f:
			i++
		default:
			return i, true
		}
	}
	return i, false
}

var c1ST = []byte("\u009c")

func scanStringComplete(b []byte, i int) (int, bool) {
	for i < len(b) {
		switch {
		case b[i] == bel:
			return i + 1, true
		case b[i] == esc && i+1 < len(b) && b[i+1] == '\\':
			return i + 2, true
		case b[i] == esc && i+1 == len(b):
			return i, false
		case b[i] == esc:
			return i, true
		case bytes.HasPrefix(b[i:], c1ST):
			return i + len(c1ST), true
		}
		i++
	}
	return i, false
}
