package localtools

import (
	"fmt"
	"strings"
	"sync"
	"unicode/utf8"
)

// capture keeps the first and the last bytes of a command's output and counts the rest. It is safe for the two
// copy goroutines of os/exec.
type capture struct {
	mu       sync.Mutex
	head     []byte
	tail     []byte // ring of the last shellTailBytes bytes once head is full
	tailPos  int
	total    int64
	line     []byte // the line being written
	lastLine string // the last complete line that was not empty
}

func (c *capture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.total += int64(len(p))
	c.trackLastLine(p)

	rest := p
	if room := shellHeadBytes - len(c.head); room > 0 {
		n := min(room, len(rest))
		c.head = append(c.head, rest[:n]...)
		rest = rest[n:]
	}
	for len(rest) > 0 {
		if len(c.tail) < shellTailBytes {
			n := min(shellTailBytes-len(c.tail), len(rest))
			c.tail = append(c.tail, rest[:n]...)
			rest = rest[n:]
			continue
		}
		n := copy(c.tail[c.tailPos:], rest)
		c.tailPos = (c.tailPos + n) % shellTailBytes
		rest = rest[n:]
	}
	return len(p), nil
}

// trackLastLine keeps the line being written and the last complete line, for progress display.
func (c *capture) trackLastLine(p []byte) {
	for _, b := range p {
		switch b {
		case '\n', '\r':
			if len(c.line) > 0 {
				c.lastLine = string(c.line)
				c.line = c.line[:0]
			}
		default:
			if len(c.line) < 512 {
				c.line = append(c.line, b)
			}
		}
	}
}

// progressLine returns the line being written now, or the last complete line, cleaned for display.
func (c *capture) progressLine() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	line := c.lastLine
	if len(c.line) > 0 {
		line = string(c.line)
	}
	return cutRunes(displaySafe(cleanOutput(line), false), 200)
}

// output returns the cleaned output, with a note in place of the bytes that were not kept.
func (c *capture) output() (string, int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	tail := append(append([]byte(nil), c.tail[c.tailPos:]...), c.tail[:c.tailPos]...)
	omitted := c.total - int64(len(c.head)) - int64(len(tail))
	if omitted == 0 {
		return cleanOutput(string(c.head) + string(tail)), c.total
	}
	head := trimPartialRuneEnd(c.head)
	tail = trimPartialRuneStart(tail)
	var b strings.Builder
	b.WriteString(cleanOutput(string(head)))
	fmt.Fprintf(&b, "\n[… %d bytes omitted …]\n", c.total-int64(len(head))-int64(len(tail)))
	b.WriteString(cleanOutput(string(tail)))
	return b.String(), c.total
}

func trimPartialRuneEnd(b []byte) []byte {
	for i := 1; i <= utf8.UTFMax && i <= len(b); i++ {
		if utf8.RuneStart(b[len(b)-i]) {
			if !utf8.FullRune(b[len(b)-i:]) {
				return b[:len(b)-i]
			}
			return b
		}
	}
	return b
}

func trimPartialRuneStart(b []byte) []byte {
	i := 0
	for i < len(b) && i < utf8.UTFMax && !utf8.RuneStart(b[i]) {
		i++
	}
	return b[i:]
}
