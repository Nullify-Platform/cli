package daemon

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	maxScreenRows = 1000
	maxScreenCols = 1000
	// maxScreenHeld bounds the part of a sequence that waits for its end.
	maxScreenHeld = 4096
)

// claudeScreen is what a terminal shows. It follows the output of Claude Code,
// which moves the cursor and draws only the characters that change. Claude
// counts on the size of the terminal: it clears the lines of the terminal, and
// expects that the lines above them scrolled away. A screen with no size has
// the largest one.
type claudeScreen struct {
	cols, height int

	rows     [][]rune
	row, col int
	held     []byte
}

// A sequence of the terminal, and the start of one that has no end yet.
var (
	screenCSI     = regexp.MustCompile(`^\x1b\[([0-9;:?<>=]*)[ -/]*([@-~])`)
	screenString  = regexp.MustCompile(`^\x1b[\]PX^_][^\x07\x1b]*(?:\x07|\x1b\\)`)
	screenEscape  = regexp.MustCompile(`^\x1b[ -/]*[0-Z\\^-~]`)
	screenPartial = regexp.MustCompile(`^\x1b(?:\[[0-9;:?<>=]*[ -/]*|[\]PX^_][^\x07\x1b]*\x1b?|[ -/]*)$`)
)

func (c *claudeScreen) size() (cols, height int) {
	return min(cmp.Or(c.cols, maxScreenCols), maxScreenCols), min(cmp.Or(c.height, maxScreenRows), maxScreenRows)
}

// resize sets the size of the terminal. The first lines scroll away when the
// line of the cursor does not fit.
func (c *claudeScreen) resize(cols, height int) {
	c.cols, c.height = cols, height
	_, height = c.size()
	if gone := c.row - height + 1; gone > 0 {
		c.rows, c.row = c.rows[min(len(c.rows), gone):], c.row-gone
	}
	c.rows = c.rows[:min(len(c.rows), height)]
}

// write draws the next part of the output.
func (c *claudeScreen) write(p []byte) {
	p = append(c.held, p...)
	c.held = nil
	for len(p) > 0 {
		if p[0] == 0x1b {
			n := c.escape(p)
			if n == 0 && len(p) < maxScreenHeld {
				c.held = append([]byte(nil), p...)
				return
			}
			p = p[max(n, 1):]
			continue
		}
		if !utf8.FullRune(p) {
			c.held = append([]byte(nil), p...)
			return
		}
		r, n := utf8.DecodeRune(p)
		p = p[n:]
		c.put(r)
	}
}

// escape runs the sequence at the start of p and returns its length, or 0 when
// its end did not come yet.
func (c *claudeScreen) escape(p []byte) int {
	if screenPartial.Match(p) {
		return 0
	}
	if m := screenCSI.FindSubmatch(p); m != nil {
		c.control(string(m[1]), m[2][0])
		return len(m[0])
	}
	if m := screenString.Find(p); m != nil {
		return len(m)
	}
	return max(len(screenEscape.Find(p)), 1)
}

func (c *claudeScreen) control(args string, final byte) {
	first, second, _ := strings.Cut(args, ";")
	n, m := screenNumber(first), screenNumber(second)
	cols, height := c.size()
	c.col = min(c.col, cols-1)
	switch final {
	case 'A':
		c.row -= max(n, 1)
	case 'B', 'e':
		c.row += max(n, 1)
	case 'C', 'a':
		c.col += max(n, 1)
	case 'D':
		c.col -= max(n, 1)
	case 'E':
		c.row, c.col = c.row+max(n, 1), 0
	case 'F':
		c.row, c.col = c.row-max(n, 1), 0
	case 'G', '`':
		c.col = max(n, 1) - 1
	case 'd':
		c.row = max(n, 1) - 1
	case 'H', 'f':
		c.row, c.col = max(n, 1)-1, max(m, 1)-1
	case 'J':
		c.eraseScreen(n)
	case 'K':
		c.eraseLine(n)
	case 'X':
		for i := range min(max(n, 1), cols-c.col) {
			c.set(c.row, c.col+i, ' ')
		}
	case 'h', 'l':
		if args == "?1049" {
			c.rows, c.row, c.col = nil, 0, 0
		}
	}
	c.row, c.col = min(max(c.row, 0), height-1), min(max(c.col, 0), cols-1)
}

func screenNumber(arg string) int {
	n, err := strconv.Atoi(arg)
	if err != nil {
		return 0
	}
	return min(n, maxScreenRows)
}

func (c *claudeScreen) eraseScreen(mode int) {
	switch mode {
	case 0:
		c.eraseLine(0)
		c.rows = c.rows[:min(len(c.rows), c.row+1)]
	case 1:
		for i := range min(len(c.rows), c.row) {
			c.rows[i] = nil
		}
		c.eraseLine(1)
	case 2:
		c.rows = nil
	}
}

func (c *claudeScreen) eraseLine(mode int) {
	if c.row >= len(c.rows) {
		return
	}
	line := c.rows[c.row]
	switch mode {
	case 0:
		c.rows[c.row] = line[:min(len(line), c.col)]
	case 1:
		for i := range min(len(line), c.col+1) {
			line[i] = ' '
		}
	default:
		c.rows[c.row] = nil
	}
}

func (c *claudeScreen) put(r rune) {
	switch r {
	case '\r':
		c.col = 0
	case '\n':
		c.lineFeed()
	case '\b':
		c.col = max(c.col-1, 0)
	default:
		if r < ' ' || r == 0x7f {
			return
		}
		if cols, _ := c.size(); c.col >= cols {
			c.col = 0
			c.lineFeed()
		}
		c.set(c.row, c.col, r)
		c.col++
	}
}

// lineFeed goes to the next line. At the last line of the terminal, the first
// line scrolls away.
func (c *claudeScreen) lineFeed() {
	c.row++
	if _, height := c.size(); c.row == height {
		c.row--
		c.rows = c.rows[min(len(c.rows), 1):]
	}
}

func (c *claudeScreen) set(row, col int, r rune) {
	for len(c.rows) <= row {
		c.rows = append(c.rows, nil)
	}
	for len(c.rows[row]) <= col {
		c.rows[row] = append(c.rows[row], ' ')
	}
	c.rows[row][col] = r
}

// text returns the lines on the screen.
func (c *claudeScreen) text() string {
	lines := make([]string, len(c.rows))
	for i, row := range c.rows {
		lines[i] = strings.TrimRight(strings.ReplaceAll(string(row), "\u00a0", " "), " ")
	}
	return strings.Join(lines, "\n")
}

// lines returns the lines on the screen that hold text.
func (c *claudeScreen) lines() []string {
	return slices.DeleteFunc(strings.Split(c.text(), "\n"), func(line string) bool { return strings.TrimSpace(line) == "" })
}

// end returns the last n lines on the screen that hold text.
func (c *claudeScreen) end(n int) []string {
	lines := c.lines()
	return lines[max(len(lines)-n, 0):]
}

const (
	claudeBoxEdge   = "───"
	claudeBoxPrompt = "❯"
)

// atInputBox reports whether the screen ends with the input box of Claude and
// its footer does not offer to interrupt a turn.
func (c *claudeScreen) atInputBox() bool {
	lines := c.lines()
	edge := func(line string) bool { return strings.HasPrefix(line, claudeBoxEdge) }
	bottom := len(lines) - 1
	for bottom >= 0 && !edge(lines[bottom]) {
		bottom--
	}
	top := bottom - 1
	for top >= 0 && !edge(lines[top]) {
		top--
	}
	if top < 0 || top+1 == bottom || !strings.HasPrefix(lines[top+1], claudeBoxPrompt) {
		return false
	}
	footer := strings.Join(strings.Fields(strings.Join(lines[bottom+1:], "")), "")
	return footer != "" && !strings.Contains(strings.ToLower(footer), "esctointerrupt")
}
