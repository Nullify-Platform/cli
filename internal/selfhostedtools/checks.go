package selfhostedtools

import (
	"fmt"
	"slices"
	"strings"
)

// Statuses of a check row.
const (
	checkFailed  = "FAIL"
	checkWarning = "WARN"
	checkPassed  = "PASS"
	checkSkipped = "SKIP"
)

// checkWidths are the most bytes of the detail and of the fix of a row,
// widest first.
var checkWidths = []int{2000, 500, 200, 80}

// droppedRowsBytes is the space for the line that counts the rows that do
// not fit.
const droppedRowsBytes = 64

// check is one row of doctor, health, diagnose or status.
type check struct {
	Check  string `json:"check"`
	Status string `json:"status"`
	Detail string `json:"detail"`
	Fix    string `json:"fix"`
}

// text returns the row as one line, with credentials masked and at most width
// bytes of the detail and of the fix.
func (c check) text(width int) string {
	line := c.Status + " " + clean(c.Check)
	if detail, _ := cutTo(clean(c.Detail), width, false); detail != "" {
		line += ": " + detail
	}
	if fix, _ := cutTo(clean(c.Fix), width, false); fix != "" {
		line += " Fix: " + fix
	}
	return strings.ReplaceAll(line, "\n", " ")
}

// checksText returns the rows of checks that need attention, failures first,
// and the number of the others, in at most limit bytes. It shortens the
// details before it leaves out a row.
func checksText(checks []check, limit int) string {
	rows := slices.DeleteFunc(slices.Clone(checks), func(c check) bool { return c.Status == checkPassed || c.Status == checkSkipped })
	slices.SortStableFunc(rows, func(a, b check) int { return checkRank(a) - checkRank(b) })
	others := fmt.Sprintf("%d other checks passed or do not apply.", len(checks)-len(rows))

	lines := make([]string, len(rows))
	for _, width := range checkWidths {
		for i, c := range rows {
			lines[i] = c.text(width)
		}
		if text := strings.Join(append(slices.Clone(lines), others), "\n"); len(text) <= limit {
			return text
		}
	}

	room := limit - len(others) - droppedRowsBytes
	kept := 0
	for kept < len(lines) && len(lines[kept]) < room {
		room -= len(lines[kept]) + 1
		kept++
	}
	dropped := fmt.Sprintf("%d more rows do not fit here.", len(lines)-kept)
	return strings.Join(append(slices.Clone(lines[:kept]), dropped, others), "\n")
}

func checkRank(c check) int {
	switch c.Status {
	case checkFailed:
		return 0
	case checkWarning:
		return 1
	default:
		return 2
	}
}
