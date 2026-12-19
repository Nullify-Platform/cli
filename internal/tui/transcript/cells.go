package transcript

import "github.com/charmbracelet/x/ansi"

// Cells returns the number of terminal cells that s takes. A terminal can count each rune or each grapheme cluster,
// so Cells returns the larger of the two counts. Escape sequences take no cells.
func Cells(s string) int {
	return max(ansi.StringWidth(s), ansi.StringWidthWc(s))
}

// TruncateCells cuts plain text to at most width cells, counted as Cells counts them, and ends a cut text with "…".
// It returns an empty string when width is zero or less.
func TruncateCells(text string, width int) string {
	if width <= 0 {
		return ""
	}
	if Cells(text) <= width {
		return text
	}
	head, _ := splitCells(text, width-1)
	return head + "…"
}

// HardWrapCells cuts plain text into rows of at most width cells, counted as Cells counts them. It keeps every
// character, spaces included, so the rows joined again are the text. A grapheme cluster wider than width gets a row
// of its own.
func HardWrapCells(text string, width int) []string {
	var rows []string
	for {
		head, rest := splitCells(text, width)
		if head == "" && rest != "" {
			cluster, _ := ansi.FirstGraphemeCluster(rest, ansi.GraphemeWidth)
			head, rest = cluster, rest[len(cluster):]
		}
		rows = append(rows, head)
		if rest == "" {
			return rows
		}
		text = rest
	}
}

// FitCells cuts a line that can hold escape sequences to at most width cells, counted as Cells counts them, and ends
// a cut line with "…".
func FitCells(line string, width int) string {
	if width <= 0 {
		return ""
	}
	if Cells(line) <= width {
		return line
	}
	for n := width; n > 0; n-- {
		cut := ansi.TruncateWc(line, n, "…")
		if Cells(cut) <= width {
			return cut
		}
	}
	return ""
}

// TailCells returns the end of plain text that takes at most width cells, counted as Cells counts them, and starts a
// cut text with "…". It returns an empty string when width is zero or less.
func TailCells(text string, width int) string {
	if width <= 0 {
		return ""
	}
	graphemes, runes := ansi.StringWidth(text), ansi.StringWidthWc(text)
	if max(graphemes, runes) <= width {
		return text
	}
	rest := text
	for rest != "" && max(graphemes, runes)+1 > width {
		cluster, w := ansi.FirstGraphemeCluster(rest, ansi.GraphemeWidth)
		graphemes -= w
		runes -= ansi.StringWidthWc(cluster)
		rest = rest[len(cluster):]
	}
	return "…" + rest
}

// splitCells returns the longest start of plain text that takes at most width cells, and the rest. It never splits
// a grapheme cluster.
func splitCells(text string, width int) (string, string) {
	graphemes, runes := 0, 0
	rest := text
	for rest != "" {
		cluster, w := ansi.FirstGraphemeCluster(rest, ansi.GraphemeWidth)
		graphemes += w
		runes += ansi.StringWidthWc(cluster)
		if max(graphemes, runes) > width {
			break
		}
		rest = rest[len(cluster):]
	}
	return text[:len(text)-len(rest)], rest
}
