package localtools

import (
	"strings"

	"github.com/aymanbagabas/go-udiff"
)

// buildDiff returns the structured diff between two texts, cut to diffMaxLines lines. The returned counts cover
// the whole change, and Omitted counts the lines that were cut.
func buildDiff(path, before, after string) (*Diff, error) {
	u, err := udiff.ToUnifiedDiff(path, path, before, udiff.Lines(before, after), diffContextLines)
	if err != nil {
		return nil, err
	}
	d := &Diff{Path: path}
	shown := 0
	for _, h := range u.Hunks {
		hunk := Hunk{FromLine: h.FromLine, ToLine: h.ToLine}
		for _, l := range h.Lines {
			kind := DiffContext
			switch l.Kind {
			case udiff.Insert:
				kind = DiffAdd
				d.Added++
			case udiff.Delete:
				kind = DiffDel
				d.Removed++
			}
			if shown >= diffMaxLines {
				d.Omitted++
				continue
			}
			shown++
			hunk.Lines = append(hunk.Lines, DiffLine{Kind: kind, Text: displaySafe(strings.TrimSuffix(l.Content, "\n"), false)})
		}
		if len(hunk.Lines) > 0 {
			d.Hunks = append(d.Hunks, hunk)
		}
	}
	return d, nil
}

// changeSummary is the transcript line for a change.
func changeSummary(d *Diff) string {
	return "Added " + plural(d.Added, "line", "lines") + ", removed " + plural(d.Removed, "line", "lines")
}
