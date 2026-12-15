package localtools

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/nullify-platform/cli/internal/permissions"
)

type editTool struct {
	in        editInput
	requested string
	resolved  string
}

func (t *editTool) request(x *executorImpl, raw json.RawMessage) (permissions.Request, error) {
	if err := decodeInput(raw, []string{"file_path", "old_string", "new_string"}, &t.in); err != nil {
		return permissions.Request{}, err
	}
	if err := checkPath("file_path", t.in.FilePath, true); err != nil {
		return permissions.Request{}, err
	}
	if t.in.OldString == "" {
		return permissions.Request{}, fmt.Errorf("%w: old_string must not be empty; use local_write to create a file", ErrInvalidInput)
	}
	if t.in.OldString == t.in.NewString {
		return permissions.Request{}, fmt.Errorf("%w: new_string must be different from old_string", ErrInvalidInput)
	}
	if err := checkSize("old_string and new_string together", t.in.OldString+t.in.NewString, maxEditStrings); err != nil {
		return permissions.Request{}, fmt.Errorf("%w; make several smaller edits", err)
	}
	var err error
	if t.requested, t.resolved, err = x.resolve(t.in.FilePath); err != nil {
		return permissions.Request{}, err
	}
	return permissions.Request{Tool: permissions.ToolEdit,
		Paths: []permissions.Access{{Requested: t.requested, Resolved: t.resolved, Write: true}}}, nil
}

func (t *editTool) prepare(_ context.Context, x *executorImpl, _ permissions.Decision) (preparedCall, error) {
	display := x.displayPath(t.requested)
	info, exists, err := statTarget(t.requested)
	if err != nil {
		return preparedCall{}, err
	}
	if !exists {
		return preparedCall{}, fmt.Errorf("%w; use local_write to create a file", ErrNotFound)
	}
	current, _ := fileHash(t.resolved)
	if err := x.ledger.check(t.resolved, current, false); err != nil {
		return preparedCall{}, err
	}
	tf, err := loadText(t.resolved, info)
	if err != nil {
		return preparedCall{}, err
	}
	if tf.hash != current {
		return preparedCall{}, ErrFileChanged
	}

	before, after, err := applyEdit(tf, t.in)
	if err != nil {
		return preparedCall{}, err
	}
	diff, err := buildDiff(display, before, after)
	if err != nil {
		return preparedCall{}, err
	}
	data := tf.encode(after)
	base := tf.hash
	return preparedCall{
		change:  &fileChange{path: t.resolved, before: []byte(tf.text), after: bytes.TrimPrefix(data, utf8BOM), mode: &tf.mode, base: &base, bom: tf.bom},
		preview: Preview{Kind: PreviewEdit, Title: "Edit file", Subject: x.changeSubject(t.requested, t.resolved), Diff: diff, Label: "Update(" + display + ")"},
		run: func(context.Context, func(string)) Result {
			return x.commitWrite(t.resolved, data, &tf.mode, &base, changeSummary(diff))
		},
	}, nil
}

// applyEdit replaces old_string with new_string in the file text. A CRLF file is matched with LF line endings
// and written back with CRLF. A file with mixed line endings is matched as it is, then with CRLF in the strings.
func applyEdit(tf textFile, in editInput) (before, after string, err error) {
	text := normalizeEOL(tf)
	oldS, newS := in.OldString, in.NewString
	switch {
	case tf.eol == eolCRLF:
		oldS, newS = toLF(oldS), toLF(newS)
	case tf.eol == eolMixed && !strings.Contains(text, oldS):
		oldS, newS = toCRLF(oldS), toCRLF(newS)
	}

	n := strings.Count(text, oldS)
	switch {
	case n == 0:
		return "", "", fmt.Errorf("%w.%s", ErrNoMatch, similarLinesHint(text, in.OldString))
	case n > 1 && !in.ReplaceAll:
		return "", "", fmt.Errorf("%w: found %d matches; add surrounding lines to make it unique, or set replace_all", ErrNotUnique, n)
	}
	if in.ReplaceAll {
		after = strings.ReplaceAll(text, oldS, newS)
	} else {
		after = strings.Replace(text, oldS, newS, 1)
	}
	if after == text {
		return "", "", ErrNoChange
	}
	return text, after, nil
}

// similarLinesHint lists the lines of the file most like the first line of old_string, to help the model fix a
// near miss.
func similarLinesHint(text, old string) string {
	first := strings.TrimSpace(strings.SplitN(old, "\n", 2)[0])
	if first == "" {
		return ""
	}
	type scored struct {
		line  int
		text  string
		score float64
	}
	var best []scored
	for i, line := range strings.Split(text, "\n") {
		if i >= 20000 {
			break
		}
		s := bigramSimilarity(strings.TrimSpace(line), first)
		if s < 0.5 {
			continue
		}
		best = append(best, scored{line: i + 1, text: line, score: s})
	}
	if len(best) == 0 {
		return ""
	}
	for i := 1; i < len(best); i++ {
		for j := i; j > 0 && best[j].score > best[j-1].score; j-- {
			best[j], best[j-1] = best[j-1], best[j]
		}
	}
	var b strings.Builder
	b.WriteString(" The most similar lines are:")
	for i, s := range best {
		if i == 3 {
			break
		}
		fmt.Fprintf(&b, "\n%6d\t%s", s.line, cutRunes(cleanFileText(strings.TrimRight(s.text, "\r")), 200))
	}
	b.WriteString("\nCheck whitespace and indentation, and read the file again if it may have changed.")
	return b.String()
}

// bigramSimilarity is the Dice coefficient of the character bigrams of two strings.
func bigramSimilarity(a, b string) float64 {
	if a == b {
		return 1
	}
	if len(a) < 2 || len(b) < 2 {
		return 0
	}
	counts := map[string]int{}
	for i := 0; i+1 < len(a); i++ {
		counts[a[i:i+2]]++
	}
	shared := 0
	for i := 0; i+1 < len(b); i++ {
		if counts[b[i:i+2]] > 0 {
			counts[b[i:i+2]]--
			shared++
		}
	}
	return 2 * float64(shared) / float64(len(a)+len(b)-2)
}
