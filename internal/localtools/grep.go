package localtools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bmatcuk/doublestar/v4"
	"github.com/nullify-platform/cli/internal/permissions"
)

const (
	grepFilesMode   = "files_with_matches"
	grepContentMode = "content"
	grepCountMode   = "count"
	grepLineRunes   = 500
)

type grepTool struct {
	in       grepInput
	re       *regexp.Regexp
	root     searchRoot
	approved bool // the user approved the search, so files outside the project need no approval of their own
}

func (t *grepTool) request(x *executorImpl, raw json.RawMessage) (permissions.Request, error) {
	if err := decodeInput(raw, []string{"pattern"}, &t.in); err != nil {
		return permissions.Request{}, err
	}
	in := &t.in
	if err := checkPattern("pattern", in.Pattern); err != nil {
		return permissions.Request{}, err
	}
	for _, check := range []error{
		checkRange("-A", in.After, 0, grepMaxContext),
		checkRange("-B", in.Before, 0, grepMaxContext),
		checkRange("-C", in.Context, 0, grepMaxContext),
		checkRange("head_limit", in.HeadLimit, 0, grepMaxHead),
		checkRange("offset", &in.Offset, 0, 1<<31-1),
		checkSize("glob", in.Glob, maxPatternBytes),
	} {
		if check != nil {
			return permissions.Request{}, check
		}
	}
	switch in.OutputMode {
	case "":
		in.OutputMode = grepFilesMode
	case grepFilesMode, grepContentMode, grepCountMode:
	default:
		return permissions.Request{}, fmt.Errorf("%w: output_mode must be files_with_matches, content or count", ErrInvalidInput)
	}
	if _, ok := fileTypes[in.Type]; in.Type != "" && !ok {
		return permissions.Request{}, fmt.Errorf("%w: unknown type %q", ErrInvalidInput, in.Type)
	}
	if in.Glob != "" && !doublestar.ValidatePattern(in.Glob) {
		return permissions.Request{}, fmt.Errorf("%w: glob is not a valid glob", ErrInvalidInput)
	}
	flags := ""
	if in.IgnoreCase {
		flags += "i"
	}
	if in.Multiline {
		flags += "sm"
	}
	expr := in.Pattern
	if flags != "" {
		expr = "(?" + flags + ")" + expr
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return permissions.Request{}, fmt.Errorf("%w: pattern: %w", ErrInvalidInput, err)
	}
	t.re = re

	var req permissions.Request
	t.root, req, err = x.searchRequest(in.Path)
	return req, err
}

func (t *grepTool) prepare(x *executorImpl, d permissions.Decision) (preparedCall, error) {
	t.approved = d.Behavior == permissions.Ask
	info, err := os.Stat(t.root.resolved)
	if errors.Is(err, fs.ErrNotExist) {
		return preparedCall{}, ErrNotFound
	}
	if err != nil {
		return preparedCall{}, err
	}
	if !info.IsDir() && !info.Mode().IsRegular() {
		return preparedCall{}, ErrNotRegular
	}
	display := x.displayPath(t.root.requested)
	pattern := displaySafe(t.in.Pattern, false)
	return preparedCall{
		preview: Preview{Kind: PreviewSearch, Title: "Search file contents", Subject: pattern + " in " + display,
			Label: fmt.Sprintf("Search(pattern: %q)", cutRunes(pattern, labelMaxRunes))},
		run: func(ctx context.Context, _ func(string)) Result {
			return x.runGrep(ctx, t, info.IsDir())
		},
	}, nil
}

// grepFile is the result for one file.
type grepFile struct {
	rel     string
	mtime   time.Time
	count   int
	entries []string // content mode lines
}

type grepSkips struct {
	needApproval []string
	tooLarge     int
}

func (x *executorImpl) runGrep(ctx context.Context, t *grepTool, isDir bool) Result {
	ctx, cancel := context.WithTimeout(ctx, searchTimeLimit)
	defer cancel()

	var files []grepFile
	var skips grepSkips
	search := func(rel, abs string, info fs.FileInfo) {
		if f, ok := t.searchFile(rel, abs, info, &skips); ok {
			files = append(files, f)
		}
	}

	var walkErr error
	if isDir {
		walkErr = walkFiles(ctx, t.root.resolved, func(e walkEntry) bool {
			if !t.wanted(e.rel) {
				return true
			}
			if !x.mayRead(ctx, e, t.approved) {
				skips.needApproval = append(skips.needApproval, e.rel)
				return true
			}
			info := e.info
			if e.symlink {
				resolvedInfo, err := os.Stat(e.abs)
				if err != nil {
					return true
				}
				info = resolvedInfo
			}
			search(e.rel, e.abs, info)
			return true
		})
	} else {
		info, err := os.Stat(t.root.resolved)
		if err == nil {
			search(filepath.Base(t.root.resolved), t.root.resolved, info)
		}
	}
	sort.SliceStable(files, func(i, j int) bool {
		if !files[i].mtime.Equal(files[j].mtime) {
			return files[i].mtime.After(files[j].mtime)
		}
		return files[i].rel < files[j].rel
	})
	return t.format(files, skips, walkErr)
}

// wanted applies the glob and type filters. A glob without a slash matches the base name.
func (t *grepTool) wanted(rel string) bool {
	if t.in.Type != "" && !matchesType(t.in.Type, rel) {
		return false
	}
	if t.in.Glob == "" {
		return true
	}
	if strings.Contains(t.in.Glob, "/") {
		return doublestar.MatchUnvalidated(t.in.Glob, rel)
	}
	return doublestar.MatchUnvalidated(t.in.Glob, path.Base(rel))
}

// mayRead reports whether a file found in a search may be read without asking. In a search the user approved,
// a file that asks only because it is outside the project is read; a sensitive file or one that a rule makes ask
// is not.
func (x *executorImpl) mayRead(ctx context.Context, e walkEntry, approved bool) bool {
	resolved, err := permissions.ResolvePath(e.abs)
	if err != nil {
		return false
	}
	d, _ := x.engine.Decide(ctx, "search", permissions.Request{Tool: permissions.ToolRead,
		Paths: []permissions.Access{{Requested: e.abs, Resolved: resolved}}})
	switch d.Behavior {
	case permissions.Allow:
		return true
	case permissions.Ask:
		return approved && d.Rule == nil && !permissions.IsSensitive(e.abs, x.env.OS) &&
			!permissions.IsSensitive(resolved, x.env.OS)
	default:
		return false
	}
}

func (t *grepTool) searchFile(rel, abs string, info fs.FileInfo, skips *grepSkips) (grepFile, bool) {
	if info.Size() > grepMaxFileBytes {
		skips.tooLarge++
		return grepFile{}, false
	}
	if hasBinaryExtension(rel) {
		return grepFile{}, false
	}
	data, err := os.ReadFile(abs)
	if err != nil || bytes.IndexByte(data[:min(len(data), sniffBytes)], 0) >= 0 {
		return grepFile{}, false
	}
	text := strings.ToValidUTF8(strings.TrimPrefix(string(data), "\ufeff"), "\ufffd")
	f := grepFile{rel: rel, mtime: info.ModTime()}
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}

	matched := map[int]bool{}
	if t.in.Multiline {
		normalized := strings.Join(lines, "\n")
		starts := lineStarts(normalized)
		for _, m := range t.re.FindAllStringIndex(normalized, -1) {
			f.count++
			first, last := lineOf(starts, m[0]), lineOf(starts, max(m[0], m[1]-1))
			for l := first; l <= last; l++ {
				matched[l] = true
			}
		}
	} else {
		for i, line := range lines {
			if t.re.MatchString(line) {
				matched[i] = true
				f.count++
			}
		}
	}
	if f.count == 0 {
		return grepFile{}, false
	}
	if t.in.OutputMode == grepContentMode {
		f.entries = t.contentLines(rel, lines, matched)
	}
	return f, true
}

func lineStarts(s string) []int {
	starts := []int{0}
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			starts = append(starts, i+1)
		}
	}
	return starts
}

func lineOf(starts []int, offset int) int {
	return sort.Search(len(starts), func(i int) bool { return starts[i] > offset }) - 1
}

// contentLines formats matching lines and their context as path:line:text, with -- between groups.
func (t *grepTool) contentLines(rel string, lines []string, matched map[int]bool) []string {
	before, after := 0, 0
	if t.in.Context != nil {
		before, after = *t.in.Context, *t.in.Context
	}
	if t.in.Before != nil {
		before = *t.in.Before
	}
	if t.in.After != nil {
		after = *t.in.After
	}
	numbers := t.in.LineNumbers == nil || *t.in.LineNumbers

	show := map[int]bool{}
	for l := range matched {
		for i := max(0, l-before); i <= min(len(lines)-1, l+after); i++ {
			show[i] = true
		}
	}
	idx := make([]int, 0, len(show))
	for l := range show {
		idx = append(idx, l)
	}
	sort.Ints(idx)

	name := cleanFileText(rel)
	var out []string
	for k, l := range idx {
		if k > 0 && l != idx[k-1]+1 {
			out = append(out, "--")
		}
		sep := "-"
		if matched[l] {
			sep = ":"
		}
		text := cleanFileText(lines[l])
		if utf8.RuneCountInString(text) > grepLineRunes {
			text = string([]rune(text)[:grepLineRunes]) + " [line cut]"
		}
		if numbers {
			out = append(out, fmt.Sprintf("%s%s%d%s%s", name, sep, l+1, sep, text))
		} else {
			out = append(out, name+sep+text)
		}
	}
	return out
}

// format pages the results with offset and head_limit and keeps them within the output budget.
func (t *grepTool) format(files []grepFile, skips grepSkips, walkErr error) Result {
	var entries []string
	total := 0
	for _, f := range files {
		total += f.count
		switch t.in.OutputMode {
		case grepFilesMode:
			entries = append(entries, cleanFileText(f.rel))
		case grepCountMode:
			entries = append(entries, fmt.Sprintf("%s:%d", cleanFileText(f.rel), f.count))
		default:
			entries = append(entries, f.entries...)
		}
	}

	limit := grepDefaultHead
	if t.in.HeadLimit != nil {
		limit = *t.in.HeadLimit
	}
	start := min(t.in.Offset, len(entries))
	end := len(entries)
	if limit > 0 {
		end = min(end, start+limit)
	}

	var out strings.Builder
	shown := start
	for _, e := range entries[start:end] {
		if out.Len()+len(e)+1 > maxOutputBytes-outputNoteReserve {
			break
		}
		out.WriteString(e)
		out.WriteByte('\n')
		shown++
	}
	if len(files) == 0 {
		out.WriteString("No matches found.\n")
	}
	if t.in.OutputMode == grepCountMode && len(files) > 0 {
		fmt.Fprintf(&out, "Total: %s in %s\n", plural(total, "match", "matches"), plural(len(files), "file", "files"))
	}
	if shown < len(entries) {
		fmt.Fprintf(&out, "[Showing entries %d-%d of %d. Call again with offset=%d for more.]\n", start+1, shown,
			len(entries), shown)
	}
	if n := len(skips.needApproval); n > 0 {
		names := skips.needApproval[:min(n, grepMaxSkipNames)]
		for i, name := range names {
			names[i] = cleanFileText(name)
		}
		more := ""
		if n > len(names) {
			more = fmt.Sprintf(" and %d more", n-len(names))
		}
		verb := "need"
		if n == 1 {
			verb = "needs"
		}
		fmt.Fprintf(&out, "[Skipped %s that %s the user's approval to read: %s%s. Use local_read for one of them if needed.]\n",
			plural(n, "file", "files"), verb, strings.Join(names, ", "), more)
	}
	if skips.tooLarge > 0 {
		fmt.Fprintf(&out, "[Skipped %s over 5 MB.]\n", plural(skips.tooLarge, "file", "files"))
	}
	if walkErr != nil {
		out.WriteString(searchStoppedNote(walkErr))
	}

	summary := "Found " + plural(len(files), "file", "files")
	switch t.in.OutputMode {
	case grepContentMode:
		summary = "Found " + plural(total, "matching line", "matching lines")
	case grepCountMode:
		summary = "Found " + plural(total, "match", "matches")
	}
	return okResult(out.String(), summary)
}
