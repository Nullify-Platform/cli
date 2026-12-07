package localtools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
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
	rel   string
	abs   string
	info  fs.FileInfo // of the file that was searched, after links
	count int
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
				info = pinFileID(resolvedInfo)
			}
			search(e.rel, e.abs, info)
			return true
		})
	} else {
		info, err := os.Stat(t.root.resolved)
		if err == nil {
			search(filepath.Base(t.root.resolved), t.root.resolved, pinFileID(info))
		}
	}
	sort.SliceStable(files, func(i, j int) bool {
		if !files[i].info.ModTime().Equal(files[j].info.ModTime()) {
			return files[i].info.ModTime().After(files[j].info.ModTime())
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
	_, _, count := t.match(abs, info)
	if count == 0 {
		return grepFile{}, false
	}
	return grepFile{rel: rel, abs: abs, info: info, count: count}, true
}

// match reads the file at abs that info describes and returns its lines, the indexes of the lines that match and the
// number of matches. It returns no matches for a file that cannot be read, is binary, is over grepMaxFileBytes, or is
// no longer the regular file that info describes.
func (t *grepTool) match(abs string, info fs.FileInfo) (lines []string, matched map[int]bool, count int) {
	f, err := openChecked(func(flag int) (*os.File, error) { return os.OpenFile(abs, flag, 0) }, info)
	if err != nil {
		return nil, nil, 0
	}
	data, err := io.ReadAll(io.LimitReader(f, grepMaxFileBytes+1))
	_ = f.Close()
	if err != nil || len(data) > grepMaxFileBytes || bytes.IndexByte(data[:min(len(data), sniffBytes)], 0) >= 0 {
		return nil, nil, 0
	}
	text := strings.ToValidUTF8(strings.TrimPrefix(string(data), "\ufeff"), "\ufffd")
	lines = strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}

	matched = map[int]bool{}
	if t.in.Multiline {
		normalized := strings.Join(lines, "\n")
		starts := lineStarts(normalized)
		for _, m := range t.re.FindAllStringIndex(normalized, -1) {
			count++
			first, last := lineOf(starts, m[0]), lineOf(starts, max(m[0], m[1]-1))
			for l := first; l <= last; l++ {
				matched[l] = true
			}
		}
	} else {
		for i, line := range lines {
			if t.re.MatchString(line) {
				matched[i] = true
				count++
			}
		}
	}
	return lines, matched, count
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

// contentLines formats matching lines and their context as path:line:text, with -- between groups. It returns at most
// room entries, and whole is false when it stopped before the last entry.
func (t *grepTool) contentLines(rel string, lines []string, matched map[int]bool, room int) (out []string, whole bool) {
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
	for k, l := range idx {
		if k > 0 && l != idx[k-1]+1 {
			if len(out) >= room {
				return out, false
			}
			out = append(out, "--")
		}
		if len(out) >= room {
			return out, false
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
	return out, true
}

// pageEntries returns the entries from the first one to the end of the page that starts at start. In content mode
// it reads the files again and stops when the page or the output budget is full; complete is false when entries
// remain after the last one returned.
func (t *grepTool) pageEntries(files []grepFile, start, limit int) (entries []string, complete bool) {
	if t.in.OutputMode != grepContentMode {
		for _, f := range files {
			if t.in.OutputMode == grepCountMode {
				entries = append(entries, fmt.Sprintf("%s:%d", cleanFileText(f.rel), f.count))
			} else {
				entries = append(entries, cleanFileText(f.rel))
			}
		}
		return entries, true
	}

	if limit == 0 {
		limit = maxOutputBytes / 2 // an entry and its newline take at least 2 bytes
	}
	pageBytes := 0
	for i, f := range files {
		lines, matched, _ := t.match(f.abs, f.info)
		fileEntries, whole := t.contentLines(f.rel, lines, matched, start+limit-len(entries))
		for _, e := range fileEntries {
			if len(entries) >= start {
				pageBytes += len(e) + 1
			}
			entries = append(entries, e)
		}
		if len(entries) >= start+limit || pageBytes > maxOutputBytes-outputNoteReserve {
			return entries, whole && i == len(files)-1
		}
	}
	return entries, true
}

// format pages the results with offset and head_limit and keeps them within the output budget.
func (t *grepTool) format(files []grepFile, skips grepSkips, walkErr error) Result {
	total := 0
	for _, f := range files {
		total += f.count
	}

	limit := grepDefaultHead
	if t.in.HeadLimit != nil {
		limit = *t.in.HeadLimit
	}
	entries, complete := t.pageEntries(files, t.in.Offset, limit)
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
	switch {
	case !complete:
		fmt.Fprintf(&out, "[Showing entries %d-%d; more entries follow. Call again with offset=%d for more.]\n", start+1,
			shown, shown)
	case shown < len(entries):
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
		fmt.Fprintf(&out, "[Skipped %s over %s.]\n", plural(skips.tooLarge, "file", "files"), sizeText(grepMaxFileBytes))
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
