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
	"github.com/nullify-platform/cli/internal/scanfile"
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

func (t *grepTool) prepare(_ context.Context, x *executorImpl, d permissions.Decision) (preparedCall, error) {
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
	abs     string
	info    fs.FileInfo // of the file that was searched, after links
	count   int
	entries int // content mode: the lines and group separators that the file gives
}

type grepSkips struct {
	needApproval []string
	denied       int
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
			switch x.searchAccess(ctx, e, t.approved) {
			case accessDenied:
				skips.denied++
				return true
			case accessAsk:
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
	return t.format(ctx, files, skips, walkErr)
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

// searchAccess is what a search may do with a file it found.
type searchAccess int

const (
	accessRead   searchAccess = iota // read it without asking
	accessAsk                        // skip it, because reading it needs the user's approval
	accessDenied                     // skip it, because a rule or a built-in protection denies reading it
)

// searchAccess decides a file found in a search. In a search the user approved, a file that asks only because it is
// outside the project is read; a sensitive file or one that a rule makes ask is not. A file whose path cannot be
// resolved asks.
func (x *executorImpl) searchAccess(ctx context.Context, e walkEntry, approved bool) searchAccess {
	resolved, err := permissions.ResolvePath(e.abs)
	if err != nil {
		return accessAsk
	}
	d, _ := x.engine.Decide(ctx, "search", permissions.Request{Tool: permissions.ToolRead,
		Paths: []permissions.Access{{Requested: e.abs, Resolved: resolved}}})
	switch d.Behavior {
	case permissions.Allow:
		return accessRead
	case permissions.Ask:
		if approved && d.Rule == nil && !permissions.IsSensitive(e.abs, x.env.OS) && !permissions.IsSensitive(resolved, x.env.OS) {
			return accessRead
		}
		return accessAsk
	default:
		return accessDenied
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
	lines, matched, count := t.match(abs, info)
	if count == 0 {
		return grepFile{}, false
	}
	f := grepFile{rel: rel, abs: abs, info: info, count: count}
	if t.in.OutputMode == grepContentMode {
		f.entries = entryCount(t.shownLines(len(lines), matched))
	}
	return f, true
}

// match reads the file at abs that info describes and returns its lines, the indexes of the lines that match and the
// number of matches. A line inside a secret that runs over more than one line, such as a private key, is returned as
// the withheld text, so that no page of the output shows a part of the secret. It returns no matches for a file that cannot be read, is binary, is over grepMaxFileBytes, or is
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
	if count == 0 {
		return lines, matched, 0
	}
	var blocks scanfile.Blocks
	for i, line := range lines {
		if rule := blocks.Line(line); rule != "" {
			lines[i] = scanfile.WithheldText(rule)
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

// shownLines returns the indexes of the lines that content mode shows for a file of n lines: the matching lines and
// their context, in order.
func (t *grepTool) shownLines(n int, matched map[int]bool) []int {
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

	show := map[int]bool{}
	for l := range matched {
		for i := max(0, l-before); i <= min(n-1, l+after); i++ {
			show[i] = true
		}
	}
	idx := make([]int, 0, len(show))
	for l := range show {
		idx = append(idx, l)
	}
	sort.Ints(idx)
	return idx
}

// entryCount returns the number of content mode entries for the shown lines idx: one per line, and one "--" between
// groups.
func entryCount(idx []int) int {
	n := len(idx)
	for k := 1; k < len(idx); k++ {
		if idx[k] != idx[k-1]+1 {
			n++
		}
	}
	return n
}

// contentLines formats matching lines and their context as path:line:text, with -- between groups. It leaves out
// the first skip entries without formatting them and returns at most room entries after them; whole is false when it
// stopped before the last entry.
func (t *grepTool) contentLines(rel string, lines []string, matched map[int]bool, skip, room int) (out []string, whole bool) {
	numbers := t.in.LineNumbers == nil || *t.in.LineNumbers
	idx := t.shownLines(len(lines), matched)

	name := cleanFileText(rel)
	entry := 0
	for k, l := range idx {
		if k > 0 && l != idx[k-1]+1 {
			if entry >= skip {
				if len(out) >= room {
					return out, false
				}
				out = append(out, "--")
			}
			entry++
		}
		entry++
		if entry <= skip {
			continue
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

// pageEntries returns the entries of the page that starts at entry start, and the number of entries before the page.
// In content mode it reads again only the files that the page shows, as it counted the entries of each file in the
// search, and stops when the page or the output budget is full; complete is false when entries remain after the last
// one returned. It returns ctx.Err() when the context ends before a file is read.
func (t *grepTool) pageEntries(ctx context.Context, files []grepFile, start, limit int) (page []string, before int, complete bool, err error) {
	if t.in.OutputMode != grepContentMode {
		var entries []string
		for _, f := range files {
			if t.in.OutputMode == grepCountMode {
				entries = append(entries, fmt.Sprintf("%s:%d", cleanFileText(f.rel), f.count))
			} else {
				entries = append(entries, cleanFileText(f.rel))
			}
		}
		before = min(start, len(entries))
		return entries[before:], before, true, nil
	}

	if limit == 0 {
		limit = maxOutputBytes / 2 // an entry and its newline take at least 2 bytes
	}
	pageBytes := 0
	for i, f := range files {
		skip := start - before
		if skip >= f.entries {
			before += f.entries
			continue
		}
		if err := ctx.Err(); err != nil {
			return page, before, false, err
		}
		lines, matched, _ := t.match(f.abs, f.info)
		fileEntries, whole := t.contentLines(f.rel, lines, matched, skip, limit-len(page))
		before += skip
		for _, e := range fileEntries {
			pageBytes += len(e) + 1
		}
		page = append(page, fileEntries...)
		if len(page) >= limit || pageBytes > maxOutputBytes-outputNoteReserve {
			return page, before, whole && i == len(files)-1, nil
		}
	}
	return page, before, true, nil
}

// format pages the results with offset and head_limit and keeps them within the output budget.
func (t *grepTool) format(ctx context.Context, files []grepFile, skips grepSkips, walkErr error) Result {
	total := 0
	for _, f := range files {
		total += f.count
	}

	limit := grepDefaultHead
	if t.in.HeadLimit != nil {
		limit = *t.in.HeadLimit
	}
	page, start, complete, pageErr := t.pageEntries(ctx, files, t.in.Offset, limit)
	if walkErr == nil {
		walkErr = pageErr
	}
	end := len(page)
	if limit > 0 {
		end = min(end, limit)
	}

	var out strings.Builder
	shown := start
	for _, e := range page[:end] {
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
	case shown < start+len(page):
		fmt.Fprintf(&out, "[Showing entries %d-%d of %d. Call again with offset=%d for more.]\n", start+1, shown,
			start+len(page), shown)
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
	if skips.denied > 0 {
		fmt.Fprintf(&out, "[Skipped %s that the user's settings or Nullify's protections do not let you read.]\n",
			plural(skips.denied, "file", "files"))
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
