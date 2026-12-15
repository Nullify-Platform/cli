package localtools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/bmatcuk/doublestar/v4"
	"github.com/nullify-platform/cli/internal/permissions"
)

// searchRoot is the folder or file that glob and grep search.
type searchRoot struct {
	requested string
	resolved  string
}

func (x *executorImpl) searchRequest(p string) (searchRoot, permissions.Request, error) {
	if err := checkPath("path", p, false); err != nil {
		return searchRoot{}, permissions.Request{}, err
	}
	if p == "" {
		p = x.env.Cwd
	}
	requested, resolved, err := x.resolve(p)
	if err != nil {
		return searchRoot{}, permissions.Request{}, err
	}
	return searchRoot{requested: requested, resolved: resolved}, permissions.Request{Tool: permissions.ToolRead,
		Paths: []permissions.Access{{Requested: requested, Resolved: resolved}}}, nil
}

func checkPattern(name, pattern string) error {
	if pattern == "" {
		return fmt.Errorf("%w: %s must not be empty", ErrInvalidInput, name)
	}
	return checkSize(name, pattern, maxPatternBytes)
}

type globTool struct {
	in   globInput
	root searchRoot
}

func (t *globTool) request(x *executorImpl, raw json.RawMessage) (permissions.Request, error) {
	if err := decodeInput(raw, []string{"pattern"}, &t.in); err != nil {
		return permissions.Request{}, err
	}
	if err := checkPattern("pattern", t.in.Pattern); err != nil {
		return permissions.Request{}, err
	}
	if !doublestar.ValidatePattern(t.in.Pattern) {
		return permissions.Request{}, fmt.Errorf("%w: pattern is not a valid glob", ErrInvalidInput)
	}
	var req permissions.Request
	var err error
	t.root, req, err = x.searchRequest(t.in.Path)
	return req, err
}

func (t *globTool) prepare(_ context.Context, x *executorImpl, _ permissions.Decision) (preparedCall, error) {
	info, err := os.Stat(t.root.resolved)
	if errors.Is(err, fs.ErrNotExist) {
		return preparedCall{}, ErrNotFound
	}
	if err != nil {
		return preparedCall{}, err
	}
	if !info.IsDir() {
		return preparedCall{}, ErrNotDirectory
	}
	display := x.displayPath(t.root.requested)
	pattern := displaySafe(t.in.Pattern, false)
	return preparedCall{
		preview: Preview{Kind: PreviewSearch, Title: "Find files", Subject: pattern + " in " + display,
			Label: fmt.Sprintf("Search(pattern: %q)", pattern)},
		run: func(ctx context.Context, _ func(string)) Result {
			return x.runGlob(ctx, t.root.resolved, t.in.Pattern)
		},
	}, nil
}

func (x *executorImpl) runGlob(ctx context.Context, dir, pattern string) Result {
	ctx, cancel := context.WithTimeout(ctx, searchTimeLimit)
	defer cancel()

	type match struct {
		rel   string
		mtime time.Time
	}
	var matches []match
	denied := 0
	err := walkFiles(ctx, dir, func(e walkEntry) bool {
		if !doublestar.MatchUnvalidated(pattern, e.rel) {
			return true
		}
		if x.searchAccess(ctx, e, false) == accessDenied {
			denied++
			return true
		}
		matches = append(matches, match{rel: e.rel, mtime: e.info.ModTime()})
		return true
	})
	sort.Slice(matches, func(i, j int) bool {
		if !matches[i].mtime.Equal(matches[j].mtime) {
			return matches[i].mtime.After(matches[j].mtime)
		}
		return matches[i].rel < matches[j].rel
	})

	var out strings.Builder
	for i, m := range matches {
		if i == globMaxPaths {
			break
		}
		out.WriteString(cleanFileText(m.rel))
		out.WriteByte('\n')
	}
	if len(matches) == 0 {
		out.WriteString("No files found.\n")
	}
	if len(matches) > globMaxPaths {
		fmt.Fprintf(&out, "[Showing %d of %d matches. Narrow the pattern.]\n", globMaxPaths, len(matches))
	}
	if denied > 0 {
		fmt.Fprintf(&out, "[Left out %s that the user's settings or Nullify's protections do not let you read.]\n",
			plural(denied, "file", "files"))
	}
	if err != nil {
		out.WriteString(searchStoppedNote(err))
	}
	return okResult(out.String(), "Found "+plural(len(matches), "file", "files"))
}

func searchStoppedNote(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Sprintf("[The search stopped after %s; results are partial.]\n", searchTimeLimit)
	}
	return "[The search stopped early: " + err.Error() + "; results are partial.]\n"
}
