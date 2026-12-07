package localtools

import (
	"context"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/bmatcuk/doublestar/v4"
)

// walkEntry is one file found by walkFiles.
type walkEntry struct {
	rel     string // slash path relative to the walk root
	abs     string
	info    fs.FileInfo // of the link itself for a symbolic link
	symlink bool
}

// walkFiles visits the regular files under dir and the symbolic links to files, in lexical order. It skips .git
// and paths that .gitignore files at or below dir ignore, and never follows a symbolic link to a folder. visit
// returns false to stop. walkFiles returns ctx.Err() when the context ends first.
func walkFiles(ctx context.Context, dir string, visit func(walkEntry) bool) error {
	ignores := ignoreSet{}
	ignores.load(dir, "")
	stop := false
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if stop {
			return filepath.SkipAll
		}
		if err != nil || p == dir {
			return nil
		}
		rel, relErr := filepath.Rel(dir, p)
		if relErr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)

		if d.IsDir() {
			if d.Name() == ".git" || ignores.ignored(rel, true) {
				return filepath.SkipDir
			}
			ignores.load(p, rel)
			return nil
		}
		if ignores.ignored(rel, false) {
			return nil
		}
		entry := walkEntry{rel: rel, abs: p}
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			target, err := os.Stat(p)
			if err != nil || !target.Mode().IsRegular() {
				return nil
			}
			entry.symlink = true
		case !d.Type().IsRegular():
			return nil
		}
		if entry.info, err = d.Info(); err != nil {
			return nil
		}
		if !visit(entry) {
			stop = true
			return filepath.SkipAll
		}
		return nil
	})
	return err
}

// ignoreRule is one line of a .gitignore file.
type ignoreRule struct {
	pattern  string
	negate   bool
	dirOnly  bool
	anchored bool
}

// ignoreSet holds the rules of each .gitignore file by its folder, relative to the walk root ("" for the root).
type ignoreSet map[string][]ignoreRule

func (s ignoreSet) load(dir, rel string) {
	data, err := os.ReadFile(filepath.Join(dir, ".gitignore"))
	if err != nil {
		return
	}
	if rules := parseIgnore(string(data)); len(rules) > 0 {
		s[rel] = rules
	}
}

func parseIgnore(data string) []ignoreRule {
	var rules []ignoreRule
	for _, line := range strings.Split(data, "\n") {
		line = strings.TrimRight(line, "\r")
		if !strings.HasSuffix(line, `\ `) {
			line = strings.TrimRight(line, " ")
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		r := ignoreRule{}
		if rest, ok := strings.CutPrefix(line, "!"); ok {
			r.negate = true
			line = rest
		}
		line = strings.TrimPrefix(line, `\`)
		if rest, ok := strings.CutSuffix(line, "/"); ok {
			r.dirOnly = true
			line = rest
		}
		if rest, ok := strings.CutPrefix(line, "/"); ok {
			r.anchored = true
			line = rest
		}
		if strings.Contains(line, "/") {
			r.anchored = true
		}
		if line == "" || !doublestar.ValidatePattern(line) {
			continue
		}
		r.pattern = line
		rules = append(rules, r)
	}
	return rules
}

// ignored applies the rules of every .gitignore file from the walk root down to the folder of rel. The last
// matching rule wins.
func (s ignoreSet) ignored(rel string, isDir bool) bool {
	if len(s) == 0 {
		return false
	}
	result := false
	parts := strings.Split(rel, "/")
	for i := range parts {
		rules := s[strings.Join(parts[:i], "/")]
		sub := strings.Join(parts[i:], "/")
		for _, r := range rules {
			if r.match(sub, isDir) {
				result = !r.negate
			}
		}
	}
	return result
}

func (r ignoreRule) match(sub string, isDir bool) bool {
	if r.dirOnly && !isDir {
		return false
	}
	if r.anchored {
		return doublestar.MatchUnvalidated(r.pattern, sub)
	}
	return doublestar.MatchUnvalidated(r.pattern, path.Base(sub))
}
