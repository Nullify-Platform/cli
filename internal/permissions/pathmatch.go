package permissions

import (
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/bmatcuk/doublestar/v4"
	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

var (
	errEmptyPattern = errors.New("empty path pattern")
	errBadPattern   = errors.New("bad glob pattern")
)

// pathAnchors holds the folders that path rule specifiers are relative to.
type pathAnchors struct {
	base string // the settings source's root, for "/x"
	cwd  string // for "x" and "./x"
	home string // for "~/x"
}

// pathPattern is a compiled path specifier with gitignore-like semantics. A match on a folder covers everything
// below it.
type pathPattern struct {
	everywhere bool     // a bare rule such as Edit
	anchors    []string // slash form, folded when the file system ignores case
	pattern    string   // relative to an anchor, slash form
	anyDepth   bool     // the pattern has no slash, so it matches one path element at any depth
	negate     bool
	namesFile  bool // the last element of the pattern has no glob characters
	foldPaths  bool // the pattern is folded and folds each path before it matches, whatever the file system does
}

// validatePathSpec checks that a path specifier is a valid glob.
func validatePathSpec(spec string) error {
	spec = strings.TrimPrefix(spec, "!")
	if spec == "" {
		return nil
	}
	if !doublestar.ValidatePattern(filepath.ToSlash(spec)) {
		return fmt.Errorf("%w: %q", errBadPattern, spec)
	}
	return nil
}

// compilePathPattern compiles a Read or Edit specifier. An empty specifier matches every path.
func compilePathPattern(spec string, a pathAnchors, fold bool) (pathPattern, error) {
	if spec == "" {
		return pathPattern{everywhere: true}, nil
	}
	p := pathPattern{}
	if rest, ok := strings.CutPrefix(spec, "!"); ok {
		p.negate = true
		spec = rest
	}
	spec = filepath.ToSlash(spec)
	if spec == "" {
		return pathPattern{}, errEmptyPattern
	}

	var anchor, rel string
	switch {
	case strings.HasPrefix(spec, "//"):
		anchor, rel = "/", strings.TrimPrefix(spec, "//")
	case strings.HasPrefix(spec, "~/"):
		anchor, rel = a.home, strings.TrimPrefix(spec, "~/")
	case strings.HasPrefix(spec, "/"):
		anchor, rel = a.base, strings.TrimPrefix(spec, "/")
	case strings.HasPrefix(spec, "./"):
		anchor, rel = a.cwd, strings.TrimPrefix(spec, "./")
	default:
		anchor, rel = a.cwd, spec
		p.anyDepth = !strings.Contains(strings.TrimSuffix(spec, "/"), "/")
	}
	rel = strings.TrimSuffix(rel, "/")
	if rel == "" {
		rel = "**"
	}
	if !doublestar.ValidatePattern(rel) {
		return pathPattern{}, fmt.Errorf("%w: %q", errBadPattern, spec)
	}
	p.namesFile = !hasGlobMeta(path.Base(rel))

	if !p.anyDepth {
		staticDir, rest := doublestar.SplitPattern(rel)
		if staticDir != "." && rest != "" {
			anchor = path.Join(filepath.ToSlash(anchor), staticDir)
			rel = rest
		}
	}
	p.pattern = foldString(rel, fold)
	p.anchors = anchorSpellings(anchor, fold)
	return p, nil
}

// match reports whether the absolute path p (slash form, folded) matches.
func (p pathPattern) match(abs string) bool {
	if p.everywhere {
		return true
	}
	abs = foldString(abs, p.foldPaths)
	for _, anchor := range p.anchors {
		rel, ok := relWithin(anchor, abs)
		if !ok {
			continue
		}
		if p.matchRel(rel) {
			return true
		}
	}
	return false
}

func (p pathPattern) matchRel(rel string) bool {
	if rel == "." {
		return p.pattern == "**"
	}
	elems := strings.Split(rel, "/")
	if p.anyDepth {
		for _, e := range elems {
			if doublestar.MatchUnvalidated(p.pattern, e) {
				return true
			}
		}
		return false
	}
	for i := range elems {
		if doublestar.MatchUnvalidated(p.pattern, strings.Join(elems[:i+1], "/")) {
			return true
		}
	}
	return false
}

// mayMatchBelow reports whether the pattern can match the folder dir (absolute slash path, folded) or a path below
// it. A negated pattern never counts. The answer can be true for a folder that holds no matching path.
func (p pathPattern) mayMatchBelow(dir string) bool {
	if p.negate {
		return false
	}
	if p.everywhere {
		return true
	}
	dir = foldString(dir, p.foldPaths)
	for _, anchor := range p.anchors {
		if _, ok := relWithin(dir, anchor); ok {
			return true
		}
		rel, ok := relWithin(anchor, dir)
		if ok && (p.anyDepth || prefixMayMatch(p.pattern, rel)) {
			return true
		}
	}
	return false
}

// onlyHiddenBelow reports whether every path that the pattern matches below the folder dir (absolute slash path,
// folded) has a part below dir whose name starts with ".", so that a program that skips hidden files when it walks
// dir never reads it. That is so when the part of the anchor below dir has such a name, or when the last element of
// the pattern starts with "." and the pattern matches neither dir nor a folder above it. A negated pattern and a
// pattern that matches everything never count.
func (p pathPattern) onlyHiddenBelow(dir string) bool {
	if p.negate || p.everywhere {
		return false
	}
	dir = foldString(dir, p.foldPaths)
	hiddenLast := strings.HasPrefix(path.Base(p.pattern), ".")
	for _, anchor := range p.anchors {
		if rel, ok := relWithin(dir, anchor); ok && rel != "." {
			if !hiddenLast && !slices.ContainsFunc(strings.Split(rel, "/"), func(e string) bool {
				return strings.HasPrefix(e, ".")
			}) {
				return false
			}
			continue
		}
		if rel, ok := relWithin(anchor, dir); ok && (!hiddenLast || p.matchRel(rel)) {
			return false
		}
	}
	return true
}

// prefixMayMatch reports whether a path that starts with the folder rel can match pattern. A pattern element that
// cannot be read alone, such as a brace that holds a slash, counts as a match.
func prefixMayMatch(pattern, rel string) bool {
	if rel == "." {
		return true
	}
	elems := strings.Split(pattern, "/")
	for i, name := range strings.Split(rel, "/") {
		if i >= len(elems) || strings.Contains(elems[i], "**") {
			return true
		}
		ok, err := doublestar.Match(elems[i], name)
		if err != nil {
			return true
		}
		if !ok {
			return false
		}
	}
	return true
}

// matchList applies a list of patterns from one source in order. A negated pattern clears an earlier match. It
// returns the index of the last pattern that made the list match, or -1.
func matchList(patterns []pathPattern, abs string) int {
	hit := -1
	for i, p := range patterns {
		if !p.match(abs) {
			continue
		}
		if p.negate {
			hit = -1
			continue
		}
		hit = i
	}
	return hit
}

// relWithin returns the slash path of p relative to dir when p is dir or below it.
func relWithin(dir, p string) (string, bool) {
	if dir == p {
		return ".", true
	}
	prefix := strings.TrimSuffix(dir, "/") + "/"
	if !strings.HasPrefix(p, prefix) {
		return "", false
	}
	return strings.TrimPrefix(p, prefix), true
}

// anchorSpellings returns dir and, when it differs, dir with symbolic links resolved.
func anchorSpellings(dir string, fold bool) []string {
	out := []string{foldString(slashClean(dir), fold)}
	if resolved, err := filepath.EvalSymlinks(filepath.FromSlash(dir)); err == nil {
		r := foldString(slashClean(resolved), fold)
		if r != out[0] {
			out = append(out, r)
		}
	}
	return out
}

func slashClean(p string) string {
	return path.Clean(filepath.ToSlash(p))
}

// foldString returns s in the form that a file system which ignores case compares, when fold is true. It applies
// Unicode full case folding between canonical decompositions, so that names such as "ſ", "ß" and "ﬆ" give the same
// form as "s", "ss" and "st", as they do on APFS. The result can be longer than s.
func foldString(s string, fold bool) string {
	if !fold {
		return s
	}
	return norm.NFD.String(cases.Fold().String(norm.NFD.String(s)))
}

func hasGlobMeta(s string) bool {
	return strings.ContainsAny(s, "*?[{")
}

// foldCase reports whether path matching ignores case on goos. It applies to allow rules and to the project folder;
// deny and ask rules and the guards ignore case on every system (see compileRule and guards).
func foldCase(goos string) bool {
	return goos == "darwin" || goos == "windows"
}
