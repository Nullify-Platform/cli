package permissions

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// maxLinkScanEntries is the most folder entries that the search for links out of the project reads.
	maxLinkScanEntries = 200000
	// linkScanBudget is the most time that the search for links out of the project uses for one decision.
	linkScanBudget = 2 * time.Second
)

// errLinkOut stops the search for links when it finds a link out of the project or reads too many entries.
var errLinkOut = errors.New("a symbolic link leads out of the project")

// linkQuery holds what the search for symbolic links needs to know about an allowed command.
type linkQuery struct {
	segments []shellCall
	dirs     []string
}

// linkScans keeps the results of the searches for links in this turn, and the links that a search reads now.
type linkScans struct {
	mu      sync.Mutex
	gen     uint64
	results map[string]bool
	busy    sync.Map
}

func (s *linkScans) get(key string) (gen uint64, out, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out, ok = s.results[key]
	return s.gen, out, ok
}

// put keeps a result only when no clear came after the search started.
func (s *linkScans) put(gen uint64, key string, out bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if gen != s.gen {
		return
	}
	if s.results == nil {
		s.results = map[string]bool{}
	}
	s.results[key] = out
}

func (s *linkScans) clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gen++
	s.results = nil
}

// clearIfChanges clears the results when req can change files: a shell command, an edit or a write.
func (s *linkScans) clearIfChanges(req Request) {
	if req.Tool == ToolBash || req.Tool == ToolEdit || slices.ContainsFunc(req.Paths, func(a Access) bool { return a.Write }) {
		s.clear()
	}
}

// linksOut reports whether an allowed command can read a symbolic link out of the project. The search runs in its
// own goroutine for at most linkScanBudget and stops when ctx stops. A search that does not complete counts as a
// link out.
func (e *engineImpl) linksOut(ctx context.Context, q linkQuery) bool {
	scanCtx, cancel := context.WithTimeout(ctx, linkScanBudget)
	defer cancel()

	result := make(chan bool, 1)
	go func() { result <- e.scanLinks(ctx, scanCtx, q) }()
	select {
	case out := <-result:
		return out
	case <-scanCtx.Done():
		return true
	}
}

// scanLinks searches the folders that the command can read, or uses the result of the same search in this turn.
// It keeps the result unless turnCtx stopped the search.
func (e *engineImpl) scanLinks(turnCtx, scanCtx context.Context, q linkQuery) bool {
	folders, needed := e.linkScanFolders(q)
	if !needed {
		return false
	}

	key := strings.Join(folders, "\x00")
	gen, out, ok := e.links.get(key)
	if ok {
		return out
	}

	out = e.walkForLinksOut(scanCtx, folders)
	if turnCtx.Err() == nil {
		e.links.put(gen, key, out)
	}
	return out
}

// linkScanFolders returns the folders to search for links out of the project, and whether the command needs the
// search. A command needs it when it can read folders recursively, reads the names of files from its input or from a
// list, or names a folder. The search covers the project, and each folder that the command can read and that is
// outside the project or in a .git folder.
func (e *engineImpl) linkScanFolders(q linkQuery) ([]string, bool) {
	needed := false
	var named []string
	for _, seg := range q.segments {
		needed = needed || mayWalkFolders(seg.words) || readsFileNames(seg.words)
		named = append(named, e.folderWords(seg.words, q.dirs)...)
	}
	if !needed && len(named) == 0 {
		return nil, false
	}

	folders := []string{e.opts.Root}
	for _, f := range append(slices.Clone(q.dirs), named...) {
		folded := foldString(slashClean(f), e.fold)
		if (!e.guards.insideRoot(folded) || slices.Contains(strings.Split(folded, "/"), ".git")) &&
			!slices.Contains(folders, f) {
			folders = append(folders, f)
		}
	}
	return folders, true
}

// folderWords returns the words of a call that name a folder, with links resolved. The words of cd and pushd, and
// of programs that never follow a link to a folder, do not count.
func (e *engineImpl) folderWords(words, dirs []string) []string {
	name := path.Base(words[0])
	if linkSafeCommands[name] || name == "cd" || name == "pushd" {
		return nil
	}

	var out []string
	for _, w := range words[1:] {
		candidates, _ := pathCandidates(w)
		for _, dir := range dirs {
			for _, v := range candidates {
				if !e.looksLikePath(dir, v) {
					continue
				}
				_, resolved := e.wordPath(dir, v)
				if info, err := os.Stat(resolved); err == nil && info.IsDir() {
					out = append(out, resolved)
				}
			}
		}
	}
	return out
}

// walkForLinksOut reports whether a folder holds a symbolic link out of the project. It does not go into a .git
// folder below the folders that it searches. A search that reads more than maxLinkScanEntries entries, or that ctx
// stops, counts as a link out.
func (e *engineImpl) walkForLinksOut(ctx context.Context, folders []string) bool {
	entries := 0
	for _, folder := range folders {
		err := filepath.WalkDir(folder, func(p string, d fs.DirEntry, err error) error {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			if err != nil {
				return nil
			}
			if entries++; entries > maxLinkScanEntries {
				return errLinkOut
			}
			if d.IsDir() && p != folder && foldString(d.Name(), e.fold) == ".git" {
				return fs.SkipDir
			}
			if d.Type()&fs.ModeSymlink != 0 && e.linkOut(p) {
				return errLinkOut
			}
			return nil
		})
		if err != nil {
			return true
		}
	}
	return false
}

// linkOut reports whether the symbolic link at p leads to a credential store, or to a folder outside the project,
// which can hold a credential store or more links. A broken link leads nowhere. A link that another search still
// reads counts as a link out, because its target does not answer quickly.
func (e *engineImpl) linkOut(p string) bool {
	if _, busy := e.links.busy.LoadOrStore(p, true); busy {
		return true
	}
	defer e.links.busy.Delete(p)

	target, err := ResolvePath(p)
	if err != nil {
		return false
	}
	folded := foldString(slashClean(target), e.fold)
	if e.guards.insideRoot(folded) {
		return false
	}
	if e.guards.hardDenied(folded, false) {
		return true
	}
	info, err := os.Stat(target)
	return err == nil && info.IsDir()
}
