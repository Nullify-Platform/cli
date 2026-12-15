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

	"github.com/nullify-platform/cli/internal/lib"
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
	// ignoreAsk is the decision for a command that rg allowed only because rg skips the hidden files that a deny rule
	// names. It applies when the search finds an ignore file that can list hidden files (see listsHiddenFiles).
	ignoreAsk *Decision
}

// folderScan is the result of a search of the folders that an allowed command can read.
type folderScan struct {
	linkOut     bool // a symbolic link leads out of the project, or the search did not complete
	listsHidden bool // an ignore file that rg reads can list hidden files
}

// linkScans keeps the results of the searches for links in this turn, and the links that a search reads now.
type linkScans struct {
	mu      sync.Mutex
	gen     uint64
	results map[string]folderScan
	busy    sync.Map
}

func (s *linkScans) get(key string) (gen uint64, out folderScan, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out, ok = s.results[key]
	return s.gen, out, ok
}

// put keeps a result only when no clear came after the search started.
func (s *linkScans) put(gen uint64, key string, out folderScan) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if gen != s.gen {
		return
	}
	if s.results == nil {
		s.results = map[string]folderScan{}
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
	if req.Tool == ToolBash || req.Tool == ToolEdit || req.Change || slices.ContainsFunc(req.Paths, func(a Access) bool { return a.Write }) {
		s.clear()
	}
}

// searchFolders searches the folders that an allowed command can read for a symbolic link out of the project, and,
// for a query with an ignoreAsk, for an ignore file that can list hidden files. The search runs in its own goroutine
// for at most linkScanBudget and stops when ctx stops. A search that does not complete counts as a link out.
func (e *engineImpl) searchFolders(ctx context.Context, q linkQuery) folderScan {
	scanCtx, cancel := context.WithTimeout(ctx, linkScanBudget)
	defer cancel()

	result := make(chan folderScan, 1)
	go func() { result <- e.scanLinks(ctx, scanCtx, q) }()
	select {
	case out := <-result:
		return out
	case <-scanCtx.Done():
		return folderScan{linkOut: true}
	}
}

// scanLinks searches the folders that the command can read, or uses the result of the same search in this turn.
// It keeps the result unless turnCtx stopped the search.
func (e *engineImpl) scanLinks(turnCtx, scanCtx context.Context, q linkQuery) folderScan {
	folders, needed := e.linkScanFolders(q)
	if !needed {
		return folderScan{}
	}

	ignores := q.ignoreAsk != nil
	key := strings.Join(folders, "\x00")
	if ignores {
		key += "\x00ignore files"
	}
	gen, out, ok := e.links.get(key)
	if ok {
		return out
	}

	out = e.walkFolders(scanCtx, folders, ignores)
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

// folderWords returns the words of a call that name a folder, with links resolved. The words of cd, pushd and popd, and
// of programs that never follow a link to a folder, do not count.
func (e *engineImpl) folderWords(words, dirs []string) []string {
	name := path.Base(words[0])
	if linkSafeCommands[name] || changesDir[name] {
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

// ignoreFileNames are the ignore files that rg reads in each folder that it walks and in the folders above it.
var ignoreFileNames = []string{".gitignore", ".ignore", ".rgignore"}

// walkFolders searches folders for a symbolic link out of the project. It does not go into a .git folder below the
// folders that it searches. A search that reads more than maxLinkScanEntries entries, or that ctx stops, counts as a
// link out. With ignores, it also looks for an ignore file that can list hidden files: an ignore file in the folders
// and in the folders above them, the info/exclude file of each repository in or above them, and the global ignore
// files of git.
func (e *engineImpl) walkFolders(ctx context.Context, folders []string, ignores bool) folderScan {
	var out folderScan
	if ignores {
		files := slices.Clone(e.guards.ignoreFiles)
		for _, folder := range folders {
			for dir := filepath.Dir(folder); ; dir = filepath.Dir(dir) {
				for _, name := range ignoreFileNames {
					files = append(files, filepath.Join(dir, name))
				}
				files = append(files, gitExcludeFiles(filepath.Join(dir, ".git"))...)
				if filepath.Dir(dir) == dir {
					break
				}
			}
		}
		out.listsHidden = slices.ContainsFunc(files, listsHiddenFiles)
	}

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
			name := foldString(d.Name(), e.fold)
			if ignores && !out.listsHidden {
				switch {
				case name == ".git":
					out.listsHidden = slices.ContainsFunc(gitExcludeFiles(p), listsHiddenFiles)
				case slices.Contains(ignoreFileNames, name):
					out.listsHidden = listsHiddenFiles(p)
				}
			}
			if d.IsDir() && p != folder && name == ".git" {
				return fs.SkipDir
			}
			if d.Type()&fs.ModeSymlink != 0 && e.linkOut(p) {
				return errLinkOut
			}
			return nil
		})
		if err != nil {
			out.linkOut = true
			return out
		}
	}
	return out
}

// gitExcludeFiles returns the info/exclude files of the repository whose .git is at dotGit.
func gitExcludeFiles(dotGit string) []string {
	gitDir, commonDir, ok := lib.GitDirs(dotGit)
	if !ok {
		return nil
	}
	return []string{filepath.Join(gitDir, "info", "exclude"), filepath.Join(commonDir, "info", "exclude")}
}

// listsHiddenFiles reports whether an ignore file has a line that starts with "!" after any white space. Such a line
// makes rg read the files that it names, also hidden files. A file that cannot be read lists nothing; a file that
// is too large to read counts.
func listsHiddenFiles(file string) bool {
	data, err := lib.ReadLinkedGitFile(file)
	if errors.Is(err, lib.ErrGitFile) {
		return true
	}
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "!") {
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
