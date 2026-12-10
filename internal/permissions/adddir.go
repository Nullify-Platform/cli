package permissions

import (
	"fmt"
	"os"
	"path/filepath"
)

func (e *engineImpl) addDir(dir string) error {
	if dir == "" {
		return fmt.Errorf("%w: the path is empty", ErrInvalidDir)
	}
	if dir == "~" || len(dir) > 1 && dir[:2] == "~/" {
		dir = filepath.Join(e.opts.Home, dir[1:])
	}
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(e.opts.Cwd, dir)
	}
	resolved, err := filepath.EvalSymlinks(filepath.Clean(dir))
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrInvalidDir, dir, err)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrInvalidDir, dir, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: %s is not a folder", ErrInvalidDir, dir)
	}

	folded := foldString(slashClean(resolved), e.fold)
	if why := trustRefusal(e.opts.Home, resolved, e.fold); why != "" {
		return fmt.Errorf("%w: %s", ErrInvalidDir, why)
	}
	if e.guards.hardDenied(folded, true) {
		return fmt.Errorf("%w: %s is a credential store, Nullify's own folder or a system folder", ErrInvalidDir, dir)
	}
	if e.broadFolder(resolved) {
		return fmt.Errorf("%w: %s holds far more than one project; add a project folder", ErrInvalidDir, dir)
	}
	g := newGuards(resolved, e.opts.Home, e.opts.GOOS)
	for _, store := range g.hardDeny {
		for _, anchor := range store.anchors {
			if _, ok := relWithin(folded, anchor); ok {
				return fmt.Errorf("%w: %s holds a credential store", ErrInvalidDir, dir)
			}
		}
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.inside(folded) {
		return nil
	}
	e.extra = append(e.extra, g)
	return nil
}

func (e *engineImpl) dirs() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]string, 0, len(e.extra))
	for _, g := range e.extra {
		out = append(out, g.root[0])
	}
	return out
}

// inside reports whether p is in the trusted root or in a folder that AddDir added. The caller holds e.mu.
func (e *engineImpl) inside(p string) bool {
	if e.guards.insideRoot(p) {
		return true
	}
	for _, g := range e.extra {
		if g.insideRoot(p) {
			return true
		}
	}
	return false
}

// isProtected reports whether a write to p always asks. A path in an added folder uses the protected paths of that
// folder. The caller holds e.mu.
func (e *engineImpl) isProtected(p string) bool {
	if e.guards.insideRoot(p) {
		return e.guards.isProtected(p)
	}
	for _, g := range e.extra {
		if g.insideRoot(p) {
			return g.isProtected(p)
		}
	}
	return true
}

// isSettingsFile reports whether p is a Nullify settings file of the project or of an added folder. The caller holds
// e.mu.
func (e *engineImpl) isSettingsFile(p string) bool {
	if e.guards.isSettingsFile(p) {
		return true
	}
	for _, g := range e.extra {
		if g.isSettingsFile(p) {
			return true
		}
	}
	return false
}
