package lsp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/gitsafe"
	"github.com/nullify-platform/cli/internal/lib"
)

const (
	gitTimeout   = 15 * time.Second
	maxBlobBytes = 4 << 20
)

// place is the position of a folder in its git repository.
type place struct {
	// root is the top folder of the repository, and prefix is the folder in it, such as "src/app/" or "".
	root, prefix string
	// repository is the owner/name of the git remote, or "" when there is none that Nullify knows.
	repository string
}

func (p place) owner() string {
	return p.repository[:max(strings.LastIndex(p.repository, "/"), 0)]
}

// gitRunner reads a repository with the git program at bin. An empty bin reads nothing.
type gitRunner struct{ bin string }

// locate returns the place of dir. It returns errGit when dir is in no repository.
func (g gitRunner) locate(ctx context.Context, dir string) (place, error) {
	out, err := g.run(ctx, dir, "rev-parse", "--show-prefix", "--show-toplevel")
	if err != nil {
		return place{}, err
	}
	prefix, top, _ := strings.Cut(strings.TrimRight(string(out), "\r\n"), "\n")
	p := place{prefix: strings.TrimRight(prefix, "\r"), root: top, repository: lib.DetectRepoFullNameIn(filepath.FromSlash(dir))}

	// git resolves links in the top folder. The editor names files by the path that the user opened, so keep that one.
	if root, ok := strings.CutSuffix(strings.TrimSuffix(dir, "/")+"/", p.prefix); ok && p.prefix != "" {
		p.root = strings.TrimSuffix(root, "/")
	} else if p.prefix == "" {
		p.root = dir
	}
	return p, nil
}

// blob returns the content of the file rel, relative to the repository, at the commit rev.
func (g gitRunner) blob(ctx context.Context, p place, rev, rel string) (string, error) {
	out, err := g.run(ctx, p.root, "cat-file", "blob", rev+":"+rel)
	return string(out), err
}

func (g gitRunner) run(ctx context.Context, dir string, args ...string) ([]byte, error) {
	if g.bin == "" {
		return nil, fmt.Errorf("%w: git is not installed", errGit)
	}
	ctx, cancel := context.WithTimeout(ctx, gitTimeout)
	defer cancel()
	var out cappedBuffer
	cmd := exec.CommandContext(ctx, g.bin, append([]string{"-C", filepath.FromSlash(dir), "-c", "core.fsmonitor=false", "-c", "core.quotePath=false"}, args...)...)
	cmd.Env = append(append(slices.DeleteFunc(os.Environ(), selectsRepository), gitsafe.Env...), "GIT_NO_LAZY_FETCH=1")
	cmd.Stdout = &out
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%w: git %s: %w", errGit, args[0], err)
	}
	return out.data.Bytes(), nil
}

// answered reports whether err is the answer of git itself, such as that a commit does not have a file. A git that did not
// start, was too slow or was stopped gives no answer.
func answered(err error) bool {
	var exit *exec.ExitError
	return err == nil || errors.As(err, &exit) && exit.Exited()
}

// selectsRepository reports whether an environment variable makes git use another repository than the one of the folder.
// Git sets such variables for an editor that it starts.
func selectsRepository(env string) bool {
	name, _, _ := strings.Cut(env, "=")
	return slices.Contains([]string{"GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE", "GIT_PREFIX", "GIT_OBJECT_DIRECTORY"}, name)
}

// cappedBuffer refuses more than maxBlobBytes, which stops the command that writes them.
type cappedBuffer struct{ data bytes.Buffer }

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if b.data.Len()+len(p) > maxBlobBytes {
		return 0, fmt.Errorf("%w: larger than %d bytes", errGit, maxBlobBytes)
	}
	return b.data.Write(p)
}

// relative returns the path in the repository of a file in the folder of p.
func (p place) relative(file string) string {
	return p.prefix + path.Base(file)
}
