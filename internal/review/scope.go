package review

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/ci"
	"github.com/nullify-platform/cli/internal/gitsafe"
	"github.com/nullify-platform/cli/internal/lib"
	"github.com/nullify-platform/cli/internal/permissions"
	"github.com/nullify-platform/cli/internal/scan/manifest"
)

// diffContext is the number of context lines around each change in the diffs that the review sends.
const diffContext = 5

// maxFileBytes is the largest file that the review reads, for an untracked file or a file at the head.
const maxFileBytes = 4 << 20

// localBaseRefs are the refs that a local review tries, in order, when the user gives no base.
var localBaseRefs = []string{"origin/HEAD", "@{upstream}", "origin/main", "origin/master", "main", "master"}

// generatedDirs and generatedSuffixes name generated or vendored files. Their content is listed, not sent.
var (
	generatedDirs     = []string{"vendor", "node_modules", "dist", "third_party", ".yarn"}
	generatedSuffixes = []string{".pb.go", "_pb2.py", "_pb2_grpc.py", ".pb.ts", ".min.js", ".min.css", ".map", ".gen.go", "_generated.go", ".snap"}
)

// Resolve resolves the change in the git repository at dir. It returns ErrNoChanges, with the scope, when nothing is
// left to review: no file changed, or only generated, vendored or binary files. provider gives the CI base and head;
// it may be nil.
func Resolve(ctx context.Context, dir string, opts ScopeOptions, provider ci.Provider) (Scope, error) {
	if opts.Staged && opts.Head != "" {
		return Scope{}, fmt.Errorf("%w: --staged and --head cannot be used together", ErrInvalidScope)
	}
	top, err := runGit(ctx, dir, "rev-parse", "--show-toplevel")
	if err != nil {
		return Scope{}, fmt.Errorf("%w: %w", ErrNotRepository, err)
	}

	s := Scope{Dir: strings.TrimSpace(string(top)), Staged: opts.Staged}
	repo := chat.ReadRepo(s.Dir)
	s.Repo, s.Branch = repo.Remote, repo.Branch
	inCI := provider != nil && provider.Platform() != ci.PlatformOther
	if provider != nil {
		if owner, name, ok := provider.RepoSlug(); ok && s.Repo == "" {
			s.Repo = chat.SafeLine(owner + "/" + name)
		}
		if n, ok := provider.PRNumber(); ok {
			s.PR = n
		}
	}

	head := opts.Head
	if head == "" && !opts.Staged && inCI {
		if head, err = provider.HeadRef(ctx, s.Dir); err != nil {
			return Scope{}, fmt.Errorf("find the CI head commit: %w", err)
		}
	}
	headCommit := "HEAD"
	if head != "" {
		if s.Head, err = resolveCommit(ctx, s.Dir, head); err != nil {
			return Scope{}, err
		}
		headCommit = s.Head
	}
	if s.Base, err = resolveBase(ctx, s.Dir, opts.Base, provider, inCI); err != nil {
		return Scope{}, err
	}
	mergeBase, err := runGit(ctx, s.Dir, "merge-base", s.Base, headCommit)
	if err != nil {
		return Scope{}, fmt.Errorf("%w: %w", ErrNoMergeBase, err)
	}
	s.MergeBase = strings.TrimSpace(string(mergeBase))

	if err := s.loadChanges(ctx, opts.Paths); err != nil {
		return Scope{}, err
	}
	if !s.reviewable() {
		return s, ErrNoChanges
	}
	if s.Dependencies, err = s.dependencyChanges(ctx); err != nil {
		return Scope{}, err
	}
	return s, nil
}

// reviewable reports whether any changed file is more than generated, vendored or binary content.
func (s Scope) reviewable() bool {
	for _, f := range s.Files {
		if f.Withheld != WithheldGenerated && f.Withheld != WithheldBinary {
			return true
		}
	}
	return false
}

// resolveBase returns the base commit: the --base ref, the CI base, or locally the first of localBaseRefs that
// exists.
func resolveBase(ctx context.Context, dir, base string, provider ci.Provider, inCI bool) (string, error) {
	if base != "" {
		return resolveCommit(ctx, dir, base)
	}
	if provider != nil {
		ref, err := provider.BaseRef(ctx, dir)
		switch {
		case err == nil:
			return resolveCommit(ctx, dir, ref)
		case inCI:
			return "", fmt.Errorf("find the CI base commit: %w", err)
		}
	}
	for _, ref := range localBaseRefs {
		if sha, err := resolveCommit(ctx, dir, ref); err == nil {
			return sha, nil
		}
	}
	return "", ErrNoBase
}

// resolveCommit returns the commit that ref names.
func resolveCommit(ctx context.Context, dir, ref string) (string, error) {
	if err := lib.ValidateGitRef(ref); err != nil {
		return "", fmt.Errorf("%w: %w", ErrUnknownRef, err)
	}
	out, err := runGit(ctx, dir, "rev-parse", "--verify", "--quiet", "--end-of-options", ref+"^{commit}")
	if err != nil {
		return "", fmt.Errorf("%w %q", ErrUnknownRef, ref)
	}
	return strings.TrimSpace(string(out)), nil
}

// diffTarget returns the arguments that select the head side of a diff against the merge base.
func (s Scope) diffTarget() []string {
	switch {
	case s.Head != "":
		return []string{s.MergeBase, s.Head}
	case s.Staged:
		return []string{"--cached", s.MergeBase}
	default:
		return []string{s.MergeBase}
	}
}

// pathspecs returns the git pathspecs of the path globs.
func pathspecs(globs []string) []string {
	specs := []string{"--"}
	for _, g := range globs {
		specs = append(specs, ":(glob)"+g)
	}
	return specs
}

// loadChanges lists the changed files, their patches and their changed lines. A working tree review also includes
// files that git does not track yet, except ignored files.
func (s *Scope) loadChanges(ctx context.Context, globs []string) error {
	diffArgs := append([]string{"diff", "--no-ext-diff", "--no-textconv", "--no-color", "-M"}, s.diffTarget()...)

	statusOut, err := runGit(ctx, s.Dir, append(append(slices.Clone(diffArgs), "--name-status", "-z"), pathspecs(globs)...)...)
	if err != nil {
		return err
	}
	numstatOut, err := runGit(ctx, s.Dir, append(append(slices.Clone(diffArgs), "--numstat", "-z"), pathspecs(globs)...)...)
	if err != nil {
		return err
	}
	patchOut, err := runGit(ctx, s.Dir, append(append(slices.Clone(diffArgs), fmt.Sprintf("-U%d", diffContext)), pathspecs(globs)...)...)
	if err != nil {
		return err
	}

	s.Files = parseNameStatus(statusOut)
	counts := parseNumstat(numstatOut)
	s.patches = splitPatch(string(patchOut))
	s.changed = map[string]map[int]bool{}
	for i, f := range s.Files {
		c := counts[f.Path]
		s.Files[i].Added, s.Files[i].Removed = c.added, c.removed
		s.Files[i].Withheld = withheldReason(f.Path, c.binary)
		s.changed[f.Path] = changedLines(s.patches[f.Path])
	}

	if s.Head == "" && !s.Staged {
		if err := s.addUntracked(ctx, globs); err != nil {
			return err
		}
	}
	return nil
}

// addUntracked adds the files that git does not track and does not ignore, as new files.
func (s *Scope) addUntracked(ctx context.Context, globs []string) error {
	out, err := runGit(ctx, s.Dir, append([]string{"ls-files", "--others", "--exclude-standard", "--full-name", "-z"}, pathspecs(globs)...)...)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(s.Dir)
	if err != nil {
		return fmt.Errorf("open the repository: %w", err)
	}
	defer root.Close()

	for _, p := range splitNUL(out) {
		f := ChangedFile{Path: p, Status: "A"}
		data, readErr := readRootFile(root, p)
		switch {
		case errors.Is(readErr, errFileTooLarge):
			f.Withheld = WithheldTooLarge
		case readErr != nil:
			f.Withheld = WithheldUnreadable
		case isBinary(data):
			f.Withheld = withheldReason(p, true)
		default:
			f.Withheld = withheldReason(p, false)
			s.patches[p] = newFilePatch(p, string(data))
			s.changed[p] = changedLines(s.patches[p])
			f.Added = len(s.changed[p])
		}
		s.Files = append(s.Files, f)
	}
	return nil
}

// withheldReason returns why the content of the file at p is not sent, or "".
func withheldReason(p string, binary bool) string {
	switch {
	case permissions.IsSensitive(p, ""):
		return WithheldSensitive
	case binary:
		return WithheldBinary
	case generated(p):
		return WithheldGenerated
	case lockfile(p):
		return WithheldLockfile
	default:
		return ""
	}
}

func generated(p string) bool {
	for _, dir := range generatedDirs {
		if strings.HasPrefix(p, dir+"/") || strings.Contains(p, "/"+dir+"/") {
			return true
		}
	}
	base := path.Base(p)
	for _, suffix := range generatedSuffixes {
		if strings.HasSuffix(base, suffix) {
			return true
		}
	}
	return strings.HasPrefix(base, "zz_generated")
}

func lockfile(p string) bool {
	for _, parser := range manifest.DefaultParsers() {
		if parser.Matches(p) {
			return true
		}
	}
	return false
}

// readHead returns the content of the file at p on the head side of the change. It returns an error that wraps
// os.ErrNotExist when the file is not there.
func (s Scope) readHead(ctx context.Context, p string) ([]byte, error) {
	switch {
	case s.Head != "":
		return s.readBlob(ctx, s.Head+":"+p)
	case s.Staged:
		return s.readBlob(ctx, ":"+p)
	}
	root, err := os.OpenRoot(s.Dir)
	if err != nil {
		return nil, fmt.Errorf("open the repository: %w", err)
	}
	defer root.Close()
	return readRootFile(root, p)
}

// readBlob returns the git object that spec names, such as <commit>:<path>.
func (s Scope) readBlob(ctx context.Context, spec string) ([]byte, error) {
	if _, err := runGit(ctx, s.Dir, "cat-file", "-e", spec); err != nil {
		return nil, fmt.Errorf("%s: %w", spec, os.ErrNotExist)
	}
	data, err := runGit(ctx, s.Dir, "cat-file", "blob", spec)
	if err != nil {
		return nil, err
	}
	if len(data) > maxFileBytes {
		return nil, errFileTooLarge
	}
	return data, nil
}

var errFileTooLarge = errors.New("the file is too large")

// readRootFile reads the file at p inside root. A link cannot lead outside root.
func readRootFile(root *os.Root, p string) ([]byte, error) {
	f, err := root.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file: %w", p, os.ErrNotExist)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFileBytes {
		return nil, errFileTooLarge
	}
	return data, nil
}

func isBinary(data []byte) bool {
	return bytes.IndexByte(data[:min(len(data), 8<<10)], 0) >= 0
}

// newFilePatch returns a patch that adds the whole of content as the new file p.
func newFilePatch(p, content string) string {
	lines := strings.SplitAfter(content, "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	var b strings.Builder
	fmt.Fprintf(&b, "diff --git a/%s b/%s\nnew file, not tracked by git yet\n--- /dev/null\n+++ b/%s\n@@ -0,0 +1,%d @@\n", p, p, p, len(lines))
	for _, l := range lines {
		b.WriteString("+" + strings.TrimSuffix(l, "\n") + "\n")
	}
	return b.String()
}

// parseNameStatus reads `git diff --name-status -z`.
func parseNameStatus(out []byte) []ChangedFile {
	fields := splitNUL(out)
	var files []ChangedFile
	for i := 0; i < len(fields); {
		status := fields[i]
		if status == "" || i+1 >= len(fields) {
			break
		}
		f := ChangedFile{Status: status[:1]}
		if f.Status == "R" || f.Status == "C" {
			if i+2 >= len(fields) {
				break
			}
			f.From, f.Path = fields[i+1], fields[i+2]
			i += 3
		} else {
			f.Path = fields[i+1]
			i += 2
		}
		files = append(files, f)
	}
	return files
}

type lineCounts struct {
	added, removed int
	binary         bool
}

// parseNumstat reads `git diff --numstat -z`, keyed by the new path.
func parseNumstat(out []byte) map[string]lineCounts {
	counts := map[string]lineCounts{}
	fields := splitNUL(out)
	for i := 0; i < len(fields); i++ {
		parts := strings.SplitN(fields[i], "\t", 3)
		if len(parts) != 3 {
			continue
		}
		p := parts[2]
		if p == "" && i+2 < len(fields) {
			p = fields[i+2]
			i += 2
		}
		added, errA := strconv.Atoi(parts[0])
		removed, errR := strconv.Atoi(parts[1])
		counts[p] = lineCounts{added: added, removed: removed, binary: errA != nil || errR != nil}
	}
	return counts
}

// splitPatch splits a unified diff into the patch of each file, keyed by the new path, or the old path of a deleted
// file.
func splitPatch(patch string) map[string]string {
	out := map[string]string{}
	chunks := strings.Split("\n"+patch, "\ndiff --git ")
	for _, chunk := range chunks[1:] {
		chunk = "diff --git " + chunk
		if !strings.HasSuffix(chunk, "\n") {
			chunk += "\n"
		}
		if p := patchPath(chunk); p != "" {
			out[p] = chunk
		}
	}
	return out
}

// patchPath returns the path that the patch of one file changes, read from its +++ line, or from its --- line for a
// deleted file. It returns "" for a patch with no content change, such as a rename or a binary file.
func patchPath(chunk string) string {
	var oldPath, newPath string
	scanner := bufio.NewScanner(strings.NewReader(chunk))
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case strings.HasPrefix(line, "@@"):
			if newPath != "" {
				return newPath
			}
			return oldPath
		case strings.HasPrefix(line, "--- "):
			oldPath = patchName(strings.TrimPrefix(line, "--- "), "a/")
		case strings.HasPrefix(line, "+++ "):
			newPath = patchName(strings.TrimPrefix(line, "+++ "), "b/")
		}
	}
	return ""
}

func patchName(name, prefix string) string {
	if name == "/dev/null" {
		return ""
	}
	if strings.HasPrefix(name, `"`) {
		if unquoted, err := strconv.Unquote(name); err == nil {
			name = unquoted
		}
	}
	return strings.TrimPrefix(name, prefix)
}

// changedLines returns the lines on the head side that a patch adds, and the lines next to each removal, so that a
// finding about removed code can name the place of the removal.
func changedLines(patch string) map[int]bool {
	lines := map[int]bool{}
	newLine := 0
	inHunk := false
	for _, line := range strings.Split(patch, "\n") {
		switch {
		case strings.HasPrefix(line, "@@"):
			newLine = hunkNewStart(line)
			inHunk = true
		case !inHunk:
		case strings.HasPrefix(line, "+"):
			lines[newLine] = true
			newLine++
		case strings.HasPrefix(line, "-"):
			lines[max(newLine-1, 1)] = true
			lines[newLine] = true
		case strings.HasPrefix(line, " "):
			newLine++
		}
	}
	return lines
}

// hunkNewStart returns the first line on the new side of a hunk header such as "@@ -1,2 +3,4 @@".
func hunkNewStart(header string) int {
	_, rest, ok := strings.Cut(header, " +")
	if !ok {
		return 0
	}
	start, _, _ := strings.Cut(rest, " ")
	start, _, _ = strings.Cut(start, ",")
	n, err := strconv.Atoi(start)
	if err != nil {
		return 0
	}
	return n
}

func splitNUL(out []byte) []string {
	var fields []string
	for _, f := range strings.Split(string(out), "\x00") {
		if f != "" {
			fields = append(fields, f)
		}
	}
	return fields
}

// runGit runs git in dir with the options of gitsafe.Options and returns its standard output. The configuration of
// the repository cannot make it run a program: the file system monitor, an external diff program, the signature
// check of git log and the filters that the repository defines are off. Diff commands also pass --no-ext-diff and
// --no-textconv.
func runGit(ctx context.Context, dir string, args ...string) ([]byte, error) {
	opts, err := gitsafe.Options(ctx, dir)
	if err != nil {
		return nil, fmt.Errorf("git %s: %w", args[0], err)
	}
	cmd := exec.CommandContext(ctx, "git", append(opts, args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), gitsafe.Env...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	out, err := cmd.Output()
	if err != nil {
		reason, _, _ := strings.Cut(strings.TrimSpace(stderr.String()), "\n")
		return nil, fmt.Errorf("git %s: %w: %s", args[0], err, chat.SafeLine(reason))
	}
	return out, nil
}
