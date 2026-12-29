package scanfile

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/nullify-platform/cli/internal/gitsafe"
)

const (
	// maxChangedFiles bounds the files that a scan of changes reads.
	maxChangedFiles = 2000
	// maxBlobBytes is the largest file that a scan of changes reads.
	maxBlobBytes = 5 << 20
	// gitTimeout bounds one git command.
	gitTimeout = 30 * time.Second
)

var (
	// ErrNotRepository is returned when the folder is not in a git repository.
	ErrNotRepository = errors.New("not in a git repository")
	// ErrGit is returned when a git command fails.
	ErrGit = errors.New("git failed")

	// errNestedRepository is returned for a folder in a list of files: a repository inside this one, whose own checks
	// cover it.
	errNestedRepository = errors.New("a nested repository")
)

// ChangeScan is the result of a scan of changed files.
type ChangeScan struct {
	// Root is the top folder of the repository. Finding paths are relative to it.
	Root     string
	Files    int
	Findings []NormalizedFinding
	// Paths are the changed files, relative to Root, that were read or skipped.
	Paths []string
	// Skipped names the files that were not read, with the reason.
	Skipped []string
}

// ScanStaged scans the staged content of the files that the index adds or changes, as a pre-commit check does. It
// reports only secrets on added or changed lines, so a secret that was already committed does not block a commit.
func ScanStaged(ctx context.Context, dir string) (ChangeScan, error) {
	root, err := repoRoot(ctx, dir)
	if err != nil {
		return ChangeScan{}, err
	}
	files, err := gitList(ctx, root, "diff", "--cached", "--name-only", "-z", "--diff-filter=ACMRT", "--no-ext-diff", "--ignore-submodules=all")
	if err != nil {
		return ChangeScan{}, err
	}
	added, err := addedLines(ctx, root, "--cached")
	if err != nil {
		return ChangeScan{}, err
	}
	merged, err := mergedLines(ctx, root, "--cached")
	if err != nil {
		return ChangeScan{}, err
	}
	return scanFiles(ctx, root, files, added, merged, func(path string) ([]byte, error) {
		return gitOut(ctx, root, "show", ":"+path)
	}), nil
}

// ScanChanges scans the working tree changes against HEAD, staged or not, and the untracked files that git does not
// ignore. It reports only secrets on added or changed lines; every line of an untracked file is new.
func ScanChanges(ctx context.Context, dir string) (ChangeScan, error) {
	root, err := repoRoot(ctx, dir)
	if err != nil {
		return ChangeScan{}, err
	}
	base := "HEAD"
	if _, err := gitOut(ctx, root, "rev-parse", "--verify", "--quiet", "HEAD"); err != nil {
		base = "--cached"
	}
	files, err := gitList(ctx, root, "diff", base, "--name-only", "-z", "--diff-filter=ACMRT", "--no-ext-diff", "--ignore-submodules=all")
	if err != nil {
		return ChangeScan{}, err
	}
	added, err := addedLines(ctx, root, base)
	if err != nil {
		return ChangeScan{}, err
	}
	merged, err := mergedLines(ctx, root)
	if err != nil {
		return ChangeScan{}, err
	}
	untracked, err := gitList(ctx, root, "ls-files", "--others", "--exclude-standard", "-z")
	if err != nil {
		return ChangeScan{}, err
	}
	for _, f := range untracked {
		added[f] = nil
		for _, lines := range merged {
			lines[f] = nil
		}
	}
	return scanFiles(ctx, root, append(files, untracked...), added, merged, func(path string) ([]byte, error) {
		return readWorkingFile(filepath.Join(root, filepath.FromSlash(path)))
	}), nil
}

// readWorkingFile returns at most one byte more than maxBlobBytes of the file at path. Git keeps only the target path of
// a symbolic link, so a link gives that path and not the content of the target.
func readWorkingFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		target, err := os.Readlink(path)
		return []byte(target), err
	}
	if info.IsDir() {
		return nil, errNestedRepository
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxBlobBytes+1))
}

// Unread returns the entries of Skipped that a person must know about: every entry except the binary files, which hold
// no text to scan.
func (s ChangeScan) Unread() []string {
	return slices.DeleteFunc(slices.Clone(s.Skipped), func(entry string) bool { return strings.HasSuffix(entry, binaryFile) })
}

// binaryFile is the reason for a file that has no text.
const binaryFile = " (binary file)"

// scanFiles reads and scans each file. added maps a file to its added line ranges; nil means every line. merged is the
// result of mergedLines.
func scanFiles(ctx context.Context, root string, files []string, added map[string][][2]int, merged []map[string][][2]int,
	read func(string) ([]byte, error)) ChangeScan {
	sort.Strings(files)
	out := ChangeScan{Root: root, Paths: files}
	for i, f := range files {
		if i >= maxChangedFiles {
			out.Skipped = append(out.Skipped, fmt.Sprintf("the files after the first %d", maxChangedFiles))
			break
		}
		if ctx.Err() != nil {
			out.Skipped = append(out.Skipped, "the other files (the scan was stopped)")
			break
		}
		data, err := read(f)
		switch {
		case errors.Is(err, errNestedRepository):
			continue
		case err != nil:
			out.Skipped = append(out.Skipped, f+" (cannot be read: "+err.Error()+")")
			continue
		case len(data) > maxBlobBytes:
			out.Skipped = append(out.Skipped, fmt.Sprintf("%s (larger than %d bytes)", f, maxBlobBytes))
			continue
		}
		if text, ok := decodeUTF16(data); ok {
			data = text
		} else if bytes.IndexByte(data[:min(len(data), 8000)], 0) >= 0 {
			out.Skipped = append(out.Skipped, f+binaryFile)
			continue
		}
		out.Files++
		ranges, ok := added[f]
		for _, finding := range ScanContent(data, f, "") {
			isNew := !ok || ranges == nil || overlaps(ranges, finding.StartLine, finding.EndLine)
			fromMerge := slices.ContainsFunc(merged, func(lines map[string][][2]int) bool {
				ranges, changed := lines[f]
				return !changed || ranges != nil && !overlaps(ranges, finding.StartLine, finding.EndLine)
			})
			if isNew && !fromMerge {
				out.Findings = append(out.Findings, finding)
			}
		}
	}
	return out
}

// decodeUTF16 returns the content of a UTF-16 file that starts with a byte order mark, as UTF-8. Windows tools such
// as PowerShell and regedit write such files.
func decodeUTF16(data []byte) ([]byte, bool) {
	var order binary.ByteOrder
	switch {
	case bytes.HasPrefix(data, []byte{0xFF, 0xFE}):
		order = binary.LittleEndian
	case bytes.HasPrefix(data, []byte{0xFE, 0xFF}):
		order = binary.BigEndian
	default:
		return nil, false
	}
	units := make([]uint16, 0, (len(data)-2)/2)
	for i := 2; i+1 < len(data); i += 2 {
		units = append(units, order.Uint16(data[i:]))
	}
	return []byte(string(utf16.Decode(units))), true
}

func overlaps(ranges [][2]int, start, end int) bool {
	for _, r := range ranges {
		if start <= r[1] && end >= r[0] {
			return true
		}
	}
	return false
}

var hunkHeader = regexp.MustCompile(`^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@`)

// addedLines returns, for each file of git diff <args>, the line ranges of the new side that the diff adds.
func addedLines(ctx context.Context, root string, args ...string) (map[string][][2]int, error) {
	diff, err := gitOut(ctx, root, append([]string{"diff", "-U0", "--no-color", "--no-ext-diff", "--no-textconv",
		"--src-prefix=a/", "--dst-prefix=b/", "--diff-filter=ACMRT"}, args...)...)
	if err != nil {
		return nil, err
	}
	out := map[string][][2]int{}
	file := ""
	next, before, after := 0, 0, 0 // the next new line, and the old and new lines left in the hunk
	for _, line := range strings.Split(string(diff), "\n") {
		if before > 0 || after > 0 {
			switch {
			case strings.HasPrefix(line, "+"):
				out[file] = append(out[file], [2]int{next, next})
				next++
				after--
			case strings.HasPrefix(line, "-"):
				before--
			case strings.HasPrefix(line, `\`):
			default:
				next++
				before--
				after--
			}
			continue
		}
		if name, ok := strings.CutPrefix(line, "+++ "); ok {
			file = diffPath(name)
			out[file] = [][2]int{}
			continue
		}
		if m := hunkHeader.FindStringSubmatch(line); m != nil {
			next, _ = strconv.Atoi(m[2])
			before, after = hunkCount(m[1]), hunkCount(m[3])
		}
	}
	delete(out, "")
	return out, nil
}

// mergedLines returns the added lines of the working tree or the index against each commit that a merge brings in, or nil
// when no merge is in progress. A line that one of these commits already has is not new, although HEAD does not have it.
// A file that is not in a result is the same as in that commit. A file with nil ranges has no text diff, so every line of
// it counts as new.
func mergedLines(ctx context.Context, root string, args ...string) ([]map[string][][2]int, error) {
	out, err := gitOut(ctx, root, "rev-parse", "--git-path", "MERGE_HEAD")
	if err != nil {
		return nil, err
	}
	path := strings.TrimRight(string(out), "\r\n")
	if !filepath.IsAbs(path) {
		path = filepath.Join(root, path)
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: read the merge: %w", ErrGit, err)
	}

	var merged []map[string][][2]int
	for _, head := range strings.Fields(string(data)) {
		lines, err := changedLines(ctx, root, append(slices.Clone(args), "--find-renames", head)...)
		if err != nil {
			return nil, err
		}
		merged = append(merged, lines)
	}
	return merged, nil
}

// changedLines returns the added lines of every file that git diff lists. A file whose text gained no line, such as one
// with only a new name or mode, has empty ranges. A file that git does not compare as text has nil ranges.
func changedLines(ctx context.Context, root string, args ...string) (map[string][][2]int, error) {
	lines, err := addedLines(ctx, root, args...)
	if err != nil {
		return nil, err
	}
	stat, err := gitOut(ctx, root, append([]string{"diff", "--numstat", "-z", "--no-ext-diff", "--no-textconv"}, args...)...)
	if err != nil {
		return nil, err
	}
	out := map[string][][2]int{}
	records := strings.Split(string(stat), "\x00")
	for i := 0; i < len(records); i++ {
		added, rest, _ := strings.Cut(records[i], "\t")
		_, file, ok := strings.Cut(rest, "\t")
		if !ok {
			continue
		}
		if file == "" && i+2 < len(records) { // a renamed file: the old name and the new name follow
			i += 2
			file = records[i]
		}
		out[file] = lines[file]
		if added == "0" {
			out[file] = [][2]int{}
		}
	}
	return out, nil
}

// hunkCount returns a line count of a hunk header, which leaves out a count of 1.
func hunkCount(text string) int {
	if text == "" {
		return 1
	}
	n, _ := strconv.Atoi(text)
	return n
}

// diffPath returns the path of a "+++ b/<path>" line. git quotes a path with unusual characters as a C string, and
// adds a tab after a path that has a space.
func diffPath(name string) string {
	name = strings.TrimSuffix(name, "\t")
	if strings.HasPrefix(name, `"`) {
		unquoted, err := strconv.Unquote(name)
		if err != nil {
			return ""
		}
		name = unquoted
	}
	p, _ := strings.CutPrefix(name, "b/")
	if name == "/dev/null" {
		return ""
	}
	return p
}

func repoRoot(ctx context.Context, dir string) (string, error) {
	out, err := gitOut(ctx, dir, "rev-parse", "--show-toplevel")
	if err != nil {
		if strings.Contains(err.Error(), "not a git repository") {
			return "", fmt.Errorf("%w: %s", ErrNotRepository, dir)
		}
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func gitList(ctx context.Context, root string, args ...string) ([]string, error) {
	out, err := gitOut(ctx, root, args...)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, f := range strings.Split(string(out), "\x00") {
		if f != "" {
			files = append(files, f)
		}
	}
	return files, nil
}

// gitOut runs git in dir with the options of gitsafe.Options, so that the repository's configuration runs no program.
func gitOut(ctx context.Context, dir string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, gitTimeout)
	defer cancel()
	opts, err := gitsafe.Options(ctx, dir)
	if err != nil {
		return nil, fmt.Errorf("%w: git %s: %w", ErrGit, strings.Join(args, " "), err)
	}
	full := append(append(opts, "-C", dir), args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	cmd.Env = append(append(os.Environ(), gitsafe.Env...), "LC_ALL=C", "GIT_DIFF_OPTS=")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%w: git %s: %w: %s", ErrGit, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// RuleName returns the rule of a finding, such as "AWS Access Key ID".
func RuleName(f NormalizedFinding) string {
	return strings.TrimPrefix(f.Message, messagePrefix)
}

// Text returns the scan as lines for a terminal: file:line and rule for each secret. It never shows a secret value.
// what names the scanned changes, for example "staged changes".
func (s ChangeScan) Text(what string) string {
	var b strings.Builder
	for _, f := range s.Findings {
		fmt.Fprintf(&b, "%s:%d: %s\n", f.File, f.StartLine, RuleName(f))
	}
	for _, sk := range s.Skipped {
		fmt.Fprintf(&b, "Not scanned: %s\n", sk)
	}
	switch n := len(s.Findings); n {
	case 0:
		fmt.Fprintf(&b, "No secrets found in %s (%d %s).\n", what, s.Files, plural(s.Files, "file", "files"))
	default:
		fmt.Fprintf(&b, "%d %s found in %s. Remove each secret, or move it to an environment variable or a secret "+
			"store, then rotate it if it was ever shared.\n", n, plural(n, "secret", "secrets"), what)
	}
	return b.String()
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// SecretsCommand returns the /secrets command for the repository at dir: it scans the working tree changes, staged
// or not, and the untracked files.
func SecretsCommand(dir string) func(ctx context.Context, args string) (string, error) {
	return func(ctx context.Context, _ string) (string, error) {
		scan, err := ScanChanges(ctx, dir)
		if err != nil {
			return "", err
		}
		return scan.Text("your changes"), nil
	}
}
