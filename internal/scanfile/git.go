package scanfile

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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
)

// ChangeScan is the result of a scan of changed files.
type ChangeScan struct {
	// Root is the top folder of the repository. Finding paths are relative to it.
	Root     string
	Files    int
	Findings []NormalizedFinding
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
	files, err := gitList(ctx, root, "diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR", "--no-ext-diff")
	if err != nil {
		return ChangeScan{}, err
	}
	added, err := addedLines(ctx, root, "--cached")
	if err != nil {
		return ChangeScan{}, err
	}
	return scanFiles(ctx, root, files, added, func(path string) ([]byte, error) {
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
	files, err := gitList(ctx, root, "diff", base, "--name-only", "-z", "--diff-filter=ACMR", "--no-ext-diff")
	if err != nil {
		return ChangeScan{}, err
	}
	added, err := addedLines(ctx, root, base)
	if err != nil {
		return ChangeScan{}, err
	}
	untracked, err := gitList(ctx, root, "ls-files", "--others", "--exclude-standard", "-z")
	if err != nil {
		return ChangeScan{}, err
	}
	for _, f := range untracked {
		added[f] = nil
	}
	return scanFiles(ctx, root, append(files, untracked...), added, func(path string) ([]byte, error) {
		return os.ReadFile(filepath.Join(root, filepath.FromSlash(path)))
	}), nil
}

// scanFiles reads and scans each file. added maps a file to its added line ranges; nil means every line.
func scanFiles(ctx context.Context, root string, files []string, added map[string][][2]int,
	read func(string) ([]byte, error)) ChangeScan {
	out := ChangeScan{Root: root}
	sort.Strings(files)
	for i, f := range files {
		if i >= maxChangedFiles {
			out.Skipped = append(out.Skipped, fmt.Sprintf("%d more files (a scan reads at most %d)", len(files)-i, maxChangedFiles))
			break
		}
		if ctx.Err() != nil {
			out.Skipped = append(out.Skipped, fmt.Sprintf("%d files (stopped)", len(files)-i))
			break
		}
		data, err := read(f)
		switch {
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
			out.Skipped = append(out.Skipped, f+" (binary file)")
			continue
		}
		out.Files++
		ranges, ok := added[f]
		for _, finding := range ScanContent(data, f, "") {
			if !ok || ranges == nil || overlaps(ranges, finding.StartLine, finding.EndLine) {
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

var hunkHeader = regexp.MustCompile(`^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@`)

// addedLines returns, for each file of git diff <args>, the line ranges of the new side that the diff adds.
func addedLines(ctx context.Context, root string, args ...string) (map[string][][2]int, error) {
	diff, err := gitOut(ctx, root, append([]string{"diff", "-U0", "--no-color", "--no-ext-diff", "--no-textconv",
		"--diff-filter=ACMR"}, args...)...)
	if err != nil {
		return nil, err
	}
	out := map[string][][2]int{}
	file := ""
	for _, line := range strings.Split(string(diff), "\n") {
		if name, ok := strings.CutPrefix(line, "+++ "); ok {
			file = diffPath(name)
			if _, seen := out[file]; !seen && file != "" {
				out[file] = [][2]int{}
			}
			continue
		}
		m := hunkHeader.FindStringSubmatch(line)
		if m == nil || file == "" {
			continue
		}
		start, _ := strconv.Atoi(m[1])
		count := 1
		if m[2] != "" {
			count, _ = strconv.Atoi(m[2])
		}
		if count > 0 {
			out[file] = append(out[file], [2]int{start, start + count - 1})
		}
	}
	return out, nil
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
		return "", fmt.Errorf("%w: %s", ErrNotRepository, dir)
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
	cmd.Env = append(os.Environ(), gitsafe.Env...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%w: git %s: %s", ErrGit, strings.Join(args, " "), strings.TrimSpace(stderr.String()))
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
