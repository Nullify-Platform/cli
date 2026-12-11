package seccmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"path"
	"strings"

	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/chat"
)

// The file and line modes of an autofix diff, as the server writes them.
const (
	fileDeleted = 0
	fileNew     = 2

	lineAdded     = 0
	lineRemoved   = 1
	lineUnchanged = 2
)

// autofixDiff is the response of GET .../autofix/cache/diff.
type autofixDiff struct {
	Diffs            []models.ModelsDiffFile `json:"diffs"`
	PullRequestTitle string                  `json:"pullRequestTitle"`
	Explanation      string                  `json:"explanation"`
	Commit           string                  `json:"commit"`
	Validated        bool                    `json:"validated"`
}

// unifiedPatch turns the files of an autofix diff into a unified diff that git apply accepts, and returns the paths
// that it changes. The server sends each line with its line number, the old number for a removed line and the new
// number for an added line, and no hunk header, so the hunk headers come from those numbers. A hunk can have no
// context lines.
func unifiedPatch(files []models.ModelsDiffFile) (string, []string, error) {
	var b strings.Builder
	var paths []string
	for _, f := range files {
		oldName, newName := f.OrigName, f.NewName
		switch f.Mode {
		case fileNew:
			oldName = newName
		case fileDeleted:
			newName = oldName
		}
		for _, p := range []string{oldName, newName} {
			if err := checkPatchPath(p); err != nil {
				return "", nil, err
			}
		}

		oldPath, newPath := "a/"+oldName, "b/"+newName
		fmt.Fprintf(&b, "diff --git a/%s b/%s\n", oldName, newName)
		switch f.Mode {
		case fileNew:
			b.WriteString("new file mode 100644\n")
			oldPath = "/dev/null"
		case fileDeleted:
			b.WriteString("deleted file mode 100644\n")
			newPath = "/dev/null"
		}
		fmt.Fprintf(&b, "--- %s\n+++ %s\n", oldPath, newPath)

		delta := 0
		for _, h := range f.Hunks {
			hunk, added, removed, err := formatHunk(h.WholeRange.Lines, delta)
			if err != nil {
				return "", nil, fmt.Errorf("%s: %w", newName, err)
			}
			b.WriteString(hunk)
			delta += added - removed
		}

		paths = append(paths, newName)
		if oldName != newName {
			paths = append(paths, oldName)
		}
	}
	if len(paths) == 0 {
		return "", nil, fmt.Errorf("%w: no changed files", ErrUnreadableDiff)
	}
	return b.String(), paths, nil
}

// formatHunk returns one hunk with its header, and the numbers of lines that it adds and removes. delta is the
// number of lines that the earlier hunks of the file add, so that new line = old line + delta at the hunk start.
func formatHunk(lines []models.ModelsDiffLine, delta int) (string, int, int, error) {
	var body strings.Builder
	oldStart, newStart := 0, 0
	added, removed, unchanged := 0, 0, 0
	for _, l := range lines {
		switch l.Mode {
		case lineRemoved:
			if oldStart == 0 {
				oldStart = l.Number - removed - unchanged
			}
			removed++
			body.WriteString("-" + l.Content + "\n")
		case lineAdded:
			if newStart == 0 {
				newStart = l.Number - added - unchanged
			}
			added++
			body.WriteString("+" + l.Content + "\n")
		case lineUnchanged:
			unchanged++
			body.WriteString(" " + l.Content + "\n")
		default:
			return "", 0, 0, fmt.Errorf("%w: line mode %d", ErrUnreadableDiff, l.Mode)
		}
	}

	switch {
	case oldStart == 0 && newStart == 0:
		return "", 0, 0, fmt.Errorf("%w: a hunk changes no line", ErrUnreadableDiff)
	case oldStart == 0:
		oldStart = newStart - delta
	case newStart == 0:
		newStart = oldStart + delta
	case newStart-oldStart != delta:
		return "", 0, 0, fmt.Errorf("%w: hunk line numbers do not agree", ErrUnreadableDiff)
	}

	before, after := removed+unchanged, added+unchanged
	// A range of no lines starts at the line before it, as in diff -U0.
	if before == 0 {
		oldStart--
	}
	if after == 0 {
		newStart--
	}
	if oldStart < 0 || newStart < 0 {
		return "", 0, 0, fmt.Errorf("%w: negative line number", ErrUnreadableDiff)
	}
	return fmt.Sprintf("@@ -%d,%d +%d,%d @@\n%s", oldStart, before, newStart, after, body.String()), added, removed, nil
}

// checkPatchPath refuses a path that is empty, absolute, leaves the repository or names the .git folder.
func checkPatchPath(p string) error {
	clean := path.Clean(p)
	switch {
	case p == "" || clean != p:
		return fmt.Errorf("%w: path %q", ErrUnsafePatch, p)
	case path.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, "../"):
		return fmt.Errorf("%w: path %q is outside the repository", ErrUnsafePatch, p)
	case clean == ".git" || strings.HasPrefix(clean, ".git/") || strings.Contains(clean, "/.git/"):
		return fmt.Errorf("%w: path %q is in the .git folder", ErrUnsafePatch, p)
	}
	if chat.SafeText(p) != p || strings.ContainsAny(p, "\n\t") {
		return fmt.Errorf("%w: path %q has control or invisible characters", ErrUnsafePatch, p)
	}
	return nil
}

// decodeAutofixDiff reads the autofix diff response.
func decodeAutofixDiff(data []byte) (autofixDiff, error) {
	var d autofixDiff
	if err := json.Unmarshal(data, &d); err != nil {
		return autofixDiff{}, fmt.Errorf("%w: %w", ErrUnreadableDiff, err)
	}
	return d, nil
}

// applyPatch applies patch to the working tree of the git repository at dir. It refuses when a file that the patch
// changes has uncommitted changes, and it checks the patch with git apply --check before it changes any file.
func applyPatch(ctx context.Context, dir, patch string, paths []string) error {
	root, err := git(ctx, dir, "", "rev-parse", "--show-toplevel")
	if err != nil {
		return err
	}
	root = strings.TrimSpace(root)

	status, err := git(ctx, root, "", append([]string{"status", "--porcelain", "--"}, paths...)...)
	if err != nil {
		return err
	}
	if dirty := strings.TrimSpace(status); dirty != "" {
		return fmt.Errorf("%w in the files that the fix changes; commit or stash them, then run /fix again:\n%s", ErrUncommittedChanges, chat.SafeText(dirty))
	}

	if _, err := git(ctx, root, patch, "apply", "--check", "--unidiff-zero", "-"); err != nil {
		return fmt.Errorf("%w: your files are not the version that the fix was made for (pull the latest changes and try again): %w", ErrPatchDoesNotApply, err)
	}
	if _, err := git(ctx, root, patch, "apply", "--unidiff-zero", "-"); err != nil {
		return fmt.Errorf("%w: %w", ErrPatchDoesNotApply, err)
	}
	return nil
}

// git runs git in dir with stdin and returns its output.
func git(ctx context.Context, dir, stdin string, gitArgs ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", gitArgs...)
	cmd.Dir = dir
	cmd.Stdin = strings.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git %s: %w: %s", gitArgs[0], err, chat.SafeLine(stderr.String()))
	}
	return stdout.String(), nil
}
