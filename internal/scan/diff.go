// Package scan orchestrates the CLI's "what changed between these
// two commits" logic. It wraps git ops, manifest parsing, and the
// set-difference that produces the (added, bumped, removed) lists
// deps-analyze consumes.
package scan

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"path"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/lib"
	"github.com/nullify-platform/cli/internal/scan/manifest"
)

// ChangeKind distinguishes the three ways a dependency can change
// between base and head.
type ChangeKind string

const (
	KindAdded   ChangeKind = "added"
	KindBumped  ChangeKind = "bumped"
	KindRemoved ChangeKind = "removed"
)

func (k ChangeKind) String() string { return string(k) }

// ChangedDep is one dependency whose (ecosystem, name, version) tuple
// changed between base and head. Kind distinguishes the three change
// modes so the workflow can prioritise "new version + bumped version"
// for analyze calls while skipping removals (removed deps don't have a
// new version to analyse).
type ChangedDep struct {
	Ecosystem       manifest.Ecosystem
	Name            string
	Version         string
	PreviousVersion string     // Empty for KindAdded.
	Kind            ChangeKind // KindAdded | KindBumped | KindRemoved
	File            string     // Lockfile path change was detected in
}

// Diff compares the merge base of two commits with the head commit by reading their lockfiles via `git show` and
// diffing the parsed manifest entries. The merge base keeps changes that reached the base branch after the head
// branched off out of the diff. A manifest is read only when no lockfile in its directory changed.
func Diff(ctx context.Context, repoPath, baseRef, headRef string, parsers []manifest.Parser) ([]ChangedDep, error) {
	mergeBase, err := findMergeBase(ctx, repoPath, baseRef, headRef)
	if err != nil {
		return nil, err
	}
	changedPaths, err := listChangedFiles(ctx, repoPath, mergeBase, headRef)
	if err != nil {
		return nil, err
	}
	lockfilePaths := dropCoveredManifests(filterLockfiles(changedPaths, parsers))
	if len(lockfilePaths) == 0 {
		return nil, nil
	}

	baseEntries, err := parseAtRef(ctx, repoPath, mergeBase, lockfilePaths, parsers)
	if err != nil {
		return nil, fmt.Errorf("parse base lockfiles: %w", err)
	}
	headEntries, err := parseAtRef(ctx, repoPath, headRef, lockfilePaths, parsers)
	if err != nil {
		return nil, fmt.Errorf("parse head lockfiles: %w", err)
	}

	return diffEntries(baseEntries, headEntries), nil
}

// findMergeBase returns the best common ancestor of base and head.
func findMergeBase(ctx context.Context, repoPath, base, head string) (string, error) {
	if err := lib.ValidateGitRef(base); err != nil {
		return "", err
	}
	if err := lib.ValidateGitRef(head); err != nil {
		return "", err
	}

	cmd := exec.CommandContext(ctx, "git", "merge-base", "--end-of-options", base, head)
	cmd.Dir = repoPath
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git merge-base %s %s: %w", base, head, err)
	}
	return strings.TrimSpace(string(out)), nil
}

// dropCoveredManifests removes each manifest whose directory also has a changed lockfile, because the lockfile
// names the installed versions.
func dropCoveredManifests(paths []string) []string {
	lockDirs := map[string]bool{}
	for _, p := range paths {
		if !manifest.IsManifest(p) {
			lockDirs[path.Dir(p)] = true
		}
	}
	return slices.DeleteFunc(slices.Clone(paths), func(p string) bool {
		return manifest.IsManifest(p) && lockDirs[path.Dir(p)]
	})
}

// listChangedFiles lists the paths that differ between the base and head commits. Git reads the commits from
// standard input, so no revision becomes a command argument. Missing lockfiles (e.g., deleted at head) are still
// returned — the parser just produces zero entries for that rev.
func listChangedFiles(ctx context.Context, repoPath, base, head string) ([]string, error) {
	baseID, err := resolveCommitID(ctx, repoPath, base)
	if err != nil {
		return nil, err
	}
	headID, err := resolveCommitID(ctx, repoPath, head)
	if err != nil {
		return nil, err
	}

	renames, err := renameOption(ctx, repoPath)
	if err != nil {
		return nil, err
	}

	// Each command has only literal arguments.
	var cmd *exec.Cmd
	switch renames {
	case "-C":
		cmd = exec.CommandContext(ctx, "git", "diff-tree", "--stdin", "--no-commit-id", "--name-only", "-r", "-C")
	case "-M":
		cmd = exec.CommandContext(ctx, "git", "diff-tree", "--stdin", "--no-commit-id", "--name-only", "-r", "-M")
	default:
		cmd = exec.CommandContext(ctx, "git", "diff-tree", "--stdin", "--no-commit-id", "--name-only", "-r", "--no-renames")
	}
	cmd.Dir = repoPath
	// diff-tree compares the first commit on the line with the second as its parent.
	cmd.Stdin = strings.NewReader(headID + " " + baseID + "\n")
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git diff-tree: %w", err)
	}
	var paths []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		paths = append(paths, line)
	}
	return paths, nil
}

// resolveCommitID returns the object ID of the commit that ref names.
func resolveCommitID(ctx context.Context, repoPath, ref string) (string, error) {
	if err := lib.ValidateGitRef(ref); err != nil {
		return "", err
	}

	cmd := exec.CommandContext(ctx, "git", "cat-file", "--batch-check=%(objectname)")
	cmd.Dir = repoPath
	cmd.Stdin = strings.NewReader(ref + "^{commit}\n")
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git cat-file: %w", err)
	}
	// cat-file exits successfully for an unknown revision, so only a single object ID is accepted.
	id := strings.TrimSpace(string(out))
	if _, err := hex.DecodeString(id); err != nil || id == "" {
		return "", fmt.Errorf("revision %q does not name a commit", ref)
	}
	return id, nil
}

// renameOption returns the diff-tree option that matches the diff.renames setting. diff-tree does not read that
// setting itself. An unset setting detects renames, as git diff does. A value that Git cannot read as a boolean is an
// error, as it is for git diff.
func renameOption(ctx context.Context, repoPath string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", "config", "--null", "--get-regexp", `^diff\.renames$`)
	cmd.Dir = repoPath
	out, err := cmd.Output()
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
		return "-M", nil
	}
	if err != nil {
		return "", fmt.Errorf("git config diff.renames: %w", err)
	}

	// Each record is the key, a newline and the value. A setting written without a value has only the key and means
	// true. The last record wins.
	records := strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
	_, value, hasValue := strings.Cut(records[len(records)-1], "\n")
	if !hasValue {
		return "-M", nil
	}
	switch strings.ToLower(value) {
	case "copies", "copy":
		return "-C", nil
	}

	// Git converts every other value, so that numbers with a unit suffix such as 1k mean what they mean to git diff.
	// Git reads only the winning value, from standard input, because it cannot convert an earlier copies value.
	escaped := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(value)
	cmd = exec.CommandContext(ctx, "git", "config", "--file", "-", "--type=bool", "--get", "diff.renames")
	cmd.Dir = repoPath
	cmd.Stdin = strings.NewReader("[diff]\nrenames = \"" + escaped + "\"\n")
	out, err = cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git config --type=bool diff.renames: %w", err)
	}
	if strings.TrimSpace(string(out)) == "true" {
		return "-M", nil
	}
	return "--no-renames", nil
}

func filterLockfiles(paths []string, parsers []manifest.Parser) []string {
	out := []string{}
	for _, p := range paths {
		for _, parser := range parsers {
			if parser.Matches(p) {
				out = append(out, p)
				break
			}
		}
	}
	return out
}

// parseAtRef does `git show <ref>:<path>` for each lockfile + feeds
// the bytes to the matching parser. Missing-at-this-ref is NOT an error
// — the file may have been added (not in base) or deleted (not in
// head); both are normal.
func parseAtRef(
	ctx context.Context,
	repoPath, ref string,
	paths []string,
	parsers []manifest.Parser,
) (map[entryKey]manifest.Entry, error) {
	if err := lib.ValidateGitRef(ref); err != nil {
		return nil, err
	}

	files := make([]manifest.File, 0, len(paths))
	for _, p := range paths {
		data, err := gitShow(ctx, repoPath, ref, p)
		if err != nil {
			continue
		}
		files = append(files, manifest.File{Path: p, Data: data})
	}
	res := manifest.ParseAll(parsers, files)
	out := map[entryKey]manifest.Entry{}
	for _, e := range res.Entries {
		out[entryKey{Ecosystem: e.Ecosystem, Name: e.Name}] = e
	}
	return out, nil
}

type entryKey struct {
	Ecosystem manifest.Ecosystem
	Name      string
}

// gitShow captures `git show <ref>:<path>`. Returns an error that
// callers treat as "file absent at this ref."
func gitShow(ctx context.Context, repoPath, ref, path string) ([]byte, error) {
	if err := lib.ValidateGitRef(ref); err != nil {
		return nil, err
	}

	var stdout bytes.Buffer
	cmd := exec.CommandContext(ctx, "git", "show", ref+":"+path, "--")
	cmd.Dir = repoPath
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	return stdout.Bytes(), nil
}

// diffEntries produces the (added, bumped, removed) set from the
// base→head entry maps. Keyed by (ecosystem, name) — so a package
// renamed mid-flight appears as one removed + one added entry, which
// is the right shape for analysis.
func diffEntries(base, head map[entryKey]manifest.Entry) []ChangedDep {
	out := []ChangedDep{}
	for k, headEntry := range head {
		baseEntry, existsInBase := base[k]
		switch {
		case !existsInBase:
			out = append(out, ChangedDep{
				Ecosystem: headEntry.Ecosystem,
				Name:      headEntry.Name,
				Version:   headEntry.Version,
				Kind:      KindAdded,
				File:      headEntry.File,
			})
		case baseEntry.Version != headEntry.Version:
			out = append(out, ChangedDep{
				Ecosystem:       headEntry.Ecosystem,
				Name:            headEntry.Name,
				Version:         headEntry.Version,
				PreviousVersion: baseEntry.Version,
				Kind:            KindBumped,
				File:            headEntry.File,
			})
		}
	}
	for k, baseEntry := range base {
		if _, stillInHead := head[k]; !stillInHead {
			out = append(out, ChangedDep{
				Ecosystem:       baseEntry.Ecosystem,
				Name:            baseEntry.Name,
				PreviousVersion: baseEntry.Version,
				Kind:            KindRemoved,
				File:            baseEntry.File,
			})
		}
	}
	return out
}
