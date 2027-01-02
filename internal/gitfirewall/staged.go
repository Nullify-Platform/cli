package gitfirewall

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/gitsafe"
)

// EvaluateStaged inspects staged index changes against the workspace policy for pre-commit checks.
func (p Policy) EvaluateStaged(ctx context.Context, dir string, secrets, dependencies Check) Decision {
	b := newDecisionBuilder(p, false)
	deps := p.Dependencies.Enabled() || p.Packages.Enabled() || p.Integrity.Enabled()
	if !deps && !p.Secrets.Enabled() && !p.CodeVulns.Enabled() && !p.Automation.Enabled() {
		return b.finish()
	}

	requireDeps := strictestBlockingMode(p.Dependencies, p.Packages, p.Integrity)
	requireStaged := strictestBlockingMode(p.Dependencies, p.Packages, p.Integrity, p.Secrets, p.CodeVulns, p.Automation)

	opts, err := gitsafe.OptionsWithGit(ctx, dir, gitExecutable(ctx))
	if err != nil {
		b.add(Finding{"incomplete", "Cannot safely inspect this Git repository."}, requireStaged)
		return b.finish()
	}
	r := repository{dir: dir, opts: opts}
	changes, err := r.stagedChanges(ctx)
	if err != nil {
		b.add(Finding{"incomplete", err.Error()}, requireStaged)
		return b.finish()
	}
	if len(changes) == 0 {
		return b.finish()
	}

	if p.Automation.Enabled() {
		for _, c := range changes {
			if sensitive(c.Path) {
				b.add(Finding{"automation", "Staged change modifies automation or security controls: " + c.Path}, Off)
			}
		}
	}

	needBlobs := deps || p.Secrets.Enabled() || p.CodeVulns.Enabled()
	if needBlobs && !b.hasHardBlock {
		if err := r.loadBlobs(ctx, changes); err != nil {
			b.add(Finding{"incomplete", err.Error()}, requireStaged)
			return b.finish()
		}
	}

	run := func(check Check, fallback Mode, message string) {
		if b.hasHardBlock || len(changes) == 0 {
			return
		}
		if check == nil || ctx.Err() != nil {
			b.add(Finding{"incomplete", message}, fallback)
			return
		}
		found, err := check(ctx, changes)
		for _, f := range found {
			b.add(f, fallback)
		}
		if err != nil || ctx.Err() != nil {
			b.add(Finding{"incomplete", message}, fallback)
		}
	}

	if deps {
		run(dependencies, requireDeps, "Dependency or package checks did not complete.")
	}
	if p.CodeVulns.Enabled() {
		run(CodeVulnCheck(p), strictestBlockingMode(p.CodeVulns), "Static security checks did not complete.")
	}
	if p.Secrets.Enabled() {
		run(secrets, strictestBlockingMode(p.Secrets), "Secret detection or triage did not complete.")
	}
	return b.finish()
}

// EvaluateCommitMessage inspects a commit message buffer against the workspace policy.
func (p Policy) EvaluateCommitMessage(ctx context.Context, message []byte, secrets Check) Decision {
	b := newDecisionBuilder(p, false)
	if !p.Secrets.Enabled() || len(bytes.TrimSpace(message)) == 0 {
		return b.finish()
	}
	secretsFallback := strictestBlockingMode(p.Secrets)
	changes := []Change{{Commit: "STAGED", Path: "COMMIT_EDITMSG", NewOID: "staged", After: message}}
	if secrets == nil || ctx.Err() != nil {
		b.add(Finding{"incomplete", "Secret detection or triage did not complete."}, secretsFallback)
		return b.finish()
	}
	found, err := secrets(ctx, changes)
	for _, f := range found {
		b.add(f, secretsFallback)
	}
	if err != nil || ctx.Err() != nil {
		b.add(Finding{"incomplete", "Secret detection or triage did not complete."}, secretsFallback)
	}
	return b.finish()
}

func (r repository) stagedChanges(ctx context.Context) ([]Change, error) {
	base := "HEAD"
	if _, err := r.git(ctx, "", 128, "rev-parse", "--verify", "--quiet", "HEAD"); err != nil {
		emptyTree, treeErr := r.git(ctx, "", 128, "hash-object", "-t", "tree", "/dev/null")
		if treeErr != nil {
			return nil, errHistory
		}
		base = strings.TrimSpace(string(emptyTree))
		if !objectID.MatchString(base) {
			return nil, errHistory
		}
	}

	changes, err := r.indexChanges(ctx, base)
	if err != nil {
		return nil, err
	}
	for _, parent := range r.mergeParents(ctx) {
		if len(changes) == 0 {
			break
		}
		changes = r.withoutMerged(ctx, changes, parent)
	}
	if len(changes) > maxChanges {
		return nil, errLimit
	}
	return changes, nil
}

// withoutMerged leaves out the files that come unchanged from a commit that a merge brings in. They are not part of the
// merge commit, and the push check reads the commit that has them. It keeps every file when the push check could not read
// all the commits of the merge, or when the comparison fails.
func (r repository) withoutMerged(ctx context.Context, changes []Change, parent string) []Change {
	if !r.pushable(ctx, parent) {
		return changes
	}
	differs, err := r.indexChanges(ctx, parent)
	if err != nil {
		return changes
	}
	paths := make(map[string]bool, len(differs))
	for _, c := range differs {
		paths[c.Path] = true
	}
	return slices.DeleteFunc(changes, func(c Change) bool { return !paths[c.Path] })
}

// pushable reports whether a push of the merge to the default remote has few enough commits for the push check to read.
func (r repository) pushable(ctx context.Context, parent string) bool {
	git := localGit{dir: r.dir}
	cfg, err := git.settings(ctx)
	if err != nil {
		return false
	}
	remote, err := git.defaultRemote(ctx, cfg.values)
	if err != nil {
		return false
	}
	commits, err := r.outgoing(ctx, []string{"HEAD", parent}, nil, "--not", "--remotes="+remote)
	return err == nil && len(commits) < maxCommits
}

// mergeParents lists the commits that a merge in progress brings in. Git writes MERGE_HEAD only when the merge stops, so
// in the hook of a merge that has no conflict the commits are in the names of the GITHEAD variables.
func (r repository) mergeParents(ctx context.Context) []string {
	var parents []string
	if data, err := r.git(ctx, "", maxMetadata, "rev-parse", "--git-path", "MERGE_HEAD"); err == nil {
		file := strings.TrimRight(string(data), "\r\n")
		if !filepath.IsAbs(file) {
			file = filepath.Join(r.dir, file)
		}
		heads, _ := os.ReadFile(file)
		parents = strings.Fields(string(heads))
	}
	for _, v := range os.Environ() {
		name, _, _ := strings.Cut(v, "=")
		if oid, ok := strings.CutPrefix(name, "GITHEAD_"); ok {
			parents = append(parents, oid)
		}
	}
	slices.Sort(parents)
	return slices.DeleteFunc(slices.Compact(parents), func(oid string) bool { return !objectID.MatchString(oid) })
}

// indexChanges lists the staged files that differ from a tree.
func (r repository) indexChanges(ctx context.Context, base string) ([]Change, error) {
	args := []string{
		"diff-index", "--cached", "--no-abbrev", "--no-renames", "--no-ext-diff",
		"--no-textconv", "--ignore-submodules=none", "--raw", "-r", "-z", base, "--",
	}
	data, err := r.git(ctx, "", maxMetadata, args...)
	if err != nil {
		return nil, err
	}
	var out []Change
	for len(data) > 0 {
		header, rest, ok := bytes.Cut(data, []byte{0})
		file, rest, found := bytes.Cut(rest, []byte{0})
		fields := strings.Fields(string(header))
		if !ok || !found || len(file) == 0 || len(fields) != 5 || !objectID.MatchString(fields[2]) || !objectID.MatchString(fields[3]) {
			return nil, errHistory
		}
		c := Change{Commit: "STAGED", Path: string(file), OldOID: fields[2], NewOID: fields[3]}
		if strings.Trim(c.OldOID, "0") == "" {
			c.OldOID = ""
		}
		if strings.Trim(c.NewOID, "0") == "" {
			c.NewOID = ""
		}
		out = append(out, c)
		data = rest
	}
	return out, nil
}
