package gitfirewall

import (
	"bytes"
	"context"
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

	requireDeps := p.Dependencies.Blocking() || p.Packages.Blocking() || p.Integrity.Blocking()
	requireStaged := requireDeps || p.Secrets.Blocking() || p.CodeVulns.Blocking() || p.Automation.Blocking()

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
				b.add(Finding{"automation", "Staged change modifies automation or security controls: " + c.Path}, false)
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

	run := func(check Check, required bool, message string) {
		if b.hasHardBlock || len(changes) == 0 {
			return
		}
		if check == nil || ctx.Err() != nil {
			b.add(Finding{"incomplete", message}, required)
			return
		}
		found, err := check(ctx, changes)
		for _, f := range found {
			b.add(f, required)
		}
		if err != nil || ctx.Err() != nil {
			b.add(Finding{"incomplete", message}, required)
		}
	}

	if deps {
		run(dependencies, requireDeps, "Dependency or package checks did not complete.")
	}
	if p.CodeVulns.Enabled() {
		run(CodeVulnCheck(p), p.CodeVulns.Blocking(), "Static security checks did not complete.")
	}
	if p.Secrets.Enabled() {
		run(secrets, p.Secrets.Blocking(), "Secret detection or triage did not complete.")
	}
	return b.finish()
}

// EvaluateCommitMessage inspects a commit message buffer against the workspace policy.
func (p Policy) EvaluateCommitMessage(ctx context.Context, message []byte, secrets Check) Decision {
	b := newDecisionBuilder(p, false)
	if !p.Secrets.Enabled() || len(bytes.TrimSpace(message)) == 0 {
		return b.finish()
	}
	changes := []Change{{Commit: "STAGED", Path: "COMMIT_EDITMSG", NewOID: "staged", After: message}}
	if secrets == nil || ctx.Err() != nil {
		b.add(Finding{"incomplete", "Secret detection or triage did not complete."}, p.Secrets.Blocking())
		return b.finish()
	}
	found, err := secrets(ctx, changes)
	for _, f := range found {
		b.add(f, p.Secrets.Blocking())
	}
	if err != nil || ctx.Err() != nil {
		b.add(Finding{"incomplete", "Secret detection or triage did not complete."}, p.Secrets.Blocking())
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
		if len(out) > maxChanges {
			return nil, errLimit
		}
		data = rest
	}
	return out, nil
}
