package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/agenthook"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/nullify-platform/cli/internal/scanfile"
	"github.com/spf13/cobra"
)

func newStopHookCmd() *cobra.Command {
	var hook string
	cmd := &cobra.Command{
		Use:   "stop",
		Short: "Check the changed files when a coding agent ends its turn",
		Long: `Reads the hook call that a coding agent makes at the end of its turn, and checks the changes in the git
working tree: secrets on added lines, and the packages that a changed manifest adds. It finds what a shell command
wrote, which the check after each file write does not see. A problem goes back to the agent, which then repairs it.
The agent hears about each problem once in a session, so the check cannot hold a session open.

The secret scan runs on this computer. The package check asks your organisation's package policy. No AI runs, so the
check uses no credits. A check that cannot run shows a warning and lets the agent stop.`,
		Example: `  nullify hooks stop --hook claude-code < hook-input.json`,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			agent := agenthook.Agent(hook)
			if !agent.Known() {
				return usageError("--hook takes %s", agenthook.Names())
			}
			home, err := os.UserHomeDir()
			if err != nil {
				return writeHookReply(cmd, agent.Notice(stopNotice(err)), nil)
			}
			return runStopHook(cmd.Context(), cmd, agent, filepath.Join(home, ".nullify", "hook-sessions"))
		},
	}
	cmd.Flags().StringVar(&hook, "hook", "", "Read a hook call on stdin and answer in its contract: "+agenthook.Names())
	return cmd
}

// stopPackageLimit bounds the package check at the end of a turn, because the user waits for it.
const stopPackageLimit = 8 * time.Second

// stopSettingsLimit bounds the read of the policy settings, which decide what a refusal does.
const stopSettingsLimit = 3 * time.Second

// stopPackagePause is how long the later turns skip a manifest whose check was too slow.
const stopPackagePause = time.Minute

func stopNotice(err error) string {
	return "Nullify could not check the changes of this turn: " + chat.SafeLine(strings.ReplaceAll(err.Error(), "\n", "; "))
}

// runStopHook answers an end of turn call. It keeps the agent working only for a problem that the agent has not heard
// about in this session. Without a stored session, it does so only for an agent that says that it already continued, so
// that the check cannot repeat without end.
func runStopHook(ctx context.Context, cmd *cobra.Command, agent agenthook.Agent, sessions string) error {
	ctx, cancel := context.WithTimeout(ctx, hookDeadline)
	defer cancel()
	cmd.SilenceErrors, cmd.SilenceUsage = true, true

	call, err := readHookCall(ctx, cmd, agent)
	if err != nil {
		return writeHookReply(cmd, agent.Notice(stopNotice(err)), nil)
	}
	dir := call.Cwd
	if dir == "" {
		dir = "."
	}
	scan, err := scanfile.ScanChanges(ctx, dir)
	if errors.Is(err, scanfile.ErrNotRepository) {
		return writeHookReply(cmd, agent.Notice(""), nil)
	}
	if err != nil {
		return writeHookReply(cmd, agent.Notice(stopNotice(err)), nil)
	}

	session, sessionErr := agenthook.OpenSession(sessions, agent, call)
	turn := turnCheck{root: scan.Root, session: session}
	turn.secrets(scan.Findings)
	turn.unread(scan.Unread())
	turn.packages(ctx, cmd, scan.Paths)
	if err := ctx.Err(); err != nil {
		turn.notices = append(turn.notices, stopNotice(err))
	}
	if sessionErr == nil {
		sessionErr = session.Save(time.Now())
	}
	if sessionErr != nil {
		turn.notices = append(turn.notices, "Nullify could not store what it reported in this session: "+chat.SafeLine(sessionErr.Error()))
	}

	notice := strings.Join(turn.notices, " ")
	remembered := session.Stored() && sessionErr == nil
	if len(turn.problems) == 0 || !remembered && (call.StopActive || !call.StopReported) {
		return writeHookReply(cmd, agent.Notice(strings.TrimSpace(strings.Join(turn.problems, "\n")+" "+notice)), nil)
	}
	text := "Nullify checked the changes in the working tree before you finish and found problems.\n" + strings.Join(turn.problems, "\n") +
		"\nRepair only the changes that you made. If the user made a change, do not edit it: tell the user."
	return writeHookReply(cmd, agent.Continue(strings.TrimSpace(text+" "+notice)), nil)
}

// turnCheck collects the problems of a turn that the agent has not heard about, and the notices for the user.
type turnCheck struct {
	root     string
	session  *agenthook.Session
	problems []string
	notices  []string
}

// secrets adds the new secrets. The key of a secret has the hash of its value and not its line, so that an edit above it
// does not report it again and another secret in its place does.
func (t *turnCheck) secrets(found []scanfile.NormalizedFinding) {
	seen := map[string]int{}
	byFile := map[string][]scanfile.NormalizedFinding{}
	var files []string
	for _, f := range found {
		id := agenthook.Key(f.File, scanfile.RuleName(f), t.session.Private(f.ValueHash[:]))
		seen[id]++
		if !t.session.Report(agenthook.Key("secret", t.root, id, strconv.Itoa(seen[id]))) {
			continue
		}
		if byFile[f.File] == nil {
			files = append(files, f.File)
		}
		byFile[f.File] = append(byFile[f.File], f)
	}
	for _, file := range files {
		t.problems = append(t.problems, strings.TrimSpace(secretsHookMessage(file, byFile[file])))
	}
}

// unread tells the user once about each file that the secret scan could not read, a few files for each turn.
func (t *turnCheck) unread(skipped []string) {
	const shown = 5
	var names []string
	for _, entry := range skipped {
		if len(names) == shown {
			break
		}
		if t.session.Report(agenthook.Key("unread", t.root, entry)) {
			names = append(names, chat.SafeLine(entry))
		}
	}
	if len(names) == 0 {
		return
	}
	t.notices = append(t.notices, "Nullify did not scan these changed files for secrets: "+strings.Join(names, "; ")+".")
}

// changedManifest is a manifest whose content is new to the session.
type changedManifest struct {
	rel, path, digest string
	after             []byte
	late              time.Time
}

// newManifests returns the manifests in paths that the session has not checked yet, first the ones that were never too
// slow to check.
func (t *turnCheck) newManifests(paths []string) []changedManifest {
	var out []changedManifest
	for _, rel := range paths {
		if !pkgpolicy.IsManifest(rel) && !pkgpolicy.IsPackageConfig(rel) {
			continue
		}
		path := filepath.Join(t.root, filepath.FromSlash(rel))
		after, err := os.ReadFile(path)
		if err != nil {
			t.notices = append(t.notices, fmt.Sprintf("Nullify could not read %s: %s.", hookFileName(rel), chat.SafeLine(err.Error())))
			continue
		}
		digest := t.session.Private(after)
		if t.session.Checked[path] != digest {
			out = append(out, changedManifest{rel: rel, path: path, digest: digest, after: after, late: t.session.Late[agenthook.Key(path, digest)]})
		}
	}
	slices.SortStableFunc(out, func(a, b changedManifest) int { return a.late.Compare(b.late) })
	return out
}

// packages checks each changed manifest whose content is new to the session against the package policy.
func (t *turnCheck) packages(ctx context.Context, cmd *cobra.Command, paths []string) {
	limited, cancel := context.WithTimeout(ctx, stopPackageLimit)
	defer cancel()
	var checker *pkgpolicy.Checker
	var late []string
	unavailable := managedUnavailable(managedSettings)
	for _, m := range t.newManifests(paths) {
		var rep pkgpolicy.Report
		found, slow := false, limited.Err() != nil || time.Since(m.late) < stopPackagePause
		if !slow {
			if checker == nil {
				checker = newPackageChecker(limited, cmd.ErrOrStderr(), hookAuthLimit)
			}
			rep, found = checker.CheckManifest(limited, m.rel, committedFile(limited, m.path), m.after)
			if slow = limited.Err() != nil; slow {
				t.session.Late[agenthook.Key(m.path, m.digest)] = time.Now()
			}
		}
		firstLate := slow && t.session.Report(agenthook.Key("late", m.path, m.digest))
		// A refusal that arrived before the limit still counts.
		if slow && rep.Ruling() != pkgpolicy.RulingDeny {
			if firstLate {
				late = append(late, hookFileName(m.rel))
			}
			continue
		}
		if !slices.ContainsFunc(rep.Verdicts, func(v pkgpolicy.Verdict) bool { return v.Status == pkgpolicy.StatusUnchecked }) {
			t.session.Checked[m.path] = m.digest
		}
		if found {
			t.reportPackages(ctx, m, rep, unavailable)
		}
	}
	if len(late) == 0 {
		return
	}
	text := "Nullify could not check the packages of these files in time: " + strings.Join(late, ", ") + "."
	if unavailable == pkgpolicy.UnavailableDeny {
		t.problems = append(t.problems, text+" Your organisation does not allow packages that were not checked.")
		return
	}
	t.notices = append(t.notices, text)
}

// reportPackages adds what the policy says about a manifest to the answer of the turn.
func (t *turnCheck) reportPackages(ctx context.Context, m changedManifest, rep pkgpolicy.Report, unavailable pkgpolicy.Unavailable) {
	rep.DenyUnchecked = unavailable == pkgpolicy.UnavailableDeny
	var settings pkgpolicy.PolicySettings
	if rep.Outcome() != pkgpolicy.OutcomeAllowed {
		ctx, cancel := context.WithTimeout(ctx, stopSettingsLimit)
		defer cancel()
		settings, _ = resolvePackagePolicySettings(ctx)
	}
	gate, text := hookGateForReport(rep, unavailable, settings)
	switch {
	case gate == pkgpolicy.GateDeny && t.session.Report(agenthook.Key("package", m.path, text)):
		t.problems = append(t.problems, hookFileName(m.rel)+": "+text)
	case (gate == pkgpolicy.GateWarn || gate == pkgpolicy.GateAsk) && t.session.Report(agenthook.Key("notice", m.path, m.digest, text)):
		t.notices = append(t.notices, hookFileName(m.rel)+": "+text)
	}
}
