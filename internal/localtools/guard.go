package localtools

import (
	"context"
	"fmt"
	"strings"

	"github.com/nullify-platform/cli/internal/permissions"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
)

// guard runs the checks of x.guards on a call that the engine did not deny: the package policy and the PreToolUse
// hooks. A check can refuse the call (stop is true), or make it ask the user by changing d.
func (x *executorImpl) guard(ctx context.Context, call Call, req permissions.Request, d *permissions.Decision,
	p preparedCall) (r Result, stop bool) {
	if req.Tool == permissions.ToolSelfhosted && req.Change {
		forceAsk(d, "")
	}
	if x.guards.Packages != nil {
		if rep, ok := x.checkPackages(ctx, req, p); ok {
			if r, blocked := x.applyPackageReport(rep, d); blocked {
				return r, true
			}
		}
	}

	if x.guards.Hooks != nil {
		h := x.guards.Hooks.PreToolUse(ctx, call.Name, call.Input)
		x.notices = append(x.notices, h.Notices...)
		switch {
		case h.Block:
			return deniedResult("A hook of the user blocked this action: "+h.Reason, "Blocked by a hook"), true
		case h.Ask:
			forceAsk(d, "A hook asks for your approval: "+h.Reason)
		}
	}
	return Result{}, false
}

func (x *executorImpl) applyPackageReport(rep pkgpolicy.Report, d *permissions.Decision) (Result, bool) {
	if rep.NoPolicyNote {
		x.notices = append(x.notices, "No package policy for this organisation, so packages are not checked.")
	}
	switch rep.Outcome() {
	case pkgpolicy.OutcomeBlocked:
		return deniedResult(rep.Denial(), "Blocked by your package policy"), true
	case pkgpolicy.OutcomeUnchecked:
		forceAsk(d, rep.Summary())
	default:
		addReason(d, rep.Summary())
	}
	return Result{}, false
}

func (x *executorImpl) guardEditorChange(ctx context.Context, call Call, req permissions.Request, p preparedCall,
	content string, asker Asker) (Result, bool) {
	if x.guards.Packages == nil || content == string(p.change.after) {
		return Result{}, false
	}
	rep, ok := x.guards.Packages.CheckManifest(ctx, p.change.path, p.change.before, []byte(content))
	if !ok {
		return Result{}, false
	}

	d := permissions.Decision{Behavior: permissions.Allow}
	if r, blocked := x.applyPackageReport(rep, &d); blocked {
		return r, true
	}
	if d.Behavior == permissions.Ask {
		d.Reason = "The package policy could not verify the changes you accepted in the editor. " + d.Reason
		preview := Preview{Kind: p.preview.Kind, Title: "Confirm editor changes", Subject: p.preview.Subject, Label: p.preview.Label}
		_, _, r, approved := x.askUser(ctx, call, req, d, preparedCall{preview: preview}, asker)
		return r, !approved
	}
	return Result{}, false
}

// checkPackages checks the packages of a shell command, which runs in the working folder, or the dependencies of a
// manifest change.
func (x *executorImpl) checkPackages(ctx context.Context, req permissions.Request, p preparedCall) (pkgpolicy.Report, bool) {
	switch {
	case req.Tool == permissions.ToolBash:
		return x.guards.Packages.CheckCommand(ctx, req.Command, x.env.Cwd)
	case p.change != nil:
		return x.guards.Packages.CheckManifest(ctx, p.change.path, p.change.before, p.change.after)
	}
	return pkgpolicy.Report{}, false
}

// forceAsk makes a decision ask the user, with reason first. A decision that allowed the call loses its suggestions,
// because a rule must not skip this check.
func forceAsk(d *permissions.Decision, reason string) {
	if d.Behavior == permissions.Allow {
		d.Behavior, d.Suggestions, d.Reason = permissions.Ask, nil, reason
		return
	}
	addReason(d, reason)
}

// addReason puts text before the reason of a decision. The approval panel shows the reason.
func addReason(d *permissions.Decision, text string) {
	if text == "" {
		return
	}
	d.Reason = strings.TrimSpace(text + " " + d.Reason)
}

// postToolUse runs the PostToolUse hooks. Their output goes to the model after the tool output.
func (x *executorImpl) postToolUse(ctx context.Context, call Call, r *Result) {
	if x.guards.Hooks == nil {
		return
	}
	h := x.guards.Hooks.PostToolUse(ctx, call.Name, call.Input, r.Output)
	x.notices = append(x.notices, h.Notices...)
	if h.Context != "" {
		r.Output = appendNote(r.Output, "[Output of the user's hooks:]\n"+h.Context)
	}
}

// saveCheckpoint saves the content of path before a write. ok is false when the checkpoint could not be saved; the
// write does not happen then.
func (x *executorImpl) saveCheckpoint(path, label string) (id string, r Result, ok bool) {
	if x.guards.Checkpoints == nil {
		return "", Result{}, true
	}
	id, err := x.guards.Checkpoints.Save(path, label)
	if err != nil {
		r = errorResult(fmt.Errorf("local: the file was not changed, because a checkpoint could not be saved: %w", err))
		r.notStarted = true
		return "", r, false
	}
	return id, Result{}, true
}

func (x *executorImpl) discardCheckpoint(id string) {
	if x.guards.Checkpoints != nil && id != "" {
		x.guards.Checkpoints.Discard(id)
	}
}

func (x *executorImpl) wroteCheckpoint(id string, data []byte) {
	if x.guards.Checkpoints != nil && id != "" {
		x.guards.Checkpoints.Written(id, data)
	}
}
