package localtools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/nullify-platform/cli/internal/permissions"
	"github.com/nullify-platform/cli/internal/selfhostedtools"
)

const toolSelfhosted = "selfhosted"

// selfhostedPreviewLines is the most lines of a dry run that the approval panel shows.
const selfhostedPreviewLines = 60

// SelfhostedRunner runs the actions of the selfhosted tool. selfhostedtools.Runner implements it.
type SelfhostedRunner interface {
	Read(ctx context.Context, name string, args selfhostedtools.Args) (selfhostedtools.Output, error)
	Plan(ctx context.Context, name string, args selfhostedtools.Args) (selfhostedtools.Plan, error)
	Apply(ctx context.Context, req selfhostedtools.ApplyRequest) (selfhostedtools.Output, error)
}

const selfhostedDescription = `Reads and changes the self-hosted Nullify installation on Kubernetes, with the kubeconfig on the user's computer. It runs the matching 'nullify selfhosted' command with JSON output.

- Read actions run without approval: {reads}.
- {probes} create temporary Pods or Jobs in the cluster, so the user must approve them, and plan mode does not allow them.
- Change actions: {writes}. Each one first runs a dry run, and the user sees it and must approve before anything changes. If the user declines, do not retry; ask the user what they want instead.
- A long change, such as an upgrade, keeps running after the tool returns with running set. Read apply_status with its operation_id for its progress and result; do not start the change again.
- Put the arguments of the action in args. install, kube_context, namespace and release select the installation; leave them out to use the current one.
- Output is JSON with credentials masked, at most {maxOutput}. For logs and events, the most recent output is kept.
- Uninstall, purge, key rotation and forced actions are not available here. Tell the user to run them in their own terminal.`

const selfhostedSchema = `{
  "type": "object",
  "properties": {
    "action": {"type": "string", "description": "The action to run.", "enum": {actions}},
    "args": {"type": "object", "description": {argsHelp}}
  },
  "required": ["action"],
  "additionalProperties": false
}`

func selfhostedSpec() toolSpec {
	reads, writes := selfhostedtools.Names(false), selfhostedtools.Names(true)
	var plainReads, probes []string
	for _, name := range reads {
		if a, _ := selfhostedtools.Lookup(name); a.CreatesObjects {
			probes = append(probes, name)
		} else {
			plainReads = append(plainReads, name)
		}
	}
	names, err := json.Marshal(append(append([]string(nil), reads...), writes...))
	if err != nil {
		panic(err)
	}
	help, err := json.Marshal(selfhostedtools.ArgsHelp(append(append([]string(nil), reads...), writes...)))
	if err != nil {
		panic(err)
	}
	description := strings.NewReplacer(
		"{reads}", strings.Join(plainReads, ", "),
		"{probes}", strings.Join(probes, ", "),
		"{writes}", strings.Join(writes, ", "),
		"{maxOutput}", sizeText(selfhostedtools.MaxOutputBytes),
	).Replace(selfhostedDescription)
	schema := strings.NewReplacer("{actions}", string(names), "{argsHelp}", string(help)).Replace(selfhostedSchema)
	return toolSpec{toolSelfhosted, description, schema}
}

type selfhostedInput struct {
	Action string         `json:"action"`
	Args   map[string]any `json:"args"`
}

type selfhostedTool struct {
	in     selfhostedInput
	action selfhostedtools.Action
}

func (t *selfhostedTool) request(_ *executorImpl, raw json.RawMessage) (permissions.Request, error) {
	if err := decodeInput(raw, []string{"action"}, &t.in); err != nil {
		return permissions.Request{}, err
	}
	a, ok := selfhostedtools.Lookup(t.in.Action)
	if !ok {
		return permissions.Request{}, fmt.Errorf("%w: unknown action %q", ErrInvalidInput, t.in.Action)
	}
	t.action = a
	return permissions.Request{Tool: permissions.ToolSelfhosted, Command: a.Name, Change: a.NeedsApproval()}, nil
}

// prepare returns the read, or runs the dry run of a change for the approval panel. The change runs only with the
// plan of that dry run, so the user approves what runs.
func (t *selfhostedTool) prepare(ctx context.Context, x *executorImpl, _ permissions.Decision) (preparedCall, error) {
	runner := x.env.Selfhosted
	label := "Selfhosted(" + t.action.Name + ")"
	if !t.action.Write {
		preview := Preview{Kind: PreviewShell, Title: "Read the self-hosted installation", Subject: t.action.Name, Label: label}
		if t.action.CreatesObjects {
			preview.Title, preview.Body = "Create temporary objects in the self-hosted cluster", t.action.Description
		}
		return preparedCall{
			preview: preview,
			run: func(ctx context.Context, _ func(string)) Result {
				out, err := runner.Read(ctx, t.action.Name, t.in.Args)
				return selfhostedResult(out, err, "Read "+t.action.Name)
			},
		}, nil
	}

	plan, err := runner.Plan(ctx, t.action.Name, t.in.Args)
	if err != nil {
		return preparedCall{}, err
	}
	return preparedCall{
		preview: Preview{Kind: PreviewShell, Title: "Change the self-hosted installation", Subject: displaySafe(plan.Apply, false),
			Description: t.action.Description, Body: planBody(plan), Label: label},
		run: func(ctx context.Context, _ func(string)) Result {
			out, err := runner.Apply(ctx, selfhostedtools.ApplyRequest{PlanID: plan.ID, Action: plan.Action, Args: plan.Args, Confirm: true, Release: plan.ConfirmRelease})
			return selfhostedResult(out, err, "Ran "+t.action.Name)
		},
	}, nil
}

// planBody returns the summary, the warning and the dry run of plan for the approval panel.
func planBody(plan selfhostedtools.Plan) string {
	body := displaySafe(plan.Summary, false) + "\n\n"
	if plan.Warning != "" {
		body += displaySafe(plan.Warning, true) + "\n\n"
	}
	return body + previewBody(plan.Preview)
}

// previewBody returns the dry run as indented JSON or text, cut to selfhostedPreviewLines lines.
func previewBody(out selfhostedtools.Output) string {
	text := out.Text
	if out.Result != nil {
		var indented strings.Builder
		var v any
		if err := json.Unmarshal(out.Result, &v); err == nil {
			enc := json.NewEncoder(&indented)
			enc.SetIndent("", "  ")
			if enc.Encode(v) == nil {
				text = indented.String()
			}
		}
	}
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	if len(lines) > selfhostedPreviewLines {
		lines = append(lines[:selfhostedPreviewLines], fmt.Sprintf("… %d more lines", len(lines)-selfhostedPreviewLines))
	}
	return strings.Join(lines, "\n")
}

func selfhostedResult(out selfhostedtools.Output, err error, summary string) Result {
	if err != nil {
		return errorResult(fmt.Errorf("local_%s: %w", toolSelfhosted, err))
	}
	data, err := json.Marshal(out)
	if err != nil {
		return errorResult(err)
	}
	return okResult(string(data), summary)
}
