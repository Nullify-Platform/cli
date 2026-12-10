package seccmd

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/apierror"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/findings"
	"github.com/nullify-platform/cli/internal/output"
)

const fixUsage = "/fix <finding id>"

// generatingFixStates are the autofix states of a run that has not made its change yet.
var generatingFixStates = []string{string(models.ModelsAutoFixStateInProgressRequested), string(models.ModelsAutoFixStateInProgressAgent)}

// Fix gets the autofix of a finding. When the fix is ready it returns a proposal that applies the change to the
// working tree. When there is no fix it returns a proposal that requests one, which is paid work. Nothing changes
// until the user approves the proposal.
func (s *Service) Fix(ctx context.Context, line string) (Result, error) {
	id, rest, err := findingID(line, fixUsage)
	if err != nil {
		return Result{}, err
	}
	if rest != "" {
		return Result{}, fmt.Errorf("%w: %s", ErrUsage, fixUsage)
	}

	c, err := s.deps.Client(ctx)
	if err != nil {
		return Result{}, err
	}
	f, err := locate(ctx, c, id)
	if err != nil {
		return Result{}, err
	}
	if f.kind.AutofixFix == nil {
		return Result{Text: fmt.Sprintf("Autofix is not available for %s findings, so there is no fix for %s.", output.Cell(f.Type, 30), f.name())}, nil
	}

	if slices.Contains(generatingFixStates, f.AutoFixState) {
		return Result{Text: fmt.Sprintf("An autofix for %s is running (state %s). Run /fix %s again when it ends.", f.name(), output.Cell(f.AutoFixState, 40), output.Cell(id, 26))}, nil
	}

	if f.kind.AutofixDiff == nil {
		return Result{
			Text:     fmt.Sprintf("Fixes for %s findings arrive as a pull request, not as a local change.", output.Cell(f.Type, 30)),
			Proposal: s.requestFix(c, f),
		}, nil
	}

	data, err := f.kind.AutofixDiff(ctx, c, id, nil)
	var apiErr *apierror.APIError
	if errors.As(err, &apiErr) && apiErr.IsNotFound() {
		return Result{Text: fmt.Sprintf("%s has no fix yet.", f.name()), Proposal: s.requestFix(c, f)}, nil
	}
	if err != nil {
		return Result{}, fmt.Errorf("read the fix of %s: %w", f.name(), err)
	}
	diff, err := decodeAutofixDiff(data)
	if err != nil {
		return Result{}, err
	}
	if len(diff.Diffs) == 0 {
		return Result{Text: fmt.Sprintf("%s has no fix yet.", f.name()), Proposal: s.requestFix(c, f)}, nil
	}

	return s.applyFix(f, diff)
}

// applyFix returns the proposal that applies a ready fix to the working tree.
func (s *Service) applyFix(f located, diff autofixDiff) (Result, error) {
	repo := s.deps.Repo()
	if repo == "" {
		return Result{}, fmt.Errorf("%w: run /fix inside a clone of %s", ErrOtherRepository, output.Cell(f.Repository, 0))
	}
	if name := repo[strings.LastIndex(repo, "/")+1:]; f.Repository != "" && !strings.EqualFold(name, f.Repository) {
		return Result{}, fmt.Errorf("%w: the fix is for %s and this is %s", ErrOtherRepository, output.Cell(f.Repository, 0), output.Cell(repo, 0))
	}

	patch, paths, err := unifiedPatch(diff.Diffs)
	if err != nil {
		return Result{}, err
	}
	if chat.SafeText(patch) != patch {
		return Result{}, fmt.Errorf("%w: it holds control or invisible characters; review it in the Nullify dashboard", ErrUnsafePatch)
	}

	summary := fmt.Sprintf("This applies the fix for %s to %s in your working tree. Nothing is committed.", f.name(), strings.Join(paths, ", "))
	if diff.Explanation != "" {
		summary += "\n" + boundText(chat.SafeText(diff.Explanation), maxSummaryBytes)
	}
	if !diff.Validated {
		summary += "\nThe fix has not been validated by a build or test run."
	}

	dir := s.deps.Dir
	return Result{Proposal: &Proposal{
		Title:   "Apply the fix for " + output.Cell(f.title(), 100),
		Summary: summary,
		Diff:    patch,
		Apply: func(ctx context.Context) (string, error) {
			if err := applyPatch(ctx, dir, patch, paths); err != nil {
				return "", err
			}
			return fmt.Sprintf("Applied the fix for %s to %s. Review the change with git diff, then commit it.", f.name(), strings.Join(paths, ", ")), nil
		},
	}}, nil
}

// requestFix returns the proposal that starts an autofix run on the server.
func (s *Service) requestFix(c *api.Client, f located) *Proposal {
	return &Proposal{
		Title: "Request an autofix for " + output.Cell(f.title(), 100),
		Summary: fmt.Sprintf("This starts an autofix run for %s on the Nullify servers. It is paid work: it uses your organisation's AI budget. "+
			"The run takes some minutes and continues on the server. Run /fix %s again to see the change when it is ready.", f.name(), output.Cell(f.ID, 26)),
		Apply: func(ctx context.Context) (string, error) {
			start, err := findings.StartFix(ctx, c, f.Type, f.ID)
			if err != nil {
				return "", err
			}
			return fmt.Sprintf("Started an autofix for %s (state %s). Run /fix %s again to see the change when it is ready.", f.name(), output.Cell(start.State, 40), output.Cell(f.ID, 26)), nil
		},
	}
}
