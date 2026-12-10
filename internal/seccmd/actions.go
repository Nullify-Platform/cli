package seccmd

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/findings"
	"github.com/nullify-platform/cli/internal/output"
)

const (
	allowlistUsage = "/allowlist <finding id> [--as fixed|accepted-risk|false-positive|other] <reason>"
	ticketUsage    = "/ticket <finding id>"
)

// allowlistKinds maps the --as values of /allowlist to allowlist types.
var allowlistKinds = map[string]models.ModelsAllowlistType{
	"fixed":          models.ModelsAllowlistTypeUserfixed,
	"accepted-risk":  models.ModelsAllowlistTypeUserassumerisk,
	"false-positive": models.ModelsAllowlistTypeUserfalsepositive,
	"other":          models.ModelsAllowlistTypeUserother,
}

// Allowlist returns a proposal that allowlists a finding with a reason. The finding leaves the open queue of the
// organisation when the user approves.
func (s *Service) Allowlist(ctx context.Context, line string) (Result, error) {
	id, rest, err := findingID(line, allowlistUsage)
	if err != nil {
		return Result{}, err
	}

	kind := models.ModelsAllowlistTypeUserother
	if as, ok := strings.CutPrefix(rest, "--as"); ok {
		value, reason, _ := strings.Cut(strings.TrimSpace(strings.TrimPrefix(as, "=")), " ")
		k, known := allowlistKinds[value]
		if !known {
			return Result{}, fmt.Errorf("%w: --as must be fixed, accepted-risk, false-positive or other; %s", ErrUsage, allowlistUsage)
		}
		kind, rest = k, strings.TrimSpace(reason)
	}
	if rest == "" {
		return Result{}, fmt.Errorf("%w: give a reason; %s", ErrUsage, allowlistUsage)
	}

	c, err := s.deps.Client(ctx)
	if err != nil {
		return Result{}, err
	}
	f, err := locate(ctx, c, id)
	if err != nil {
		return Result{}, err
	}
	verb := findingVerb("allowlist")
	if !slices.Contains(verb.TypeValues(), f.Type) {
		return Result{Text: fmt.Sprintf("%s findings cannot be allowlisted.", output.Cell(f.Type, 30))}, nil
	}

	reason := rest
	return Result{Proposal: &Proposal{
		Title: "Allowlist " + output.Cell(f.title(), 100),
		Summary: fmt.Sprintf("This allowlists %s as %s with the reason %q. The finding leaves the open queue for everyone in your organisation. "+
			"You can undo it with nullify findings unallowlist.", f.name(), kind, output.Cell(reason, 300)),
		Apply: func(ctx context.Context) (string, error) {
			if _, err := verb.Run(ctx, c, f.Type, f.ID, findings.Params{Reason: reason, AllowlistType: string(kind)}); err != nil {
				return "", fmt.Errorf("allowlist %s: %w", f.name(), err)
			}
			return fmt.Sprintf("Allowlisted %s as %s.", f.name(), kind), nil
		},
	}}, nil
}

// Ticket returns a proposal that creates a ticket for a finding in the ticketing integration of the organisation.
func (s *Service) Ticket(ctx context.Context, line string) (Result, error) {
	id, rest, err := findingID(line, ticketUsage)
	if err != nil {
		return Result{}, err
	}
	if rest != "" {
		return Result{}, fmt.Errorf("%w: %s", ErrUsage, ticketUsage)
	}

	c, err := s.deps.Client(ctx)
	if err != nil {
		return Result{}, err
	}
	f, err := locate(ctx, c, id)
	if err != nil {
		return Result{}, err
	}
	if f.hasTicket() {
		return Result{Text: fmt.Sprintf("%s already has a ticket: %s", f.name(), ticketLink(f.Ticket))}, nil
	}

	verb := findingVerb("create-ticket")
	return Result{Proposal: &Proposal{
		Title:   "Create a ticket for " + output.Cell(f.title(), 100),
		Summary: fmt.Sprintf("This creates a ticket for %s in your organisation's ticketing integration, such as Jira or Linear. People who watch that project see it.", f.name()),
		Apply: func(ctx context.Context) (string, error) {
			data, err := verb.Run(ctx, c, f.Type, f.ID, findings.Params{})
			if err != nil {
				return "", fmt.Errorf("create a ticket for %s: %w", f.name(), err)
			}
			return ticketCreated(f, data), nil
		},
	}}, nil
}

// findingVerb returns the finding verb with the name. The names are fixed in package findings.
func findingVerb(name string) findings.Verb {
	i := slices.IndexFunc(findings.Verbs, func(v findings.Verb) bool { return v.Name == name })
	return findings.Verbs[i]
}

// ticketCreated is the message after a ticket was created. Most types answer with the ticket.
func ticketCreated(f located, data json.RawMessage) string {
	var out struct {
		Ticket json.RawMessage `json:"ticket"`
	}
	if json.Unmarshal(data, &out) == nil && len(out.Ticket) > 0 {
		return fmt.Sprintf("Created a ticket for %s: %s", f.name(), ticketLink(out.Ticket))
	}
	return fmt.Sprintf("Created a ticket for %s.", f.name())
}

// ticketLink returns the provider and the URL of a ticket, for example "Jira https://acme.atlassian.net/browse/SEC-1".
func ticketLink(raw json.RawMessage) string {
	var head struct {
		ProviderID string `json:"providerId"`
	}
	var t map[string]json.RawMessage
	if json.Unmarshal(raw, &head) != nil || json.Unmarshal(raw, &t) != nil {
		return "a ticket that could not be read"
	}

	provider := head.ProviderID
	for key, v := range t {
		var link struct {
			URL string `json:"url"`
		}
		if key != "providerId" && json.Unmarshal(v, &link) == nil && link.URL != "" {
			return strings.TrimSpace(output.Cell(provider, 30) + " " + output.Cell(link.URL, 200))
		}
	}
	if provider == "" {
		return "a ticket with no link"
	}
	return output.Cell(provider, 30) + " ticket with no link"
}
