package agentsession

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/oklog/ulid/v2"

	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
)

// DefaultBackend is the agent of a session that names none.
const DefaultBackend = "nullify"

// startTries is how many times Start sends one start. Each has the same
// control id, so the server starts one session.
const startTries = 3

// ErrStart reports a start that misses something or names a repository that
// Nullify does not have.
var ErrStart = errors.New("cannot start the session")

// StartInput is a session to start in the Nullify sandbox.
type StartInput struct {
	Repository  string
	Branch      string
	Prompt      string
	Template    string
	Mode        string
	Backend     string
	Model       string
	Title       string
	BudgetCents int64
	TTLSeconds  int32
}

// Start starts a session in the Nullify sandbox. It sends the start again
// when the network or the server fails, which never starts a second session.
func Start(ctx context.Context, client *api.Client, in StartInput) (*models.EndpointsAgentSession, error) {
	in, err := in.withTemplate()
	if err != nil {
		return nil, err
	}
	if in.Repository == "" {
		return nil, fmt.Errorf("%w: name the repository", ErrStart)
	}
	repository, err := FindRepository(ctx, client, in.Repository)
	if err != nil {
		return nil, err
	}

	request := api.CreateManagerAgentSessionsInput{
		ControlID: ulid.Make().String(), HostKind: agentwire.HostSandbox, Mode: in.Mode, AgentBackend: in.Backend, Prompt: in.Prompt,
		RepositoryID: &repository, Branch: optional(in.Branch), Model: optional(in.Model), Title: optional(in.Title),
		BudgetLimitCents: optional(in.BudgetCents), TtlSeconds: optional(in.TTLSeconds),
		Origin: &models.EndpointsAgentSessionOrigin{Kind: agentwire.OriginCLI},
	}
	for try := 1; ; try++ {
		session, err := client.CreateManagerAgentSessions(ctx, request)
		if err == nil || !Transient(err) || try == startTries {
			return session, err
		}
		if err := sleep(ctx, defaultTiming().retry<<try); err != nil {
			return nil, err
		}
	}
}

func (in StartInput) withTemplate() (StartInput, error) {
	in.Prompt = strings.TrimSpace(in.Prompt)
	if in.Template != "" {
		template, ok := LookupTemplate(in.Template)
		if !ok {
			return in, fmt.Errorf("%w: unknown template %q (available: %s)", ErrStart, in.Template, strings.Join(TemplateNames(), ", "))
		}
		prompt, err := template.BuildPrompt(in.Prompt)
		if err != nil {
			return in, err
		}
		in.Prompt = prompt
		if in.Mode == "" {
			in.Mode = template.Mode
		}
		if in.BudgetCents == 0 {
			in.BudgetCents = template.DefaultBudgetCents
		}
	}
	if in.Prompt == "" {
		return in, fmt.Errorf("%w: say what the agent must do", ErrStart)
	}
	if in.Mode == "" {
		in.Mode = agentwire.ModeCoding
	}
	if in.Backend == "" {
		in.Backend = DefaultBackend
	}
	return in, nil
}

// FindRepository returns the id of the repository with the exact full name. A
// name with no owner finds the only repository with that name.
func FindRepository(ctx context.Context, client *api.Client, fullName string) (string, error) {
	name := fullName[strings.LastIndex(fullName, "/")+1:]
	limit := listPageSize
	in := api.ListAdminRepositoriesInput{Search: &name, Limit: &limit}
	seen := map[string]bool{}
	named := []models.ModelsRepositoryPublic{}

	for {
		page, err := client.ListAdminRepositories(ctx, in)
		if err != nil {
			return "", err
		}
		for _, repository := range page.Repositories {
			if strings.EqualFold(repository.Owner+"/"+repository.Repository, fullName) {
				return repository.ID, nil
			}
			if strings.EqualFold(repository.Repository, fullName) {
				named = append(named, repository)
			}
		}
		if page.NextToken == "" || seen[page.NextToken] {
			break
		}
		seen[page.NextToken] = true
		in.NextToken = &page.NextToken
	}

	switch len(named) {
	case 0:
		return "", fmt.Errorf("%w: Nullify has no repository %q; use its full name, such as owner/name", ErrStart, fullName)
	case 1:
		return named[0].ID, nil
	}
	return "", fmt.Errorf("%w: more than one owner has a repository %q; use its full name, such as %s/%s", ErrStart, fullName, named[0].Owner, named[0].Repository)
}

func optional[T comparable](value T) *T {
	var zero T
	if value == zero {
		return nil
	}
	return &value
}
