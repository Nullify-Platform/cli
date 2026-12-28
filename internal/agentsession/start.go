package agentsession

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/oklog/ulid/v2"

	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/apierror"
)

// SandboxSizes lists the valid values of StartInput.Size.
var SandboxSizes = []string{"small", "medium", "large", "xlarge"}

// DefaultBackend is the agent of a session that names none.
const DefaultBackend = "nullify"

// startTries is how many times Start tries to reach the server.
const startTries = 3

// ErrStart reports a start that misses something or names a repository that
// Nullify does not have.
var ErrStart = errors.New("cannot start the session")

// ErrStartKeyReused reports a control id that the server knows from a start
// with other input.
var ErrStartKeyReused = errors.New("the server has another start with the same id, so it did not start this session; check 'nullify agent list', then start it again")

// ErrMayRun reports a start whose answer was lost. The server can have acted
// on it, so the CLI does not send it again.
var ErrMayRun = errors.New("the answer to the start was lost, so the session may be running; check 'nullify agent list' before you start it again")

// codeStartKeyReused is the code of a start whose control id belongs to a
// start with other input.
const codeStartKeyReused = "start_key_reused"

// codeInternal is the code of a failure of the server.
const codeInternal = "internal"

// StartInput is a session to start in the Nullify sandbox or on a linked host.
type StartInput struct {
	HostID             string
	Cwd                string
	Repository         string
	Branch             string
	Prompt             string
	Template           string
	Mode               string
	Backend            string
	Model              string
	Title              string
	TokenSource        string
	Size               string
	ChromeProfile      string
	BudgetMicrocredits int64
	TTLSeconds         int32
}

// Start starts a session in the Nullify sandbox or on a linked host. It tries
// again only when it did not reach the server, so it never starts a second session.
func Start(ctx context.Context, client *api.Client, in StartInput) (*models.EndpointsAgentSession, error) {
	in, err := in.withTemplate()
	if err != nil {
		return nil, err
	}
	in.HostID = strings.TrimSpace(in.HostID)
	in.Cwd = strings.TrimSpace(in.Cwd)
	in.TokenSource = strings.TrimSpace(in.TokenSource)
	in.Size = strings.TrimSpace(in.Size)
	in.ChromeProfile = strings.TrimSpace(in.ChromeProfile)

	if in.TokenSource != "" && !slices.Contains(agentwire.TokenSources, in.TokenSource) {
		return nil, fmt.Errorf("%w: invalid token source %q: choose %s", ErrStart, in.TokenSource, strings.Join(agentwire.TokenSources, " or "))
	}
	if in.Size != "" && !slices.Contains(SandboxSizes, in.Size) {
		return nil, fmt.Errorf("%w: invalid size %q: choose %s", ErrStart, in.Size, strings.Join(SandboxSizes, ", "))
	}
	if in.Cwd != "" && in.HostID == "" {
		return nil, fmt.Errorf("%w: cwd requires host-id", ErrStart)
	}

	hostKind := agentwire.HostSandbox
	if in.HostID != "" {
		hostKind = agentwire.HostServer
	}

	var repositoryID *string
	if in.Repository != "" {
		repository, err := FindRepository(ctx, client, in.Repository)
		if err != nil {
			return nil, err
		}
		repositoryID = &repository
	} else if hostKind == agentwire.HostSandbox {
		return nil, fmt.Errorf("%w: name the repository", ErrStart)
	}

	controlID := ulid.Make().String()
	request := api.CreateAgentSessionOptions{
		CreateManagerAgentSessionsInput: api.CreateManagerAgentSessionsInput{
			ControlID:          &controlID,
			HostKind:           hostKind,
			HostID:             optional(in.HostID),
			Cwd:                optional(in.Cwd),
			Mode:               in.Mode,
			AgentBackend:       in.Backend,
			Prompt:             in.Prompt,
			RepositoryID:       repositoryID,
			Branch:             optional(in.Branch),
			Model:              optional(in.Model),
			Title:              optional(in.Title),
			TokenSource:        optional(in.TokenSource),
			BudgetMicrocredits: optional(in.BudgetMicrocredits),
			TtlSeconds:         optional(in.TTLSeconds),
			Origin:             &models.EndpointsAgentSessionOrigin{Kind: agentwire.OriginCLI},
		},
		Size:          optional(in.Size),
		ChromeProfile: optional(in.ChromeProfile),
	}
	for try := 1; ; try++ {
		session, err := client.CreateAgentSession(ctx, request)
		if err == nil {
			return session, nil
		}
		if !notSent(err) || try == startTries {
			return nil, startError(err)
		}
		if err := sleep(ctx, defaultTiming().retry<<try); err != nil {
			return nil, err
		}
	}
}

// notSent reports a connection that was not made, so the request did not
// leave this computer. A redirect turns the request into a Get, so a dial
// error after one does not count.
func notSent(err error) bool {
	var opErr *net.OpError
	var urlErr *url.Error
	return errors.As(err, &opErr) && opErr.Op == "dial" && errors.As(err, &urlErr) && urlErr.Op == "Post"
}

// startError says what the person must know about a start that gave err.
func startError(err error) error {
	var apiErr *apierror.APIError
	refused := errors.As(err, &apiErr) && (apiErr.StatusCode < http.StatusInternalServerError || apiErr.Code != "" && apiErr.Code != codeInternal)
	switch {
	case refused && apiErr.Code == codeStartKeyReused:
		return fmt.Errorf("%w: %w", ErrStartKeyReused, err)
	case errors.Is(readable(err), ErrServerVersion):
		return fmt.Errorf("the session started and the web app shows it, but %w", readable(err))
	case refused || notSent(err):
		return err
	}
	return fmt.Errorf("%w: %w", ErrMayRun, err)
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
		if in.BudgetMicrocredits == 0 {
			in.BudgetMicrocredits = template.DefaultBudgetMicrocredits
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
