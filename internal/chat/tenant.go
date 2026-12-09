package chat

import (
	"fmt"
	"strconv"
	"strings"
)

// Tenant is the Nullify tenant that a chat runs in.
type Tenant struct {
	// ID is the tenant id, for example GitHub-42.
	ID string
	// Owner is the ownerProvider that sendMessage carries.
	Owner OwnerProvider
}

// OwnerProvider names the code host organisation of a tenant in the form the chat server reads.
type OwnerProvider struct {
	ID        string          `json:"id"`
	GitHub    *GitHubOwner    `json:"github,omitempty"`
	GitLab    *GitLabOwner    `json:"gitlab,omitempty"`
	Azure     *AzureOwner     `json:"azure,omitempty"`
	Bitbucket *BitbucketOwner `json:"bitbucket,omitempty"`
}

// GitHubOwner is a GitHub organisation or user.
type GitHubOwner struct {
	OwnerID int64 `json:"ownerId"`
}

// GitLabOwner is a GitLab group.
type GitLabOwner struct {
	GroupID int64 `json:"groupId"`
}

// AzureOwner is an Azure DevOps organisation.
type AzureOwner struct {
	OrganizationID string `json:"organizationId"`
}

// BitbucketOwner is a Bitbucket workspace.
type BitbucketOwner struct {
	OwnerID string `json:"ownerId"`
}

// Organisation scope query keys, as the CLI stores them.
const (
	QueryGitHub    = "githubOwnerId"
	QueryGitLab    = "gitlabGroupId"
	QueryAzure     = "azureOrganizationId"
	QueryBitbucket = "bitbucketWorkspaceId"
)

// TenantFromQuery maps the organisation scope query of a request to the chat tenant. It maps the values the same way
// as the server: GitHub-<id>, GitLab-<id>, Azure-<lower-case id> and Bitbucket-<id without braces>.
func TenantFromQuery(query map[string]string) (Tenant, error) {
	var found []string
	for _, key := range []string{QueryGitHub, QueryGitLab, QueryAzure, QueryBitbucket} {
		if strings.TrimSpace(query[key]) != "" {
			found = append(found, key)
		}
	}
	switch len(found) {
	case 0:
		return Tenant{}, ErrOrgRequired
	case 1:
	default:
		return Tenant{}, ErrAmbiguousOrg
	}

	key := found[0]
	value := strings.TrimSpace(query[key])
	switch key {
	case QueryGitHub:
		id, err := strconv.ParseInt(value, 10, 64)
		if err != nil || id <= 0 {
			return Tenant{}, fmt.Errorf("%w: %s %q is not a number", ErrUnsupportedOrg, key, value)
		}
		return Tenant{ID: "GitHub-" + value, Owner: OwnerProvider{ID: "GitHub", GitHub: &GitHubOwner{OwnerID: id}}}, nil
	case QueryGitLab:
		id, err := strconv.ParseInt(value, 10, 64)
		if err != nil || id <= 0 {
			return Tenant{}, fmt.Errorf("%w: %s %q is not a number", ErrUnsupportedOrg, key, value)
		}
		return Tenant{ID: "GitLab-" + value, Owner: OwnerProvider{ID: "GitLab", GitLab: &GitLabOwner{GroupID: id}}}, nil
	case QueryAzure:
		return Tenant{
			ID:    "Azure-" + strings.ToLower(value),
			Owner: OwnerProvider{ID: "Azure", Azure: &AzureOwner{OrganizationID: value}},
		}, nil
	default:
		workspace := strings.Trim(value, "{}")
		return Tenant{
			ID:    "Bitbucket-" + workspace,
			Owner: OwnerProvider{ID: "Bitbucket", Bitbucket: &BitbucketOwner{OwnerID: workspace}},
		}, nil
	}
}
