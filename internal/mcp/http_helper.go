package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/apierror"
	"github.com/nullify-platform/cli/internal/client"
	"github.com/nullify-platform/cli/internal/scanfile"
)

const maxRawResponseBytes = 10 << 20

func apiHostFromBaseURL(baseURL string) string {
	u, err := url.Parse(baseURL)
	if err != nil {
		return strings.TrimPrefix(baseURL, "https://")
	}
	if u.Scheme == "https" && u.Path != "" && u.Path != "/" {
		return baseURL
	}
	return u.Host
}

func doAPIRequest(ctx context.Context, c *api.Client, method, path string, query url.Values, body any) ([]byte, error) {
	if c == nil {
		return nil, errors.New("API client is not configured")
	}

	merged := url.Values{}
	for k, vals := range query {
		for i, v := range vals {
			if i == 0 {
				merged.Set(k, v)
			} else {
				merged.Add(k, v)
			}
		}
	}
	// DefaultParams hold tenant/org scope and must always override tool query params.
	for k, v := range c.DefaultParams {
		for existing := range merged {
			if strings.EqualFold(existing, k) {
				merged.Del(existing)
			}
		}
		merged.Set(k, v)
	}

	fullURL := c.BaseURL + path
	if len(merged) > 0 {
		fullURL += "?" + merged.Encode()
	}

	var reader io.Reader
	if body != nil {
		payload, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("marshal request body: %w", err)
		}
		reader = bytes.NewReader(payload)
	}

	req, err := http.NewRequestWithContext(ctx, method, fullURL, reader)
	if err != nil {
		return nil, err
	}

	if c.Token != "" && client.BearerAllowed(apiHostFromBaseURL(c.BaseURL), req) {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	req.Header.Set("User-Agent", "Nullify-CLI/"+api.Version)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	hc := c.HTTPClient
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, apierror.HandleErrorForRoute(resp, path)
	}

	return io.ReadAll(io.LimitReader(resp.Body, maxRawResponseBytes))
}

func doAPIGet(ctx context.Context, c *api.Client, path string, query url.Values) ([]byte, error) {
	return doAPIRequest(ctx, c, http.MethodGet, path, query, nil)
}

func doAPIPost(ctx context.Context, c *api.Client, path string, query url.Values, body any) ([]byte, error) {
	return doAPIRequest(ctx, c, http.MethodPost, path, query, body)
}

func isHTTPStatus(err error, code int) bool {
	var apiErr *apierror.APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == code
}

func getBoolArg(args map[string]any, key string) (bool, bool) {
	v, ok := args[key]
	if !ok {
		return false, false
	}
	b, ok := v.(bool)
	return b, ok
}

func checkSecretInput(field, value string) error {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	if len(scanfile.Find(value)) > 0 {
		return fmt.Errorf("%s contains potential credentials; remove secrets before calling this tool", field)
	}
	return nil
}

func redactToolResult(res *mcp.CallToolResult, err error) (*mcp.CallToolResult, error) {
	if err != nil || res == nil {
		return res, err
	}
	for i, c := range res.Content {
		if tc, ok := c.(mcp.TextContent); ok {
			redacted, _ := scanfile.Redact(tc.Text)
			tc.Text = redacted
			res.Content[i] = tc
		}
	}
	return res, nil
}

func resolveRepositoryID(ctx context.Context, c *api.Client, explicitID, repoName string) (string, error) {
	if id := strings.TrimSpace(explicitID); id != "" {
		return id, nil
	}
	repo := strings.TrimSpace(repoName)
	if repo == "" {
		return "", errors.New("repository_id or repository is required")
	}

	owner, name, hasSlash := strings.Cut(repo, "/")
	var contextShortMatch string
	if ctxRepos, err := c.ListContextRepositories(ctx, api.ListContextRepositoriesInput{Limit: limitPtr(200)}); err == nil && ctxRepos != nil {
		for k, v := range ctxRepos.RepositoryIds {
			if strings.EqualFold(k, repo) && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v), nil
			}
		}
		for _, r := range ctxRepos.Repositories {
			if r.ID == nil || strings.TrimSpace(*r.ID) == "" {
				continue
			}
			rID := strings.TrimSpace(*r.ID)
			rName := ""
			if r.Name != nil {
				rName = strings.TrimSpace(*r.Name)
			}
			if strings.EqualFold(rName, repo) || strings.EqualFold(rID, repo) {
				return rID, nil
			}
			if hasSlash && strings.EqualFold(rName, name) && contextShortMatch == "" {
				contextShortMatch = rID
			}
		}
	}

	searchTerm := repo
	if hasSlash && name != "" {
		searchTerm = name
	}

	out, err := c.ListAdminRepositories(ctx, api.ListAdminRepositoriesInput{
		Search: optionalString(searchTerm),
		Limit:  limitPtr(50),
	})
	if err != nil {
		if contextShortMatch != "" {
			return contextShortMatch, nil
		}
		return "", fmt.Errorf("resolve repository %q: %w", repo, err)
	}

	for _, r := range out.Repositories {
		if hasSlash && strings.EqualFold(r.Owner, owner) && strings.EqualFold(r.Repository, name) {
			return r.RepositoryID, nil
		}
		if !hasSlash && (strings.EqualFold(r.Repository, repo) || strings.EqualFold(r.RepositoryID, repo)) {
			return r.RepositoryID, nil
		}
	}
	if contextShortMatch != "" {
		return contextShortMatch, nil
	}
	return "", fmt.Errorf("repository %q was not found", repo)
}
