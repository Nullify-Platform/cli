package guestcli

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	azureCloud      = "dev.azure.com"
	azureLegacyHost = ".visualstudio.com"
	azureCollection = "DefaultCollection"
	azurePageSize   = 100
)

// azureRepository is a repository of Azure DevOps. The organisation is the
// host and the path before the project, in one form for each organisation.
type azureRepository struct {
	organisation string
	project      string
	name         string
}

// azureAddress reads the address of a repository in Azure DevOps. The second
// result is false for an address of another product.
func azureAddress(host, path string) (azureRepository, bool) {
	host = strings.ToLower(host)
	segments := strings.Split(strings.Trim(path, "/"), "/")

	if host == "ssh."+azureCloud || host == "vs-ssh"+azureLegacyHost {
		if len(segments) != 4 || segments[0] != "v3" {
			return azureRepository{}, false
		}
		return azureRepository{organisation: azureCloud + "/" + segments[1], project: segments[2], name: segments[3]}, true
	}

	at := slices.Index(segments, "_git")
	if at < 0 || at != len(segments)-2 {
		return azureRepository{}, false
	}
	name, before := segments[at+1], segments[:at]
	if organisation, ok := strings.CutSuffix(host, azureLegacyHost); ok {
		host = azureCloud
		if len(before) > 0 && strings.EqualFold(before[0], azureCollection) {
			before = before[1:]
		}
		before = append([]string{organisation}, before...)
	}
	if len(before) == 0 {
		return azureRepository{}, false
	}
	project := name
	if len(before) > 1 {
		project, before = before[len(before)-1], before[:len(before)-1]
	}
	return azureRepository{organisation: host + "/" + strings.Join(before, "/"), project: project, name: name}, true
}

// checkAzureOrganisation refuses an address in another organisation than the
// one of the session. The gateway takes no organisation, so it would answer
// with the repository of the same name in its own.
func (c *client) checkAzureOrganisation(ctx context.Context, repo azureRepository) error {
	path := "/provider/azure/" + url.PathEscape(repo.project) + "/_apis/git/repositories/" + url.PathEscape(repo.name)
	resp, err := c.do(ctx, request{method: http.MethodGet, path: path, read: true})
	if err != nil {
		return err
	}
	if !resp.ok() {
		return statusError(resp, true)
	}
	var found struct {
		WebURL string `json:"webUrl"`
	}
	if err := json.Unmarshal(resp.body, &found); err != nil {
		return fmt.Errorf("%w: read the repository: %w", ErrFailed, err)
	}
	own, ok := azureAddress(splitAddress(found.WebURL))
	if !ok {
		return fmt.Errorf("%w: Azure DevOps did not say which organisation has %s/%s", ErrFailed, repo.project, repo.name)
	}
	if !strings.EqualFold(own.organisation, repo.organisation) {
		return fmt.Errorf("%w: this session works in %s, not in %s", ErrNotAllowed, own.organisation, repo.organisation)
	}
	return nil
}

// azureOffsetLists are the lists of Azure DevOps that page by the number of
// items to skip. Every other list gives a token for its next page.
var azureOffsetLists = regexp.MustCompile(`(?i)/repositories/[^/]+/(pullrequests|pushes|commits)$`)

// azureNextQuery returns the query of the page after resp, or nothing after
// the last page.
func azureNextQuery(req providerRequest, resp response) string {
	query, err := url.ParseQuery(req.query)
	if err != nil {
		return ""
	}
	if token := resp.header.Get("X-Ms-Continuationtoken"); token != "" {
		query.Set("continuationToken", token)
		return query.Encode()
	}

	list := azureOffsetLists.FindStringSubmatch(req.path)
	var page struct {
		Value []json.RawMessage `json:"value"`
	}
	if list == nil || json.Unmarshal(resp.body, &page) != nil {
		return ""
	}
	prefix := "$"
	if strings.EqualFold(list[1], "commits") {
		prefix = "searchCriteria.$"
	}
	full := azurePageSize
	if top, err := strconv.Atoi(query.Get(prefix + "top")); err == nil {
		full = min(top, azurePageSize)
	}
	if len(page.Value) == 0 || len(page.Value) < full {
		return ""
	}
	skipped, err := strconv.Atoi(cmp.Or(query.Get(prefix+"skip"), "0"))
	if err != nil {
		return ""
	}
	query.Set(prefix+"skip", strconv.Itoa(skipped+len(page.Value)))
	return query.Encode()
}
