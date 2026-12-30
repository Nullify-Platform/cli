package operator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
)

const (
	azureOrganizationIDUsage   = "id of the Azure DevOps organization, or of the collection of Azure DevOps Server (instanceId of <URL>/_apis/connectionData); it cannot change after the install"
	azureOrganizationNameUsage = "name of the Azure DevOps organization, or of the collection of Azure DevOps Server"
)

// azureServerVersion is the oldest server with the API that Nullify calls.
const azureServerVersion = "Azure DevOps Server 2022.1"

// serverHostPattern is the form of the hosts that the chart takes for a source
// control server.
var serverHostPattern = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9-]+$`)

// splitCollection returns the host and the name of the collection of an https URL.
// Both are empty for another address.
func splitCollection(address string) (host, name string) {
	parsed, err := url.Parse(address)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", ""
	}
	collection := strings.Trim(parsed.Path, "/")
	if collection == "" {
		return "", ""
	}
	return parsed.Hostname(), path.Base(collection)
}

// errAzureCollection is returned when the server answers and gives no id of the
// collection.
var errAzureCollection = errors.New("the collection of Azure DevOps Server gives no id")

// readAzureCollection reads the id of the collection from the server, with the token
// of --azure-token. Without a token, or when this machine has no way to the server, the
// id stays a question.
func (a *answers) readAzureCollection(ctx context.Context, out io.Writer) error {
	input := *a.secretInput("azure-token")
	if input == "" || a.azureCollectionURL == "" {
		return nil
	}
	token, err := resolveSecret(input, false)
	if err != nil {
		return fmt.Errorf("--azure-token: %w", err)
	}
	client, err := (&setupCheck{a: a}).privateClient()
	if err != nil {
		return err
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	id, err := azureCollectionID(ctx, client, a.azureCollectionURL, token)
	if errors.Is(err, errAzureCollection) {
		return fmt.Errorf("%w: %w", ErrInvalidOption, err)
	}
	if err != nil {
		_, _ = fmt.Fprintf(out, "NOTE: this machine does not read the id of the collection: %v. Open %s/_apis/connectionData in a browser that reaches the server, and give its instanceId with --azure-organization-id.\n",
			err, strings.TrimSuffix(a.azureCollectionURL, "/"))
		return nil
	}
	a.azureOrganizationID = id
	_, _ = fmt.Fprintf(out, "Collection %s: id %s (read from the server)\n", a.azureCollectionURL, id)
	return nil
}

// azureCollectionID asks the server for the id of the collection.
func azureCollectionID(ctx context.Context, client *http.Client, collection, token string) (string, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(collection, "/")+"/_apis/connectionData?api-version=7.1-preview.1", nil)
	if err != nil {
		return "", err
	}
	request.SetBasicAuth("", token)
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return "", err
	}
	defer func() { _ = response.Body.Close() }()

	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusFound:
		return "", fmt.Errorf("%w: %s refuses the token of --azure-token (HTTP %d)", errAzureCollection, collection, response.StatusCode)
	case http.StatusBadRequest:
		return "", fmt.Errorf("%w: %s refuses the version of the API. Nullify needs %s or later", errAzureCollection, collection, azureServerVersion)
	default:
		return "", fmt.Errorf("%w: %s answered HTTP %d. Check --azure-collection-url", errAzureCollection, collection, response.StatusCode)
	}

	var data struct {
		InstanceID string `json:"instanceId"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&data); err != nil || data.InstanceID == "" {
		return "", fmt.Errorf("%w: the answer of %s has no instanceId. Nullify needs %s or later, and the URL must name a collection", errAzureCollection, collection, azureServerVersion)
	}
	return data.InstanceID, nil
}
