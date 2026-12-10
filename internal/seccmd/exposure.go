package seccmd

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/findings"
	"github.com/nullify-platform/cli/internal/output"
)

const exposureUsage = "/exposure <finding id>"

// cloudResource is the cloud resource of a cloud finding.
type cloudResource struct {
	AccountID    string `json:"accountId"`
	AccountName  string `json:"accountName"`
	Region       string `json:"region"`
	ResourceArn  string `json:"resourceArn"`
	ResourceID   string `json:"resourceId"`
	ResourceName string `json:"resourceName"`
	ResourceType string `json:"resourceType"`
}

// Exposure shows whether the cloud resource of a finding can be reached from the internet, from the asset graph of
// the organisation. For a finding that is not a cloud finding it says so and shows the internet reachability that
// triage recorded, if any.
func (s *Service) Exposure(ctx context.Context, line string) (Result, error) {
	id, rest, err := findingID(line, exposureUsage)
	if err != nil {
		return Result{}, err
	}
	if rest != "" {
		return Result{}, fmt.Errorf("%w: %s", ErrUsage, exposureUsage)
	}

	c, err := s.deps.Client(ctx)
	if err != nil {
		return Result{}, err
	}
	f, err := locate(ctx, c, id)
	if err != nil {
		return Result{}, err
	}

	if f.Type != "Cloud" && f.Type != "cspm" {
		return Result{Text: codeExposure(f)}, nil
	}

	data, err := findings.Types["cspm"].Get(ctx, c, id, nil)
	if err != nil {
		return Result{}, fmt.Errorf("read cloud finding %s: %w", output.Cell(id, 26), err)
	}
	var wrapped struct {
		Finding cloudResource `json:"finding"`
	}
	if err := json.Unmarshal(data, &wrapped); err != nil {
		return Result{}, fmt.Errorf("%w: cloud finding: %w", ErrUnreadableResponse, err)
	}
	r := wrapped.Finding
	if r.ResourceType == "" {
		return Result{Text: fmt.Sprintf("%s does not name its cloud resource, so its exposure is not known.", f.name())}, nil
	}

	text, err := resourceExposure(ctx, c, f, r)
	return Result{Text: text}, err
}

func codeExposure(f located) string {
	reach := "Triage did not record whether it is reachable from the internet."
	if f.IsInternetReach != nil && *f.IsInternetReach {
		reach = "Triage recorded that it is reachable from the internet."
	}
	if f.IsInternetReach != nil && !*f.IsInternetReach {
		reach = "Triage recorded that it is not reachable from the internet."
	}
	return fmt.Sprintf("%s is a %s finding. Cloud exposure from the asset graph is available only for cloud findings, because they name a cloud resource. %s Run /triage %s for the details.",
		f.name(), output.Cell(f.Type, 30), reach, output.Cell(f.ID, 26))
}

func resourceExposure(ctx context.Context, c *api.Client, f located, r cloudResource) (string, error) {
	ref := models.EndpointsAssetGraphResourceRef{
		Key: f.ID, ResourceType: r.ResourceType,
		AccountID: optional(r.AccountID), AccountName: optional(r.AccountName), Region: optional(r.Region),
		ResourceArn: optional(r.ResourceArn), ResourceID: optional(r.ResourceID),
	}

	out, err := c.CreateContextAssetGraphResourceExposure(ctx, api.CreateContextAssetGraphResourceExposureInput{Resources: []models.EndpointsAssetGraphResourceRef{ref}})
	if err != nil {
		return "", fmt.Errorf("read the exposure of %s: %w", f.name(), err)
	}

	resource := r.ResourceName
	if resource == "" {
		resource = r.ResourceID
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s\nResource: %s %s in account %s, %s.\n", f.name(), output.Cell(r.ResourceType, 60), output.Cell(resource, 120), output.Cell(r.AccountID, 40), output.Cell(r.Region, 30))

	var results []struct {
		Key           string `json:"key"`
		Status        string `json:"status"`
		Reason        string `json:"reason"`
		PathCount     int    `json:"pathCount"`
		Hops          int    `json:"hops"`
		EntryNodeKind string `json:"entryNodeKind"`
		EvaluatedAt   string `json:"evaluatedAt"`
	}
	if err := reshape(out.Results, &results); err != nil {
		return "", err
	}
	if len(results) == 0 {
		b.WriteString("The asset graph has no entry for this resource, so its exposure is not known.")
		return b.String(), nil
	}

	e := results[0]
	fmt.Fprintf(&b, "Exposure: %s", strings.ToLower(strings.ReplaceAll(output.Cell(e.Status, 40), "_", " ")))
	if e.PathCount > 0 {
		fmt.Fprintf(&b, " through %d network paths, the shortest %d hops from %s", e.PathCount, e.Hops, output.Cell(e.EntryNodeKind, 40))
	}
	b.WriteString(".")
	if e.Reason != "" {
		fmt.Fprintf(&b, " %s", output.Cell(e.Reason, 300))
	}
	if out.GraphSyncedAt != nil {
		fmt.Fprintf(&b, "\nThe asset graph was last synced %s.", prefix(*out.GraphSyncedAt, 10))
	}
	return b.String(), nil
}

// optional returns nil for an empty value, so that the request leaves the field out.
func optional(v string) *string {
	if v == "" {
		return nil
	}
	return &v
}
