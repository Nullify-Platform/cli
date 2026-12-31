package seccmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/apierror"
	"github.com/nullify-platform/cli/internal/output"
)

// IntegrationSetupOptions selects a connector and an optional credential change.
type IntegrationSetupOptions struct {
	Provider, Capability string
	Fields               io.Reader
	Update               bool
}

type setupPlan struct {
	Multi      bool                           `json:"multiInstance"`
	Provider   string                         `json:"providerId"`
	Capability string                         `json:"capability"`
	Status     string                         `json:"status"`
	Action     string                         `json:"action"`
	Schema     []models.ConnectorsConfigField `json:"fields,omitempty"`
}

const connectorSettings = "Settings → Connectors (/settings?tab=connectors)"

func setupAction(entry models.EndpointsCatalogConnector) string {
	if entry.Lifecycle == nil {
		return connectorSettings
	}
	multi := entry.MultiInstance != nil && *entry.MultiInstance
	cloud := deref(entry.Auth) == "cloud_role"
	if cloud && deref(entry.Capability) == "cloud" && entry.Lifecycle.Configure != nil && *entry.Lifecycle.Configure {
		provider := map[string]string{"AWS": "aws", "AzureCloud": "azure", "GCP": "gcp"}[deref(entry.ProviderID)]
		if provider != "" {
			return "nullify api admin create-integrations-cloud-" + provider + "-settings --help"
		}
	}
	cloudSource := cloud && multi && deref(entry.Capability) == "observability"
	if len(entry.ConfigSchema) == 0 || (deref(entry.Auth) != "api_token" && !cloudSource) {
		return connectorSettings
	}
	if !multi && deref(entry.Status) != "not_connected" && deref(entry.Status) != "disconnected" {
		if deref(entry.Status) == "connected" && entry.Lifecycle.Configure != nil && *entry.Lifecycle.Configure {
			return "--update"
		}
		return connectorSettings
	}
	if entry.Lifecycle.Connect != nil && *entry.Lifecycle.Connect {
		return "--create"
	}
	return connectorSettings
}

// IntegrationSetup shows the live catalog or applies an explicit credential change.
func IntegrationSetup(ctx context.Context, c *api.Client, opts IntegrationSetupOptions) (View, error) {
	catalog, err := c.ListAdminIntegrationsCatalog(ctx, api.ListAdminIntegrationsCatalogInput{})
	if err != nil {
		return View{}, fmt.Errorf("list integrations: %w", err)
	}
	var plans []setupPlan
	var text strings.Builder
	for _, entry := range catalog.Connectors {
		plan := setupPlan{Multi: entry.MultiInstance != nil && *entry.MultiInstance, Provider: deref(entry.ProviderID), Capability: deref(entry.Capability), Status: deref(entry.Status), Action: setupAction(entry)}
		if opts.Provider != "" && (!strings.EqualFold(opts.Provider, plan.Provider) || !strings.EqualFold(opts.Capability, plan.Capability)) {
			continue
		}
		if opts.Provider != "" {
			plan.Schema = entry.ConfigSchema
		}
		plans = append(plans, plan)
		fmt.Fprintf(&text, "%s %s  %s  %s\n", output.Cell(plan.Provider, 60), output.Cell(plan.Capability, 60), output.Cell(plan.Status, 40), plan.Action)
		for _, field := range plan.Schema {
			flags := ""
			if field.Required != nil && *field.Required {
				flags += " required"
			}
			if field.Secret != nil && *field.Secret {
				flags += " secret"
			}
			fmt.Fprintf(&text, "  %s%s  %s\n", output.Cell(deref(field.Key), 80), flags, output.Cell(deref(field.Label), 100))
		}
	}
	if opts.Provider != "" && len(plans) != 1 {
		return View{}, errors.New("no unique connector matches this provider and capability. Run nullify integrations setup")
	}
	if opts.Fields == nil {
		return newView(plans, strings.TrimSpace(text.String()))
	}
	if opts.Provider == "" || len(plans) != 1 {
		return View{}, errors.New("specify a provider and capability")
	}
	return applySetup(ctx, c, plans[0], opts)
}

func applySetup(ctx context.Context, c *api.Client, plan setupPlan, opts IntegrationSetupOptions) (View, error) {
	want := "--create"
	if opts.Update {
		want = "--update"
	}
	if plan.Action != want {
		return View{}, fmt.Errorf("connector requires %s", plan.Action)
	}
	const limit = 1 << 20
	body, err := io.ReadAll(io.LimitReader(opts.Fields, limit+1))
	var input map[string]*string
	if err != nil || len(body) > limit || json.Unmarshal(body, &input) != nil || len(input) == 0 {
		return View{}, errors.New("supply a JSON object of string fields up to 1 MiB on stdin")
	}
	fields := make(map[string]string, len(input))
	for _, field := range plan.Schema {
		key := deref(field.Key)
		if value := input[key]; value != nil {
			fields[key] = *value
		}
		if !opts.Update && field.Required != nil && *field.Required && fields[key] == "" {
			return View{}, fmt.Errorf("missing required field %s", output.Cell(key, 80))
		}
	}
	if len(fields) != len(input) {
		return View{}, errors.New("unknown or null field. Check the connector schema before retrying")
	}
	client := *c
	transport := *c.HTTPClient
	transport.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client.HTTPClient = &transport
	var id, status string
	var callErr error
	switch {
	case opts.Update:
		result, e := client.UpdateAdminIntegrationsProviderIdCapabilityConfigure(ctx, api.UpdateAdminIntegrationsProviderIdCapabilityConfigureInput{ProviderID: plan.Provider, Capability: plan.Capability, Fields: fields})
		callErr = e
		if e == nil && result != nil && result.Connection != nil {
			status = deref(result.Connection.Status)
		}
	case plan.Multi:
		result, e := client.CreateAdminIntegrationsProviderIdCapabilityConnections(ctx, api.CreateAdminIntegrationsProviderIdCapabilityConnectionsInput{ProviderID: plan.Provider, Capability: plan.Capability, Fields: fields})
		callErr = e
		if e == nil && result != nil && result.Connection != nil {
			status = deref(result.Connection.Status)
			id = deref(result.Connection.ID)
		}
	default:
		result, e := client.CreateAdminIntegrationsProviderIdCapabilityConnect(ctx, api.CreateAdminIntegrationsProviderIdCapabilityConnectInput{ProviderID: plan.Provider, Capability: plan.Capability, Fields: fields})
		callErr = e
		if e == nil && result != nil && result.Connection != nil {
			status = deref(result.Connection.Status)
		}
	}
	if status == "" {
		return View{}, formatSetupError(callErr)
	}
	return newView(map[string]string{"providerId": plan.Provider, "capability": plan.Capability, "status": status, "id": id}, strings.TrimSpace(output.Cell(status, 40)+" "+output.Cell(id, 80)))
}

func formatSetupError(err error) error {
	var apiErr *apierror.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			return fmt.Errorf("could not confirm the connection (HTTP %d: check permissions and Settings → Connectors before retrying)", apiErr.StatusCode)
		case http.StatusConflict:
			return fmt.Errorf("could not confirm the connection (HTTP %d: connection already exists; check Settings → Connectors)", apiErr.StatusCode)
		case http.StatusBadRequest, http.StatusUnprocessableEntity:
			return fmt.Errorf("could not confirm the connection (HTTP %d: check required fields and Settings → Connectors before retrying)", apiErr.StatusCode)
		default:
			return fmt.Errorf("could not confirm the connection (HTTP %d: check permissions, fields and Settings → Connectors before retrying)", apiErr.StatusCode)
		}
	}
	return errors.New("could not confirm the connection. Check permissions, fields and Settings → Connectors before retrying")
}
