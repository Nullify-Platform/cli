package main

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestRunControlSchema(t *testing.T) {
	data, err := os.ReadFile("../../spec/nullify-openapi-bundle.yaml")
	require.NoError(t, err)
	var spec OpenAPISpec
	require.NoError(t, yaml.Unmarshal(data, &spec))
	input := spec.Components.Schemas["EndpointsPostRunControlInput"]
	require.Equal(t, []string{"stop"}, input.Properties["action"].Enum)
	require.NotContains(t, input.Properties, "approvalId")
	require.NotContains(t, input.Properties, "message")
	capabilities := spec.Components.Schemas["EndpointsGetRunControlCapabilitiesOutput"]
	require.ElementsMatch(t, []string{"stop", "stopVia"}, capabilities.Required)
	require.Len(t, capabilities.Properties, 2)
}
