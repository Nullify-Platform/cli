package main

import (
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestExtract(t *testing.T) {
	input := []byte(`openapi: 3.0.3
info:
  title: Admin
  version: v1
paths:
  /admin/git-firewall/policy:
    get:
      responses:
        "200":
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Policy'
    put: {}
    delete: {}
  /admin/git-firewall/requests:
    get: {}
    post: {}
  /admin/git-firewall/requests/{requestId}/decision:
    post: {}
  /admin/git-firewall/requests/consume:
    post: {}
  /admin/unrelated:
    get: {}
components:
  schemas:
    Unrelated:
      type: string
    Policy:
      allOf:
      - $ref: '#/components/schemas/Rule'
    Rule:
      properties:
        parent:
          $ref: '#/components/schemas/Policy'
`)

	data, err := extract(input)
	require.NoError(t, err)
	var got spec
	require.NoError(t, yaml.Unmarshal(data, &got))
	require.Len(t, got.Paths, 4)
	require.NotContains(t, got.Paths, "/admin/unrelated")
	require.NotContains(t, got.Paths["/admin/git-firewall/policy"], "delete")
	require.Len(t, got.Components.Schemas, 2)
	require.Contains(t, got.Components.Schemas, "Policy")
	require.Contains(t, got.Components.Schemas, "Rule")

	again, err := extract(data)
	require.NoError(t, err)
	require.Equal(t, data, again)

	delete(got.Components.Schemas, "Rule")
	broken, err := yaml.Marshal(got)
	require.NoError(t, err)
	_, err = extract(broken)
	require.ErrorContains(t, err, "#/components/schemas/Rule")
}

func TestExtractRequiresAllRoutes(t *testing.T) {
	_, err := extract([]byte("paths: {}"))
	require.ErrorContains(t, err, "public Admin API is missing")
}
