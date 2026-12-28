package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestRequiredQueryFlags(t *testing.T) {
	data, err := os.ReadFile("testdata/required-query.yaml")
	require.NoError(t, err)
	var spec OpenAPISpec
	require.NoError(t, yaml.Unmarshal(data, &spec))

	endpoints, err := extractEndpoints(spec)
	require.NoError(t, err)
	grouped := groupByService(endpoints)
	assignCobraUses(grouped, newCommandNames())
	registry := buildModelRegistry(spec, endpoints)

	root, err := filepath.Abs("../..")
	require.NoError(t, err)
	temp := t.TempDir()
	apiDir := filepath.Join(temp, "api")
	cmdDir := filepath.Join(temp, "commands")
	require.NoError(t, os.Mkdir(apiDir, 0755))
	require.NoError(t, os.Mkdir(cmdDir, 0755))
	emitTypedClient(apiDir, "queryfixture", grouped["context"], registry)
	generateCommandFile(cmdDir, "queryfixture", grouped["context"], registry)

	overlay, err := json.Marshal(map[string]map[string]string{"Replace": {
		filepath.Join(root, "internal/api/queryfixture.go"):           filepath.Join(apiDir, "queryfixture.go"),
		filepath.Join(root, "internal/commands/queryfixture.go"):      filepath.Join(cmdDir, "queryfixture.go"),
		filepath.Join(root, "internal/commands/queryfixture_test.go"): filepath.Join(root, "scripts/generate/testdata/required_query_test.go"),
	}})
	require.NoError(t, err)
	overlayPath := filepath.Join(temp, "overlay.json")
	require.NoError(t, os.WriteFile(overlayPath, overlay, 0600))

	cmd := exec.CommandContext(t.Context(), "go", "test", "-overlay", overlayPath, "-run", "^TestGeneratedRequiredQueryFlags$", "-count=1", "./internal/commands")
	cmd.Dir = root
	result, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", result)
}
