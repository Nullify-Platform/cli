package managed

import (
	"crypto/ed25519"
	"encoding/base64"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestToolTrustSettings(t *testing.T) {
	var s Settings
	g := &s.RequiredGuardrails
	g.ManagedTools = true
	require.ErrorContains(t, s.validate(), "managedTools requires")
	g.PackagePolicy = true
	g.PackagePolicyUnavailable = UnavailableDeny
	g.PackageGateway = "tenant.pkg.example"
	s.Permissions.DisableBypassPermissionsMode = DisableBypass
	require.NoError(t, s.validate())
	g.ToolCatalog = "https://trusted.example/v1/catalog"
	require.ErrorContains(t, s.validate(), "toolCatalogKey")
	g.ToolCatalogKey = base64.StdEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize))
	g.ToolDirectory = "relative"
	require.ErrorContains(t, s.validate(), "toolDirectory")
	g.ToolDirectory = filepath.Join(t.TempDir(), "tools")
	require.NoError(t, s.validate())
	for _, url := range []string{"http://trusted.example/catalog", "https://user@trusted.example/catalog", "https://trusted.example/catalog?token=test", "https://trusted.example/catalog#fragment"} {
		g.ToolCatalog = url
		require.ErrorContains(t, s.validate(), "toolCatalog")
	}
	g.ManagedTools = false
	require.NoError(t, s.validate())
}
