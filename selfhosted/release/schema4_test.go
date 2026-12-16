package release

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// schema4ReleaseJSON has every key of RELEASE_JSON_SHAPES[4] of the release
// build (deploy/kubernetes/images/release_images_test.py of the Nullify
// repository), with the values of a customer copy.
const schema4ReleaseJSON = `{
  "schemaVersion": 4,
  "version": "1.4.0",
  "source": {"commit": "", "tag": "k8s-v1.4.0"},
  "aws": {"deploySha": "", "promotionRun": ""},
  "registries": {"staging": "", "distribution": "registry.example"},
  "chart": {"reference": "oci://registry.example/nullify/charts/nullify", "version": "1.4.0",
    "digest": "sha256:2222222222222222222222222222222222222222222222222222222222222222",
    "archiveSHA256": "3333333333333333333333333333333333333333333333333333333333333333"},
  "images": [{"name": "api", "digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
    "reference": "registry.example/nullify/api@sha256:1111111111111111111111111111111111111111111111111111111111111111",
    "platforms": ["linux/amd64", "linux/arm64"], "key": "k", "reused": false, "overrideKey": "api"}],
  "thirdParty": [],
  "binaries": [{"archive": "nullify-k8s_1.4.0_linux_amd64.tar.gz", "platform": "linux_amd64",
    "sha256": "4444444444444444444444444444444444444444444444444444444444444444"}],
  "licenseKeys": {},
  "signing": {"cosignKey": "", "publicKey": "", "keyFingerprint": "abc", "algorithm": "ecdsa-p256-sha256", "githubAttestations": true},
  "vulnData": {},
  "vulnDbSnapshot": null,
  "securityFix": true,
  "upgrade": {"minUpgradeFrom": "1.2.0", "rollbackSafeTo": "1.4.0", "requiredActions": [], "newValues": [], "removedValues": [],
    "migrations": {"tenant": {"added": ["002.sql"], "count": 2, "latest": "002.sql"},
      "vulnDatabase": {"added": [], "count": 0, "latest": null}}},
  "notes": {"file": "RELEASE-NOTES.md", "sha256": "5555555555555555555555555555555555555555555555555555555555555555"},
  "migrationsBundle": {"file": "migrations.tar.gz", "sha256": "6666666666666666666666666666666666666666666666666666666666666666"},
  "cli": {"minVersion": "0.44.0"},
  "factsSchema": 1,
  "catalog": {"file": "catalog.json", "sha256": "7777777777777777777777777777777777777777777777777777777777777777"}
}`

// TestReleaseJSONSchema4 checks that the CLI reads the migration objects of
// schema 4, still reads the strings of schema 3, refuses a string in schema 4,
// and asks for a newer CLI for schema 5.
func TestReleaseJSONSchema4(t *testing.T) {
	m, err := ParseManifest([]byte(schema4ReleaseJSON))
	require.NoError(t, err)
	require.Equal(t, SchemaV4, m.SchemaVersion)
	require.Equal(t, "api", m.Images[0].OverrideKey)
	require.Equal(t, MigrationSet{Added: []string{"002.sql"}, Count: 2, Latest: "002.sql"}, m.Upgrade.Migrations.Tenant)
	require.Equal(t, MigrationSet{Added: []string{}, Count: 0}, m.Upgrade.Migrations.VulnDatabase)

	schema3 := strings.Replace(strings.Replace(schema4ReleaseJSON, `"schemaVersion": 4`, `"schemaVersion": 3`, 1),
		`"migrations": {"tenant": {"added": ["002.sql"], "count": 2, "latest": "002.sql"},
      "vulnDatabase": {"added": [], "count": 0, "latest": null}}`, `"migrations": {"tenant": "002.sql", "vulnDatabase": ""}`, 1)
	require.Contains(t, schema3, `"tenant": "002.sql"`)
	m, err = ParseManifest([]byte(schema3))
	require.NoError(t, err)
	require.Equal(t, "002.sql", m.Upgrade.Migrations.Tenant.Latest)

	stringInSchema4 := strings.Replace(schema3, `"schemaVersion": 3`, `"schemaVersion": 4`, 1)
	_, err = ParseManifest([]byte(stringInSchema4))
	require.ErrorIs(t, err, ErrInvalidManifest)
	require.ErrorContains(t, err, "upgrade.migrations.")

	_, err = ParseManifest([]byte(strings.Replace(schema4ReleaseJSON, `"schemaVersion": 4`, `"schemaVersion": 5`, 1)))
	require.ErrorIs(t, err, ErrUnsupportedSchema)
	require.ErrorContains(t, err, "update the CLI to read this release")
}
