package release

import (
	"encoding/hex"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/trust"
)

func TestVerifyManifest(t *testing.T) {
	s := newSigner(t)
	other := newSigner(t)
	now := time.Now()

	v2 := testManifest(s, "1.2.3", []byte("chart"))

	v3 := testManifest(s, "1.3.0", []byte("chart"))
	v3.SchemaVersion = SchemaV3
	v3.Upgrade = &Upgrade{MinUpgradeFrom: "1.1.0", RollbackSafeTo: "1.2.0"}
	v3.Notes = &File{File: "RELEASE-NOTES.md", SHA256: hex.EncodeToString(make([]byte, 32))}
	v3.CLI = &CLIRequirement{MinVersion: "0.40.0"}
	v3.FactsSchema = 1

	wrongFingerprint := testManifest(s, "1.2.3", []byte("chart"))
	wrongFingerprint.Signing.KeyFingerprint = other.key.Fingerprint

	schema5 := testManifest(s, "1.2.3", []byte("chart"))
	schema5.SchemaVersion = 5

	v3MissingUpgrade := testManifest(s, "1.3.0", []byte("chart"))
	v3MissingUpgrade.SchemaVersion = SchemaV3

	badDigest := testManifest(s, "1.2.3", []byte("chart"))
	badDigest.Chart.Digest = "sha256:abc"

	traversalNotes := *v3
	traversalNotes.Notes = &File{File: "../notes.md", SHA256: hex.EncodeToString(make([]byte, 32))}

	uncheckedBinary := *v2
	uncheckedBinary.Binaries = []Binary{{Archive: "nullify_linux_amd64.tar.gz", Platform: "linux/amd64"}}

	tests := []struct {
		name    string
		m       *Manifest
		wantErr error
	}{
		{name: "schema 2", m: v2},
		{name: "schema 3", m: v3},
		{name: "names another key", m: wrongFingerprint, wantErr: ErrKeyMismatch},
		{name: "unknown schema", m: schema5, wantErr: ErrUnsupportedSchema},
		{name: "schema 3 without upgrade rules", m: v3MissingUpgrade, wantErr: ErrInvalidManifest},
		{name: "bad chart digest", m: badDigest, wantErr: ErrInvalidManifest},
		{name: "CLI archive without a SHA-256", m: &uncheckedBinary, wantErr: ErrInvalidManifest},
		{name: "notes file outside the release directory", m: &traversalNotes, wantErr: ErrInvalidManifest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw := mustJSON(t, tt.m)

			got, err := VerifyManifest(trust.KeySet{s.key}, now, raw, s.sign(t, raw))
			require.ErrorIs(t, err, tt.wantErr)
			if tt.wantErr == nil {
				require.Equal(t, tt.m, got)
			}
		})
	}
}

func TestCheckUpgradeFrom(t *testing.T) {
	target := &Manifest{Version: "1.5.0", Upgrade: &Upgrade{MinUpgradeFrom: "1.3.0", RollbackSafeTo: "1.4.0"}}
	installedRules := &Upgrade{RollbackSafeTo: "1.5.0"}

	tests := []struct {
		name      string
		installed string
		rules     *Upgrade
		wantErr   error
	}{
		{name: "upgrade within range", installed: "1.4.2"},
		{name: "upgrade from the oldest allowed", installed: "1.3.0"},
		{name: "upgrade skips too far", installed: "1.2.9", wantErr: ErrUpgradePath},
		{name: "same version", installed: "1.5.0"},
		{name: "rollback to safe version", installed: "1.6.0", rules: &Upgrade{RollbackSafeTo: "1.5.0"}},
		{name: "rollback below safe version", installed: "1.6.0", rules: &Upgrade{RollbackSafeTo: "1.5.1"}, wantErr: ErrUpgradePath},
		{name: "rollback without rules", installed: "1.6.0", wantErr: ErrUpgradePath},
		{name: "installed is not a version", installed: "latest", rules: installedRules, wantErr: ErrUpgradePath},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.ErrorIs(t, target.CheckUpgradeFrom(tt.installed, tt.rules), tt.wantErr)
		})
	}
}

func TestCheckCLI(t *testing.T) {
	m := &Manifest{Version: "1.5.0", CLI: &CLIRequirement{MinVersion: "0.40.0"}}

	tests := []struct {
		name    string
		cli     string
		wantErr error
	}{
		{name: "newer", cli: "v0.41.0"},
		{name: "equal", cli: "0.40.0"},
		{name: "older", cli: "v0.39.9", wantErr: ErrCLITooOld},
		{name: "development build", cli: "dev"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.ErrorIs(t, m.CheckCLI(tt.cli), tt.wantErr)
		})
	}
}

func TestCheckFactsSchema(t *testing.T) {
	m := &Manifest{Version: "1.5.0", FactsSchema: 2}

	require.NoError(t, m.CheckFactsSchema(1, 2))

	err := m.CheckFactsSchema(1)
	require.ErrorIs(t, err, ErrUnsupportedSchema)
	var outdated *OutdatedCLIError
	require.ErrorAs(t, err, &outdated)
}

func TestCheckFactsSchemaOfAnOlderRelease(t *testing.T) {
	for _, tt := range []struct {
		name string
		cli  *CLIRequirement
		want string
	}{
		{name: "the release names its CLI", cli: &CLIRequirement{MinVersion: "0.40.0"}, want: "0.40.0"},
		{name: "a chart that is not from a release", cli: &CLIRequirement{}},
		{name: "no CLI requirement"},
		{name: "a malformed version", cli: &CLIRequirement{MinVersion: "0.40.0; ls"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := &Manifest{Version: "1.5.0", FactsSchema: 2, CLI: tt.cli}

			err := m.CheckFactsSchema(3, 4)

			require.ErrorIs(t, err, ErrUnsupportedSchema)
			var tooNew *TooNewCLIError
			require.ErrorAs(t, err, &tooNew)
			require.Equal(t, tt.want, tooNew.CLIVersion)
		})
	}
}

func TestImageList(t *testing.T) {
	s := newSigner(t)
	m := testManifest(s, "1.2.3", []byte("chart"))
	zero := "sha256:" + hex.EncodeToString(make([]byte, 32))

	want := []ImageRef{
		{Kind: KindFirstParty, Name: "api", Path: "nullify/api", Digest: zero, Tag: "1.2.3"},
		{Kind: KindThirdParty, Name: m.ThirdParty[0].Source, Path: "nullify/third-party/library/postgres", Digest: zero, Tag: "16"},
		{Kind: KindThirdParty, Name: m.ThirdParty[1].Source, Path: "nullify/third-party/org/tool", Digest: zero, Tag: "pinned-" + hex.EncodeToString(make([]byte, 32))},
		{Kind: KindChart, Name: "nullify", Path: "nullify/charts/nullify", Digest: zero, Tag: "1.2.3"},
	}
	require.Equal(t, want, m.ImageList())
}

func TestWithoutOverridden(t *testing.T) {
	s := newSigner(t)
	m := testManifest(s, "1.2.3", []byte("chart"))
	m.Images[0].OverrideKey = "api"
	m.ThirdParty[0].OverrideKey = "postgresql"

	kept, skipped := m.WithoutOverridden(map[string]bool{"api": true, "postgresql": true, "dex": true})

	require.Equal(t, []string{"api", m.ThirdParty[0].Source}, skipped)
	require.Empty(t, kept.Images)
	require.Equal(t, m.ThirdParty[1:], kept.ThirdParty)
	require.Len(t, m.Images, 1, "the manifest itself does not change")

	kept, skipped = m.WithoutOverridden(nil)
	require.Empty(t, skipped)
	require.Equal(t, m.ImageList(), kept.ImageList())
}

func TestServesFrom(t *testing.T) {
	m := Manifest{Registries: Registries{Distribution: "registry.example.com", Replicas: []string{"registry.eu.example.com"}}}

	for host, want := range map[string]bool{
		"registry.example.com": true, "registry.eu.example.com": true, "registry.us.example.com": false, "": false,
	} {
		require.Equal(t, want, m.ServesFrom(host), host)
	}
}

func TestASignatureOfTheVulnerabilityDataKeySignsNoRelease(t *testing.T) {
	s := newSigner(t)
	other := s.key
	other.Purpose = trust.PurposeVulnData
	raw := mustJSON(t, testManifest(s, "1.3.0", []byte("chart")))
	index := mustJSON(t, testIndex(time.Now(), entry("1.3.0", raw)))

	_, manifestErr := VerifyManifest(trust.KeySet{other}, time.Now(), raw, s.sign(t, raw))
	_, indexErr := VerifyIndex(trust.KeySet{other}, time.Now(), index, s.sign(t, index))

	require.ErrorIs(t, manifestErr, trust.ErrNoTrustedKeys)
	require.ErrorIs(t, indexErr, trust.ErrNoTrustedKeys)
}
