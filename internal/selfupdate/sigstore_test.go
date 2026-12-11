package selfupdate

import (
	"context"
	"os"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/stretchr/testify/require"
)

// The fixtures are GoReleaser v2.20.6's own checksums.txt and its keyless
// Sigstore bundle, signed by its release workflow, as this repository's
// releases are signed.
const (
	fixtureSAN    = "https://github.com/goreleaser/goreleaser/.github/workflows/release.yml@refs/tags/v2.20.6"
	fixtureIssuer = "https://token.actions.githubusercontent.com"
)

func TestSigstoreVerify(t *testing.T) {
	checksums, err := os.ReadFile("testdata/goreleaser-v2.20.6/checksums.txt")
	require.NoError(t, err)
	bundleJSON, err := os.ReadFile("testdata/goreleaser-v2.20.6/checksums.txt.sigstore.json")
	require.NoError(t, err)
	trustedRoot := func(context.Context) (root.TrustedMaterial, error) {
		return root.NewTrustedRootFromPath("testdata/trusted_root.json")
	}

	tests := []struct {
		name      string
		issuer    string
		san       string
		checksums []byte
		bundle    []byte
		wantErr   error
	}{
		{name: "signed by the expected workflow", issuer: fixtureIssuer, san: fixtureSAN, checksums: checksums, bundle: bundleJSON},
		{name: "checksums changed after signing", issuer: fixtureIssuer, san: fixtureSAN, checksums: append([]byte("0000  nullify_linux_amd64.tar.gz\n"), checksums...), bundle: bundleJSON, wantErr: ErrSignature},
		{name: "signed by another workflow", issuer: fixtureIssuer, san: releaseSigner().SAN, checksums: checksums, bundle: bundleJSON, wantErr: ErrSignature},
		{name: "vouched for by another issuer", issuer: "https://accounts.google.com", san: fixtureSAN, checksums: checksums, bundle: bundleJSON, wantErr: ErrSignature},
		{name: "not a bundle", issuer: fixtureIssuer, san: fixtureSAN, checksums: checksums, bundle: []byte(`{"mediaType":"nope"}`), wantErr: ErrSignature},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			signer := Sigstore{Issuer: tt.issuer, SAN: tt.san, TrustedRoot: trustedRoot}
			require.ErrorIs(t, signer.Verify(context.Background(), tt.checksums, tt.bundle), tt.wantErr)
		})
	}
}
