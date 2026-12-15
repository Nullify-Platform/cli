package operator

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func newInstallKey(t *testing.T) (ed25519.PrivateKey, []byte) {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	encoded, err := encodePrivateKeyPEM(private)
	require.NoError(t, err)
	return private, encoded
}

func TestReadInstallKeyFile(t *testing.T) {
	key, keyPEM := newInstallKey(t)
	_, otherPEM := newInstallKey(t)
	public := encodePublicKey(key.Public().(ed25519.PublicKey))
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, data, 0o600))
		return path
	}
	keyFile, otherFile, junkFile := write("key.pem", keyPEM), write("other.pem", otherPEM), write("junk.pem", []byte("not a key"))

	tests := []struct {
		name    string
		file    string
		claims  LicenseClaims
		wantErr error
	}{
		{name: "the key that the licence names", file: keyFile, claims: LicenseClaims{ID: "lic-1", InstallID: "install-a", InstallPublicKey: public}},
		{name: "another key", file: otherFile, claims: LicenseClaims{ID: "lic-1", InstallID: "install-a", InstallPublicKey: public}, wantErr: ErrLicenseInstallKey},
		{name: "a licence without an install key", file: keyFile, claims: LicenseClaims{ID: "lic-1", InstallID: "install-a"}, wantErr: ErrLicenseInstallKey},
		{name: "a download licence", file: keyFile, claims: LicenseClaims{ID: "lic-1", InstallPublicKey: public}, wantErr: ErrInvalidOption},
		{name: "not a key", file: junkFile, claims: LicenseClaims{ID: "lic-1", InstallID: "install-a", InstallPublicKey: public}, wantErr: ErrMalformedKey},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			identity, err := readInstallKeyFile(tt.file, tt.claims)

			require.ErrorIs(t, err, tt.wantErr)
			if tt.wantErr == nil {
				require.Equal(t, "install-a", identity.ID)
				require.True(t, identity.Key.Equal(key))
			}
		})
	}
}

func TestSeedInstallIdentity(t *testing.T) {
	key, keyPEM := newInstallKey(t)
	_, otherPEM := newInstallKey(t)
	secret := func(installID string, keyPEM []byte) string {
		return fmt.Sprintf(`{"type":"Opaque","data":{"install-id":%q,%q:%q}}`,
			base64.StdEncoding.EncodeToString([]byte(installID)), usageSigningKeyName, base64.StdEncoding.EncodeToString(keyPEM))
	}
	const get = "kubectl --namespace nullify get secret nullify-generated --ignore-not-found -o json"
	const create = "kubectl --namespace nullify create -f -"
	tests := []struct {
		name      string
		existing  string
		wantErr   error
		wantCalls []string
	}{
		{name: "a new cluster gets the identity of the licence", wantCalls: []string{get, create}},
		{name: "the same identity is kept", existing: secret("install-a", keyPEM), wantCalls: []string{get}},
		{name: "another install id is refused", existing: secret("install-b", keyPEM), wantErr: ErrLicenseInstallKey, wantCalls: []string{get}},
		{name: "another install key is refused", existing: secret("install-a", otherPEM), wantErr: ErrLicenseInstallKey, wantCalls: []string{get}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeToolsWithInput(t, []response{{match: get, out: tt.existing}, {match: create}})
			k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}

			err := seedInstallIdentity(t.Context(), k, "nullify-generated", installIdentity{ID: "install-a", Key: key})

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantCalls, loggedCalls(t, calls))
			if len(tt.wantCalls) == 2 {
				created := string(callInput(t, calls, 2))
				require.Contains(t, created, base64.StdEncoding.EncodeToString([]byte("install-a")))
				require.Contains(t, created, base64.StdEncoding.EncodeToString(keyPEM))
			}
		})
	}
}

func TestEnsureInstallIdentityKeepsAnIdentityThatExists(t *testing.T) {
	key, keyPEM := newInstallKey(t)
	existing := fmt.Sprintf(`{"type":"Opaque","data":{"install-id":%q,%q:%q}}`,
		base64.StdEncoding.EncodeToString([]byte("install-a")), usageSigningKeyName, base64.StdEncoding.EncodeToString(keyPEM))
	const get = "kubectl --namespace nullify get secret nullify-generated --ignore-not-found -o json"
	calls := fakeTools(t, []response{{match: get, out: existing}})
	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}

	identity, made, err := ensureInstallIdentity(t.Context(), k, "nullify-generated")

	require.NoError(t, err)
	require.False(t, made)
	require.Equal(t, "install-a", identity.ID)
	require.True(t, identity.Key.Equal(key))
	require.Equal(t, []string{get}, loggedCalls(t, calls))
}
