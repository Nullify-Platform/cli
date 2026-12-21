package auth

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCredentialsRoundTrip(t *testing.T) {
	creds := Credentials{
		"api.test.nullify.ai": HostCredentials{
			AccessToken:  "test-token-123",
			RefreshToken: "refresh-456",
			ExpiresAt:    1700000000,
			QueryParameters: map[string]string{
				"orgId": "org-123",
			},
		},
	}

	data, err := json.MarshalIndent(creds, "", "  ")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var loaded Credentials
	err = json.Unmarshal(data, &loaded)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	hostCreds, ok := loaded["api.test.nullify.ai"]
	if !ok {
		t.Fatal("expected host credentials")
	}
	if hostCreds.AccessToken != "test-token-123" {
		t.Errorf("access_token = %q, want %q", hostCreds.AccessToken, "test-token-123")
	}
	if hostCreds.RefreshToken != "refresh-456" {
		t.Errorf("refresh_token = %q, want %q", hostCreds.RefreshToken, "refresh-456")
	}
	if hostCreds.QueryParameters["orgId"] != "org-123" {
		t.Errorf("query param orgId = %q, want %q", hostCreds.QueryParameters["orgId"], "org-123")
	}
}

func TestMultiHostCredentials(t *testing.T) {
	creds := make(Credentials)
	creds["host1.nullify.ai"] = HostCredentials{AccessToken: "token1", ExpiresAt: 100}
	creds["host2.nullify.ai"] = HostCredentials{AccessToken: "token2", ExpiresAt: 200}

	data, err := json.Marshal(creds)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var loaded Credentials
	if err := json.Unmarshal(data, &loaded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if len(loaded) != 2 {
		t.Errorf("expected 2 hosts, got %d", len(loaded))
	}
	if loaded["host1.nullify.ai"].AccessToken != "token1" {
		t.Error("host1 token mismatch")
	}
	if loaded["host2.nullify.ai"].AccessToken != "token2" {
		t.Error("host2 token mismatch")
	}
}

func TestCredentialFilePermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "credentials.json")

	creds := Credentials{
		"test.nullify.ai": HostCredentials{AccessToken: "secret"},
	}
	data, err := json.MarshalIndent(creds, "", "  ")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	err = os.WriteFile(path, data, 0600)
	if err != nil {
		t.Fatalf("write: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}

	perm := info.Mode().Perm()
	if perm != 0600 {
		t.Errorf("permissions = %o, want 0600", perm)
	}
}

func TestDeleteHostCredentials_FromMap(t *testing.T) {
	creds := Credentials{
		"host1.nullify.ai": HostCredentials{AccessToken: "token1"},
		"host2.nullify.ai": HostCredentials{AccessToken: "token2"},
	}

	delete(creds, "host1.nullify.ai")

	if _, ok := creds["host1.nullify.ai"]; ok {
		t.Error("expected host1 to be deleted")
	}
	if _, ok := creds["host2.nullify.ai"]; !ok {
		t.Error("expected host2 to still exist")
	}
}

func TestLoadCredentialsKeepsSelfHostedKeys(t *testing.T) {
	tests := []struct {
		name    string
		stored  string
		wantKey string
	}{
		{name: "nullify.ai api key moves to the bare key", stored: "api.acme.nullify.ai", wantKey: "acme.nullify.ai"},
		{name: "self-hosted api host stays", stored: "api.nullify.example.com/", wantKey: "api.nullify.example.com/"},
		{name: "self-hosted API path stays", stored: "nullify.example.com/api", wantKey: "nullify.example.com/api"},
		{name: "self-hosted API path on a nullify.ai api name stays", stored: "api.install.acme.nullify.ai/api", wantKey: "api.install.acme.nullify.ai/api"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			if err := SaveCredentials(Credentials{tt.stored: {AccessToken: "token", ExpiresAt: 100}}); err != nil {
				t.Fatalf("save: %v", err)
			}

			creds, err := LoadCredentials()
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if len(creds) != 1 || creds[tt.wantKey].AccessToken != "token" {
				t.Errorf("credentials = %v, want only %q", creds, tt.wantKey)
			}
		})
	}
}

func TestLoadCredentialsDoesNotWriteTheFile(t *testing.T) {
	tests := []struct {
		name   string
		stored Credentials
	}{
		{name: "an old api. key", stored: Credentials{"api.acme.nullify.ai": {AccessToken: "old", ExpiresAt: 100}}},
		{name: "an old and a bare key", stored: Credentials{"api.acme.nullify.ai": {AccessToken: "old", ExpiresAt: 200}, "acme.nullify.ai": {AccessToken: "new", ExpiresAt: 100}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			require.NoError(t, SaveCredentials(tt.stored))
			path, err := credentialsPath()
			require.NoError(t, err)
			before, err := os.ReadFile(path)
			require.NoError(t, err)

			_, err = LoadCredentials()

			require.NoError(t, err)
			after, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, string(before), string(after))
		})
	}
}

func TestUpdateCredentialsSavesMovedKeys(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	require.NoError(t, SaveCredentials(Credentials{"api.acme.nullify.ai": {AccessToken: "old", ExpiresAt: 100}}))

	require.NoError(t, updateCredentials(func(c Credentials) Credentials { return c }))

	path, err := credentialsPath()
	require.NoError(t, err)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var stored Credentials
	require.NoError(t, json.Unmarshal(data, &stored))
	require.Equal(t, Credentials{"acme.nullify.ai": {AccessToken: "old", ExpiresAt: 100}}, stored)
}

func TestSaveHostCredentialsAfterNullFile(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	require.NoError(t, SaveCredentials(nil))

	want := HostCredentials{AccessToken: "token"}
	require.NoError(t, SaveHostCredentials("tenant.nullify.ai", want))

	got, err := LoadCredentials()
	require.NoError(t, err)
	require.Equal(t, Credentials{"tenant.nullify.ai": want}, got)
}

func TestFailedCredentialSaveLeavesNoTempFile(t *testing.T) {
	dir := authTestDir(t)
	path := filepath.Join(dir, "credentials.json")
	require.NoError(t, os.Mkdir(path, 0o700))

	require.Error(t, SaveCredentials(Credentials{"example": {AccessToken: "private"}}))

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Equal(t, "credentials.json", entries[0].Name())
}
