package auth

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"

	"github.com/nullify-platform/cli/internal/instance"
)

type HostCredentials struct {
	AccessToken     string            `json:"access_token"`
	RefreshToken    string            `json:"refresh_token"`
	ExpiresAt       int64             `json:"expires_at"`
	QueryParameters map[string]string `json:"query_parameters,omitempty"`
	DataHost        string            `json:"data_host,omitempty"`
	Installation    string            `json:"installation,omitempty"`
}

type Credentials map[string]HostCredentials

func credentialsPath() (string, error) {
	dir, err := configDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "credentials.json"), nil
}

// LoadCredentials reads the stored credentials. It moves logins stored under an old "api." host key to the bare
// key in the returned map only. It does not write the file, because it does not hold the store lock; the next
// locked update saves the moved keys.
func LoadCredentials() (Credentials, error) {
	path, err := credentialsPath()
	if err != nil {
		return nil, err
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var creds Credentials
	err = json.Unmarshal(data, &creds)
	if err != nil {
		return nil, err
	}

	if creds == nil {
		return Credentials{}, nil
	}

	for k, v := range creds {
		bare := CredentialKey(k)
		if bare != k {
			if existing, exists := creds[bare]; !exists || v.ExpiresAt > existing.ExpiresAt {
				creds[bare] = v
			}
			delete(creds, k)
		}
	}
	return creds, nil
}

func SaveCredentials(creds Credentials) error {
	err := ensureConfigDir()
	if err != nil {
		return err
	}

	path, err := credentialsPath()
	if err != nil {
		return err
	}

	data, err := json.MarshalIndent(creds, "", "  ")
	if err != nil {
		return err
	}

	return atomicWriteFile(path, data, 0600)
}

// atomicWriteFile writes data to a temp file then renames it into place,
// preventing corruption on concurrent writes or crashes.
func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".credentials-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpPath)
		return err
	}
	if err := os.Chmod(tmpPath, perm); err != nil {
		os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

// CredentialKey normalizes a host to its bare form (without "api." prefix)
// so that credentials are stored and looked up consistently regardless of
// whether the caller passes "acme.nullify.ai" or "api.acme.nullify.ai". A
// self-hosted host is its own key; see instance.Key.
func CredentialKey(host string) string {
	return instance.Key(host)
}

func SaveHostCredentials(host string, hostCreds HostCredentials) error {
	return updateHostCredentials(host, func(HostCredentials) HostCredentials { return hostCreds })
}

func updateHostCredentials(host string, update func(HostCredentials) HostCredentials) error {
	return updateCredentials(func(creds Credentials) Credentials {
		next := maps.Clone(creds)
		key := CredentialKey(host)
		next[key] = update(creds[key])
		return next
	})
}

// updateCredentials applies update to the stored credentials under the store
// lock and saves them.
func updateCredentials(update func(Credentials) Credentials) error {
	return withStoreLock(func() error {
		creds, err := LoadCredentials()
		if err != nil {
			if !os.IsNotExist(err) {
				return fmt.Errorf("cannot update credentials: %w", err)
			}
			creds = make(Credentials)
		}
		return SaveCredentials(update(creds))
	})
}

func DeleteHostCredentials(host string) error {
	return withStoreLock(func() error {
		creds, err := LoadCredentials()
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}

		next := maps.Clone(creds)
		delete(next, CredentialKey(host))

		return SaveCredentials(next)
	})
}
