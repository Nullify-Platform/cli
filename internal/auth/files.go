package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/nullify-platform/cli/internal/statefile"
)

const maxAuthBytes = 4 << 20

type authFile struct {
	path  func() (string, error)
	value any
}

func saveAuthFiles(files ...authFile) error {
	if err := ensureConfigDir(); err != nil {
		return err
	}

	paths := make([]string, len(files))
	data := make([][]byte, len(files))
	for i, file := range files {
		path, err := file.path()
		if err != nil {
			return err
		}
		raw, err := json.MarshalIndent(file.value, "", "  ")
		if err != nil {
			return err
		}
		if err := statefile.CheckWrite(path, raw, maxAuthBytes); err != nil {
			return err
		}
		paths[i], data[i] = path, raw
	}

	for i, path := range paths {
		if err := statefile.Replace(path, data[i], maxAuthBytes); err != nil {
			return fmt.Errorf("save %s: %w", path, err)
		}
	}
	return nil
}

func credentialsForUpdate() (Credentials, error) {
	creds, err := LoadCredentials()
	if errors.Is(err, os.ErrNotExist) {
		return Credentials{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("cannot update credentials: %w", err)
	}
	return creds, nil
}

func saveLogin(host string, update func(Credentials, Hosts)) error {
	return withStoreLock(func() error {
		creds, err := credentialsForUpdate()
		if err != nil {
			return err
		}
		hosts, err := LoadHosts()
		if err != nil {
			return err
		}
		update(creds, hosts)
		files := []authFile{{credentialsPath, creds}, {hostsPath, hosts}}
		if host == "" {
			return saveAuthFiles(files...)
		}
		cfg, err := configForUpdate()
		if err != nil {
			return err
		}
		cfg.Host = host
		return saveAuthFiles(append(files, authFile{configPath, cfg})...)
	})
}
