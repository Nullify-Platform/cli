package managed

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

var projectConfigs = map[string][]string{
	"npm":   {".npmrc", ".pnpmrc", ".yarnrc", ".yarnrc.yml", ".yarnrc.yaml", "bunfig.toml", "pnpm-workspace.yaml"},
	"pypi":  {"pip.conf", "pip.ini", "pyproject.toml", "uv.toml", ".env"},
	"conda": {".condarc", ".mambarc", "condarc", "environment.yml", "environment.yaml"},
}

var errProjectSource = errors.New("project package source cannot be verified. Remove registry overrides and use the enrolled gateway")

// CheckProjectSources refuses local registry overrides before the manager starts.
func CheckProjectSources(dir, home, ecosystem string) error {
	files := projectConfigs[ecosystem]
	if !filepath.IsAbs(dir) || !filepath.IsAbs(home) || len(files) == 0 {
		return errProjectSource
	}
	for depth := 0; filepath.Dir(dir) != dir; depth++ {
		if depth >= 64 {
			return errProjectSource
		}
		for _, name := range files {
			if dir == home && name != "pyproject.toml" && name != ".env" && name != "pnpm-workspace.yaml" {
				continue
			}
			if !safeProjectConfig(filepath.Join(dir, name), name) {
				return errProjectSource
			}
		}
		dir = filepath.Dir(dir)
	}
	if ecosystem == "pypi" {
		if venv := os.Getenv("VIRTUAL_ENV"); venv != "" {
			for _, name := range []string{"pip.conf", "pip.ini"} {
				if !filepath.IsAbs(venv) || !safeProjectConfig(filepath.Join(venv, name), name) {
					return errProjectSource
				}
			}
		}
	}
	return nil
}

func safeProjectConfig(file, name string) bool {
	info, err := os.Lstat(file)
	if errors.Is(err, fs.ErrNotExist) {
		return true
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxFileBytes {
		return false
	}
	f, err := os.Open(file)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil || len(data) > maxFileBytes || bytes.IndexByte(data, 0) >= 0 {
		return false
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.ToLower(strings.TrimSpace(line))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		switch name {
		case "pyproject.toml":
			if strings.Contains(line, "tool.uv.index") || strings.Contains(line, "tool.uv.sources") || strings.Contains(line, "tool.poetry.source") || strings.Contains(line, "index-url") || strings.Contains(line, "find-links") {
				return false
			}
		case ".env":
			if strings.HasPrefix(line, "uv_") || strings.HasPrefix(line, "pip_") {
				return false
			}
		default:
			for _, key := range []string{"registry", "index-url", "find-links", "channel", "proxy", "https:", "http:", "yarnpath", "npmregistries", "trusted-host", "strict-ssl", "[[index]]"} {
				if strings.Contains(line, key) {
					return false
				}
			}
		}
	}
	return true
}
