package managed

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

var projectConfigs = map[string][]string{
	"go":    {"go.mod", "go.work"},
	"cargo": {".cargo/config", ".cargo/config.toml", "Cargo.toml"},
	"gem":   {".gemrc", ".bundle/config", "Gemfile"},
	"npm":   {".npmrc", ".pnpmrc", ".yarnrc", ".yarnrc.yml", ".yarnrc.yaml", "bunfig.toml", "pnpm-workspace.yaml"},
	"pypi":  {"pip.conf", "pip.ini", "pyproject.toml", "uv.toml", ".env"},
	"conda": {".condarc", ".mambarc", "condarc", "environment.yml", "environment.yaml"},
}

var errProjectSource = errors.New("project package source cannot be verified. Remove registry overrides and use the enrolled gateway")

// CheckProjectSources refuses local registry overrides before the manager starts.
func CheckProjectSources(dir, home, ecosystem string) error {
	return CheckManagerSources(dir, home, ecosystem, "", "")
}

// CheckManagerSources checks the project files that can change a managed command's registry.
func CheckManagerSources(dir, home, ecosystem, manager, host string) error {
	files := projectConfigs[ecosystem]
	switch manager {
	case "pipenv":
		files = append(files, "Pipfile")
	case "pdm":
		files = append(files, "pdm.toml", ".pdm.toml")
	case "poetry":
		files = append(files, "poetry.toml")
	case "pixi":
		files = append(files, "pixi.toml", ".pixi/config.toml")
	case "deno":
		files = append(files, "deno.json", "deno.jsonc")
	}
	if !filepath.IsAbs(dir) || !filepath.IsAbs(home) || len(files) == 0 {
		return errProjectSource
	}
	for depth := 0; filepath.Dir(dir) != dir; depth++ {
		if depth >= 64 {
			return errProjectSource
		}
		for _, name := range files {
			if dir == home && (name == ".npmrc" || name == ".yarnrc" || name == ".yarnrc.yml" || name == ".condarc" || name == "bunfig.toml") {
				continue
			}
			if !safeProjectConfig(filepath.Join(dir, name), name, manager, host) {
				return errProjectSource
			}
		}
		dir = filepath.Dir(dir)
	}
	if ecosystem == "pypi" {
		if venv := os.Getenv("VIRTUAL_ENV"); venv != "" {
			for _, name := range []string{"pip.conf", "pip.ini"} {
				if !filepath.IsAbs(venv) || !safeProjectConfig(filepath.Join(venv, name), name, manager, host) {
					return errProjectSource
				}
			}
		}
	}
	return nil
}

func safeProjectConfig(file, name, manager, host string) bool {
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
	if name == "pyproject.toml" && manager == "poetry" && (host == "" || PoetryGateway(data) != host) {
		return false
	}
	switch name {
	case ".cargo/config", ".cargo/config.toml", ".bundle/config", ".pixi/config.toml":
		return len(bytes.TrimSpace(data)) == 0
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.ToLower(strings.TrimSpace(line))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		switch name {
		case "go.mod", "go.work":
			if strings.HasPrefix(line, "replace") || strings.Contains(line, "=>") {
				return false
			}
		case "Cargo.toml":
			if strings.Contains(line, "registry") || strings.Contains(line, "[patch") || strings.Contains(line, "[replace") || strings.Contains(line, "://") {
				return false
			}
		case "Gemfile":
			if strings.HasPrefix(line, "source ") && (line == `source "https://rubygems.org"` || line == "source 'https://rubygems.org'") {
				continue
			}
			if strings.Contains(line, "source") || strings.Contains(line, "git:") || strings.Contains(line, "path:") || strings.Contains(line, "://") || strings.Contains(line, "eval_gemfile") {
				return false
			}
		case "Pipfile":
			if strings.Contains(line, "://") && !strings.HasSuffix(strings.ReplaceAll(line, " ", ""), `url="https://pypi.org/simple"`) {
				return false
			}
		case "pixi.toml":
			if strings.Contains(line, "://") || strings.Contains(line, "pypi-options") {
				return false
			}
		case "deno.json", "deno.jsonc":
			if strings.Contains(line, "://") || strings.Contains(line, "jsr:") || strings.Contains(line, "importmap") {
				return false
			}
		case "pyproject.toml":
			if strings.Contains(line, "tool.uv.index") || strings.Contains(line, "tool.uv.sources") || manager != "poetry" && strings.Contains(line, "tool.poetry.source") || strings.Contains(line, "tool.pdm.source") || strings.Contains(line, "index-url") || strings.Contains(line, "find-links") {
				return false
			}
		case ".env":
			if strings.HasPrefix(line, "uv_") || strings.HasPrefix(line, "pip_") || strings.HasPrefix(line, "pipenv_") || strings.HasPrefix(line, "pdm_") || strings.HasPrefix(line, "poetry_") {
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

// PoetryGateway returns the host of a project's sole primary HTTPS index.
func PoetryGateway(data []byte) string {
	var doc struct {
		Tool struct {
			Poetry struct {
				Source []struct{ Name, URL, Priority string }
			}
		}
	}
	if toml.Unmarshal(data, &doc) != nil || len(doc.Tool.Poetry.Source) != 1 {
		return ""
	}
	src := doc.Tool.Poetry.Source[0]
	u, err := url.Parse(src.URL)
	if err != nil || u.User != nil || src.Name == "" || strings.EqualFold(src.Name, "pypi") || src.Priority != "primary" || u.Host == "" || src.URL != "https://"+u.Host+"/pypi/simple/" {
		return ""
	}
	return u.Host
}
