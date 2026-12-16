package cmd

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func dockerTestCI() dockerCredential {
	return dockerCredential{"tenant.pkg.example", "01ARZ3NDEKTSV4RRFFQ69G5FAV", "npfc_" + strings.Repeat("x", 43)}
}

func TestPackageDockerCI(t *testing.T) {
	c := dockerTestCI()
	for _, pair := range [][2]string{{c.host, ""}, {"", c.host}, {c.host, c.host}} {
		cred, err := dockerCI(pair[0], pair[1], c.id, c.token)
		require.NoError(t, err)
		require.Equal(t, c, cred)
	}
	for _, bad := range []dockerCredential{
		{"", c.id, c.token}, {"other.example", c.id, c.token}, {"user@host.example", c.id, c.token},
		{c.host, "unsafe\n", c.token}, {c.host, c.id, "npfd_" + strings.Repeat("x", 43)}, {c.host, c.id, c.token + "\r\n"},
	} {
		pin := ""
		if bad.host == "other.example" {
			pin = c.host
		}
		_, err := dockerCI(bad.host, pin, bad.id, bad.token)
		require.Error(t, err)
		require.NotContains(t, err.Error(), c.token)
	}
}

func TestPackageDockerPlan(t *testing.T) {
	c := dockerTestCI()
	for _, name := range []string{"npm", "pypi", "go", "cargo", "gem"} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			cmd := newPackagesDockerCommand()
			cmd.SetArgs([]string{"plan", "--ecosystem", name})
			cmd.SetOut(&out)
			require.NoError(t, cmd.Execute())
			plan, err := packageDockerPlan(name, c)
			require.NoError(t, err)
			require.Equal(t, plan.fragment()+"\n", out.String())
			require.NotContains(t, out.String(), c.token)
			require.NotContains(t, out.String(), c.id)
			require.Contains(t, out.String(), "ARG NULLIFY_PACKAGE_POLICY")
			require.Equal(t, len(plan.mounts), strings.Count(out.String(), "required=true"))
			var config string
			for _, file := range plan.mounts {
				config += file.config
				require.Contains(t, out.String(), "id=nullify-"+file.name+",target="+file.target)
			}
			require.Contains(t, config, c.host)
			if name == "go" {
				require.Contains(t, plan.command, `GOPROXY="$proxy"`)
				require.Contains(t, plan.command, `GOSUMDB="sum.golang.org ${proxy}sumdb/sum.golang.org"`)
				require.Contains(t, plan.command, "GOENV=off")
			}
			basic := base64.StdEncoding.EncodeToString([]byte(c.id + ":" + c.token))
			require.NotContains(t, out.String(), basic)
			require.True(t, strings.Contains(config, basic) || strings.Contains(config, c.token))
		})
	}
	_, err := packageDockerPlan("unknown", c)
	require.Error(t, err)
}

func TestPackageDockerReview(t *testing.T) {
	dir := t.TempDir()
	plan, err := packageDockerPlan("npm", dockerTestCI())
	require.NoError(t, err)
	opts := dockerPackageOptions{file: "Dockerfile", tag: "private.example/app:ci"}
	file := filepath.Join(dir, opts.file)
	write := func(content string) {
		t.Helper()
		require.NoError(t, os.WriteFile(file, []byte(content), 0600))
		opts.digest = fmt.Sprintf("%x", sha256.Sum256([]byte(content)))
	}
	valid := "FROM node\nCOPY package*.json ./\n" + plan.fragment() + "\n"
	write(valid)
	_, data, err := opts.reviewedInput(dir, plan)
	require.NoError(t, err)
	require.Equal(t, valid, string(data))
	for _, invalid := range []string{"FROM node\n", strings.Replace(valid, "required=true", "required=false", 1), valid + "RUN --mount=type=secret,id=extra true\n", valid + plan.fragment() + "\n"} {
		write(invalid)
		_, _, err = opts.reviewedInput(dir, plan)
		require.Error(t, err)
	}
	write(valid)
	require.NoError(t, os.WriteFile(file, []byte(valid+"RUN false\n"), 0600))
	_, _, err = opts.reviewedInput(dir, plan)
	require.Error(t, err)
	write(valid)
	require.NoError(t, os.WriteFile(file+".dockerignore", nil, 0600))
	_, _, err = opts.reviewedInput(dir, plan)
	require.Error(t, err)
	opts.file = "../Dockerfile"
	_, _, err = opts.reviewedInput(dir, plan)
	require.Error(t, err)
}

func TestPackageDockerGateway(t *testing.T) {
	for _, tc := range []struct {
		name              string
		change            string
		controlled, allow bool
	}{
		{"explicit permission", "", true, true},
		{"disabled", "disabled", false, false},
		{"old gateway", "missing", true, false},
		{"different device revision", "changed", true, false},
		{"standalone CI", "missing", false, true},
		{"no enforcement", "monitor", false, false},
		{"no revision", "revision", false, false},
		{"wrong identity", "name", false, false},
		{"bad reply", "invalid", false, false},
		{"denial", "denied", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := dockerTestCI()
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				id, token, ok := r.BasicAuth()
				if !ok || id != c.id || token != c.token || r.URL.Path != "/device/explain" || r.URL.Query().Get("version") != "v1.0.0" || r.URL.Query().Get("name") != "nullify-pkgfirewall-canary" || r.URL.Query().Get("ecosystem") != "go" {
					t.Error("wrong policy request")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				reply := map[string]any{"ecosystem": "go", "name": "nullify-pkgfirewall-canary", "version": "v1.0.0", "rule": "canary", "action": "block", "enforced": true, "policy_revision": 42, "docker_enabled": true}
				switch tc.change {
				case "disabled":
					reply["docker_enabled"] = false
				case "missing":
					delete(reply, "docker_enabled")
				case "changed":
					reply["policy_revision"] = 43
				case "monitor":
					reply["enforced"] = false
				case "revision":
					delete(reply, "policy_revision")
				case "name":
					reply["name"] = "another"
				case "invalid":
					_, _ = w.Write([]byte(c.token))
					return
				case "denied":
					http.Error(w, c.token, http.StatusUnauthorized)
					return
				}
				_ = json.NewEncoder(w).Encode(reply)
			}))
			defer srv.Close()
			c.host = strings.TrimPrefix(srv.URL, "https://")
			var machineRevision int64
			if tc.controlled {
				machineRevision = 42
			}
			got, err := dockerGatewayRevision(t.Context(), srv.Client(), c, "go", machineRevision)
			if tc.allow {
				require.NoError(t, err)
				require.Equal(t, int64(42), got)
			} else {
				require.Error(t, err)
				require.NotContains(t, err.Error(), c.token)
			}
		})
	}
}

func TestPackageDockerEnvironment(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	temp := t.TempDir()
	t.Setenv("DOCKER_HOST", "")
	t.Setenv("DOCKER_CONFIG", dir)
	_, err = (dockerBuilder{}).environment(temp, dir)
	require.ErrorContains(t, err, "outside the build context")
	t.Setenv("DOCKER_CONFIG", temp)
	_, err = (dockerBuilder{locked: true}).environment(temp, dir)
	require.ErrorContains(t, err, "default builder")
	t.Setenv("DOCKER_HOST", "tcp://builder.example:2375")
	t.Setenv("DOCKER_TLS_VERIFY", "")
	_, err = (dockerBuilder{}).environment(temp, dir)
	require.ErrorContains(t, err, "verified TLS")
	t.Setenv("DOCKER_TLS_VERIFY", "1")
	t.Setenv("NULLIFY_PKG_TOKEN", "do-not-pass")
	t.Setenv("BUILDX_CONFIG", dir)
	env, err := (dockerBuilder{}).environment(temp, dir)
	require.NoError(t, err)
	require.NotContains(t, env, "NULLIFY_PKG_TOKEN=do-not-pass")
	require.NotContains(t, env, "BUILDX_CONFIG="+dir)
	require.Contains(t, env, "DOCKER_CONFIG="+temp)
}
