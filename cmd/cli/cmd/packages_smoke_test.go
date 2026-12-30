//go:build !windows

package cmd

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nullify-platform/cli/internal/agenthook"
	"github.com/stretchr/testify/require"
)

func TestPackageCommands(t *testing.T) {
	if os.Getenv("NULLIFY_TEST_PACKAGE_COMMAND") == "child" {
		rootCmd.SetArgs(os.Args[3:])
		if err := Execute(); err != nil {
			os.Exit(ExitCodeForError(err))
		}
		return
	}
	const canary = "nullify-pkgfirewall-canary"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/pkgfirewall/exception-requests/explain" {
			http.NotFound(w, r)
			return
		}
		q := r.URL.Query()
		action, rule := "allow", ""
		if q.Get("name") == canary || q.Get("name") == "example.com/"+canary {
			action, rule = "block", "canary"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"ecosystem": q.Get("ecosystem"), "name": q.Get("name"), "packageVersion": q.Get("version"), "action": action, "rule": rule})
	}))
	defer srv.Close()
	dir := t.TempDir()
	ca := filepath.Join(dir, "test.pem")
	require.NoError(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600))
	for name, content := range map[string]string{
		"package.json":      `{"dependencies":{"ok":"1.0.0"}}`,
		"package-lock.json": `{"lockfileVersion":3,"packages":{"node_modules/nullify-pkgfirewall-canary":{"version":"1.0.0"}}}`,
		"requirements.txt":  canary + "==1.0.0\n",
	} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0600))
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "npm"), []byte("#!/bin/sh\ntest -z \"$NULLIFY_TOKEN\" || exit 38\necho delegated \"$@\"\nexit 37\n"), 0700))
	binary, err := os.Executable()
	require.NoError(t, err)
	run := func(input string, args ...string) (int, string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), binary, append([]string{"-test.run=^TestPackageCommands$", "--", "packages"}, args...)...)
		cmd.Dir = dir
		cmd.Env = []string{"NULLIFY_TEST_PACKAGE_COMMAND=child", "PATH=" + dir, "HOME=" + dir, "NULLIFY_TOKEN=fixture", "NULLIFY_GITHUB_OWNER_ID=123", "NULLIFY_CA_BUNDLE=" + ca, "NULLIFY_HOST=" + srv.URL}
		cmd.Stdin = strings.NewReader(input)
		var output bytes.Buffer
		cmd.Stdout, cmd.Stderr = &output, &output
		err := cmd.Run()
		if err != nil {
			var exit *exec.ExitError
			require.ErrorAs(t, err, &exit)
			return exit.ExitCode(), output.String()
		}
		return 0, output.String()
	}
	for _, kind := range []string{"claude-code", "codex", "cursor"} {
		for _, command := range []string{"npm install " + canary + "@1.0.0", "npm ci", "pip install -r requirements.txt"} {
			payload, err := json.Marshal(map[string]any{"tool_name": "Bash", "cwd": dir, "command": command, "tool_input": map[string]string{"command": command}})
			require.NoError(t, err)
			code, out := run(string(payload), "check", "--hook", kind)
			require.Contains(t, out, "canary", kind+" "+command)
			switch kind {
			case "claude-code":
				require.Equal(t, agenthook.BlockExit, code, out)
			case "codex":
				require.Equal(t, 0, code, out)
				require.Contains(t, out, `"permissionDecision":"deny"`)
			case "cursor":
				require.Equal(t, 0, code, out)
				require.Contains(t, out, `"permission":"deny"`)
			}
		}
	}
	code, out := run("", "run", "--", "npm", "ci")
	require.Equal(t, 1, code, out)
	require.NotContains(t, out, "delegated")
	require.Contains(t, out, "canary")
	code, out = run("", "run", "--", "npm", "install", "ok@1.0.0")
	require.Equal(t, 37, code, out)
	require.Contains(t, out, "delegated install ok@1.0.0")

	for _, args := range [][]string{
		{"go", "mod", "download", "example.com/ok@v1.0.0"},
		{"cargo", "install", "ok", "--version", "1.0.0"},
		{"gem", "install", "ok", "-v", "1.0.0"},
		{"bundle", "add", "ok", "--version", "1.0.0"},
	} {
		require.NoError(t, os.Link(filepath.Join(dir, "npm"), filepath.Join(dir, args[0])))
		versionFlag := "--version"
		if args[0] == "go" {
			versionFlag = "version"
		}
		code, out = run("", "run", "--", args[0], versionFlag)
		require.Equal(t, 37, code, out)
		code, out = run("", append([]string{"run", "--"}, args...)...)
		require.Equal(t, 37, code, out)
		require.Contains(t, out, "delegated "+strings.Join(args[1:], " "))
		for i, arg := range args {
			args[i] = strings.Replace(arg, "ok", canary, 1)
		}
		code, out = run("", append([]string{"run", "--"}, args...)...)
		require.Equal(t, 1, code, out)
		require.Contains(t, out, "canary")
		require.NotContains(t, out, "delegated")
	}

	sub := filepath.Join(dir, "sub")
	require.NoError(t, os.Mkdir(sub, 0700))
	for _, file := range []string{"package.json", "package-lock.json"} {
		require.NoError(t, os.Rename(filepath.Join(dir, file), filepath.Join(sub, file)))
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"dependencies":{"ok":"^1.0.0"}}`), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{"lockfileVersion":3,"packages":{"node_modules/ok":{"version":"1.0.0"}}}`), 0600))
	code, out = run("", "run", "--", "npm", "--prefix", "sub", "ci")
	require.Equal(t, 1, code, out)
	require.Contains(t, out, "canary")
	require.NotContains(t, out, "delegated")
	code, out = run("", "run", "--", "npm", "ci")
	require.Equal(t, 37, code, out)
	require.Contains(t, out, "delegated ci")
}
