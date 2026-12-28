//go:build !windows

package cmd

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/gitfirewall"
	"github.com/nullify-platform/cli/internal/localfirewall"
	"github.com/nullify-platform/cli/internal/managed"
	"github.com/oklog/ulid/v2"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestGitFixtureHook(t *testing.T) {
	endpoint := os.Getenv("GIT_PROOF_ENDPOINT")
	if endpoint == "" {
		return
	}
	require.True(t, strings.HasPrefix(endpoint, "https://127.0.0.1:"))
	t.Setenv("PATH", localfirewall.BinDir(os.Getenv("HOME"))+string(os.PathListSeparator)+os.Getenv("PATH"))
	addr := strings.TrimPrefix(endpoint, "https://")
	der, err := os.ReadFile(os.Getenv("GIT_PROOF_CERT"))
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	http.DefaultTransport = &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != addr {
				return nil, errors.New("unexpected fixture host")
			}
			return (&net.Dialer{}).DialContext(ctx, network, address)
		},
	}
	args := os.Args
	for len(args) > 0 && args[0] != "--" {
		args = args[1:]
	}
	require.GreaterOrEqual(t, len(args), 3)
	require.Equal(t, "git", args[1])
	cmd, _, err := rootCmd.Find([]string{"git"})
	require.NoError(t, err)
	require.NoError(t, cmd.ParseFlags(args[2:]))
	cmd.SetContext(t.Context())
	managedSettings = &managed.Settings{Files: []string{"fixture"}, Host: endpoint, Org: "acme", RequiredGuardrails: managed.Guardrails{GitHooks: []string{"pre-push"}}}
	require.NoError(t, pinManagedScope(managedSettings, ""))
	stubOrgList(t, func(string) (auth.OrgList, error) {
		return auth.OrgList{Orgs: []auth.Org{{Name: "acme", Provider: "github", Key: "githubOwnerId", ID: "17", Host: host}}}, nil
	})
	if args[2] == "check-receive" {
		require.NotEmpty(t, os.Getenv("GIT_QUARANTINE_PATH"))
		t.Setenv("NULLIFY_TOKEN", "fixture-server")
	} else {
		require.Empty(t, os.Getenv("NULLIFY_TOKEN"))
		require.NoError(t, auth.SaveHostCredentials(host, auth.HostCredentials{AccessToken: "fixture-user", RefreshToken: "fixture-refresh", ExpiresAt: time.Now().Add(time.Hour).Unix()}))
	}
	if err := runGitCommand(cmd, cmd.Flags().Args()); err != nil {
		t.Fatal(err)
	}
}

func TestGitLocalPushAndReceive(t *testing.T) {
	dir := t.TempDir()
	work, bare := filepath.Join(dir, "work"), filepath.Join(dir, "server.git")
	resetCommandFlags(t)
	prevSettings, prevOrg, prevBundle := managedSettings, orgFlag, caBundle
	t.Cleanup(func() { managedSettings, orgFlag, caBundle = prevSettings, prevOrg, prevBundle })
	managedSettings, orgFlag, caBundle = nil, "", ""
	for _, key := range []string{"NULLIFY_TOKEN", "NULLIFY_HOST", "NULLIFY_CA_BUNDLE", "NULLIFY_ORG", "NULLIFY_GITHUB_OWNER_ID", "GITHUB_ACTIONS", "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_SSH", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES"} {
		t.Setenv(key, "")
		require.NoError(t, os.Unsetenv(key))
	}
	t.Setenv("HOME", dir)
	bin := localfirewall.BinDir(dir)
	require.NoError(t, os.MkdirAll(bin, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(bin, "git"), []byte("#!/bin/sh\nexit 93\n"), 0700))
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_TERMINAL_PROMPT", "0")
	t.Setenv("GIT_ALLOW_PROTOCOL", "ssh")
	t.Setenv("GIT_SSH_VARIANT", "ssh")
	t.Setenv("GIT_AUTHOR_EMAIL", "user@outside.example")
	t.Setenv("GIT_COMMITTER_EMAIL", "user@work.example")
	t.Setenv("GIT_PROOF_BARE", bare)
	self, err := os.Executable()
	require.NoError(t, err)
	t.Setenv("GIT_PROOF_CLI", self)
	ssh := filepath.Join(dir, "fixture-ssh")
	require.NoError(t, os.WriteFile(ssh, []byte(`#!/bin/sh
unset GIT_CONFIG_PARAMETERS GIT_CONFIG_COUNT GIT_DIR GIT_PREFIX GIT_WORK_TREE
echo started >> "$HOME/transport-started"
cd "$GIT_PROOF_BARE" || exit 1
exec git receive-pack .
`), 0700))
	t.Setenv("GIT_SSH_COMMAND", shellPath(ssh))
	hook := filepath.Join(dir, "fixture-cli")
	require.NoError(t, os.WriteFile(hook, []byte(`#!/bin/sh
exec "$GIT_PROOF_CLI" -test.run='^TestGitFixtureHook$' -- "$@"
`), 0700))
	t.Setenv("GIT_PROOF_HOOK", hook)

	const repository = "git.example.com/acme/project"
	value := "ghp_" + strings.Repeat("Ab93CdEf8Za7Tp4Qz2", 2)
	id := ulid.Make().String()
	policy := gitfirewall.Policy{
		Version: 1, Kind: "git-firewall-policy", Owners: "git.example.com/acme", Domains: "work.example",
		Destination: gitfirewall.Block, Author: gitfirewall.Block, Committer: gitfirewall.Block, Secrets: gitfirewall.Block,
		Signatures: gitfirewall.Off, ProtectedRefs: gitfirewall.Block, Automation: gitfirewall.Block,
		Dependencies: gitfirewall.Off, Packages: gitfirewall.Off, Integrity: gitfirewall.Off, Incomplete: gitfirewall.Block,
	}
	var mu sync.Mutex
	var pending, approved, consumed, triaged, serverChecked, pushSecretRecorded bool
	var expectedTip string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path == "/broadcast" {
			conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{OriginPatterns: []string{"app.nullify.ai"}})
			if err != nil {
				t.Error(err)
				return
			}
			defer func() { _ = conn.CloseNow() }()
			_, raw, err := conn.Read(r.Context())
			var batch pushBatch
			if err != nil || json.Unmarshal(raw, &batch) != nil || batch.TenantID != "GitHub-17" || len(batch.Candidates) == 0 ||
				bytes.Contains(raw, []byte(value)) || bytes.Contains(raw, []byte("private-fixture.txt")) {
				t.Error("expected only scoped redacted evidence")
				return
			}
			triaged = true
			results := map[string]string{}
			for _, candidate := range batch.Candidates {
				results[candidate.ID] = "review"
			}
			reply, _ := json.Marshal(pushReply{Action: pushTriageAction, RequestID: batch.RequestID, TenantID: batch.TenantID, Results: results})
			if err := conn.Write(r.Context(), websocket.MessageText, reply); err != nil {
				t.Error(err)
			}
			return
		}
		token := r.Header.Get("Authorization")
		if (token != "Bearer fixture-user" && token != "Bearer fixture-server") || r.URL.Query().Get("githubOwnerId") != "17" {
			http.Error(w, "bad fixture auth", http.StatusForbidden)
			return
		}
		if r.URL.Path == "/admin/git-firewall/policy" && r.Method == "GET" {
			if token == "Bearer fixture-server" {
				serverChecked = true
			}
			if err := json.NewEncoder(w).Encode(map[string]any{"revision": 7, "policy": policy}); err != nil {
				t.Error(err)
			}
			return
		}
		if r.URL.Path == "/admin/git-firewall/events" && r.Method == http.MethodPost {
			var event gitfirewall.Event
			if err := json.NewDecoder(r.Body).Decode(&event); err != nil {
				t.Error(err)
				http.Error(w, "bad event", http.StatusBadRequest)
				return
			}
			if event.Command == "push" && event.Rule == "secrets" && event.Action == "block" && event.Repository == repository {
				pushSecretRecorded = true
				if strings.Contains(event.Summary, value) {
					t.Error("event contains the synthetic secret")
				}
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		var body struct {
			Repository string               `json:"repository"`
			Revision   int                  `json:"revision"`
			Rules      []string             `json:"rules"`
			Refs       []gitfirewall.Update `json:"refs"`
			Reason     string               `json:"reason"`
			RequestID  string               `json:"requestId"`
		}
		if token != "Bearer fixture-user" || r.Method != "POST" || json.NewDecoder(r.Body).Decode(&body) != nil || body.Repository != repository || body.Revision != 7 || len(body.Rules) != 1 || body.Rules[0] != "author" ||
			len(body.Refs) != 1 || body.Refs[0].Ref != "refs/heads/topic" || body.Refs[0].New != expectedTip || body.Refs[0].Old != strings.Repeat("0", len(expectedTip)) {
			http.Error(w, "bad fixture scope", 400)
			return
		}
		now := time.Now()
		reply := map[string]any{"id": id, "status": "pending", "requestedBy": "developer", "expiresAt": now.Add(time.Minute), "refs": body.Refs, "rules": body.Rules, "repository": repository, "revision": 7}
		switch r.URL.Path {
		case "/admin/git-firewall/requests":
			if body.Reason != "contractor" || body.RequestID != "" {
				http.Error(w, "bad reason", 400)
				return
			}
			pending = true
		case "/admin/git-firewall/requests/consume":
			if !pending || !approved || consumed || body.RequestID != id {
				http.Error(w, "unavailable", http.StatusConflict)
				return
			}
			consumed = true
			reply["status"], reply["consumedAt"], reply["decidedBy"] = "consumed", now, "admin"
		default:
			http.NotFound(w, r)
			return
		}
		if err := json.NewEncoder(w).Encode(reply); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	t.Setenv("GIT_PROOF_ENDPOINT", server.URL)
	certPath := filepath.Join(dir, "fixture.der")
	require.NoError(t, os.WriteFile(certPath, server.Certificate().Raw, 0600))
	t.Setenv("GIT_PROOF_CERT", certPath)
	git := func(cwd string, args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), "git", append([]string{"-C", cwd, "-c", "user.name=Test"}, args...)...).CombinedOutput()
		require.NoError(t, err, string(out))
		return strings.TrimSpace(string(out))
	}
	git(dir, "init", "-q", "--bare", bare)
	git(dir, "init", "-q", work)
	git(work, "remote", "add", "origin", "ssh://git@"+repository+".git")
	git(work, "commit", "-qm", "base", "--allow-empty")
	tip := git(work, "rev-parse", "HEAD")
	mu.Lock()
	expectedTip = tip
	mu.Unlock()
	push := func(request bool, approval string) (string, error) {
		cmd := &cobra.Command{}
		cmd.Flags().Bool("request-approval", request, "")
		cmd.Flags().String("approval", approval, "")
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetIn(strings.NewReader("contractor\n"))
		err := launchNativeGit(t.Context(), cmd, []string{"--no-pager", "-C", work, "-c", "core.quotepath=false", "push", "--porcelain", "-u", "origin", "HEAD:refs/heads/topic"}, hook)
		return out.String(), err
	}
	git(work, "remote", "set-url", "--add", "--push", "origin", "ssh://git@"+repository+".git")
	git(work, "remote", "set-url", "--add", "--push", "origin", "ssh://git@git.example.com/forbidden/project.git")
	out, err := push(false, "")
	require.Error(t, err)
	require.Contains(t, out, "[destination]")
	require.NoFileExists(t, filepath.Join(dir, "transport-started"))
	git(work, "config", "--unset-all", "remote.origin.pushurl")
	git(work, "config", "url.ssh://git@git.example.com/forbidden/.pushInsteadOf", "ssh://git@git.example.com/acme/")
	out, err = push(false, "")
	require.Error(t, err)
	require.Contains(t, out, "[destination]")
	require.NoFileExists(t, filepath.Join(dir, "transport-started"))
	git(work, "config", "--unset-all", "url.ssh://git@git.example.com/forbidden/.pushInsteadOf")
	out, err = push(false, "")
	require.Error(t, err)
	require.Contains(t, out, "[author]")
	require.FileExists(t, filepath.Join(dir, "transport-started"))
	out, err = push(true, "")
	require.Error(t, err)
	require.Contains(t, out, id)
	_, err = push(false, id)
	require.Error(t, err)
	require.Empty(t, git(bare, "for-each-ref"))
	mu.Lock()
	approved = true
	mu.Unlock()
	out, err = push(false, id)
	require.NoError(t, err, out)
	require.Equal(t, tip, git(bare, "rev-parse", "refs/heads/topic"))
	git(bare, "config", "--local", "nullify.repository", "https://"+repository+".git")
	require.NoError(t, os.WriteFile(filepath.Join(bare, "hooks", "pre-receive"), []byte("#!/bin/sh\nexec \"$GIT_PROOF_HOOK\" git check-receive\n"), 0700))
	t.Setenv("GIT_AUTHOR_EMAIL", "user@work.example")
	file := filepath.Join(work, "private-fixture.txt")
	require.NoError(t, os.WriteFile(file, []byte("github_token = \""+value+"\"\n"), 0600))
	git(work, "add", "-A")
	git(work, "commit", "-qm", "temporary file")
	require.NoError(t, os.Remove(file))
	git(work, "add", "-A")
	git(work, "commit", "-qm", "remove file")
	require.Empty(t, git(work, "diff", tip, "HEAD"))
	out, err = push(false, "")
	require.Error(t, err)
	require.Contains(t, out, "[secrets]")
	require.NotContains(t, out, value)
	require.Equal(t, tip, git(bare, "rev-parse", "refs/heads/topic"))
	mu.Lock()
	recorded := pushSecretRecorded
	mu.Unlock()
	require.True(t, recorded, "the client must report the blocked push")

	blocked, err := exec.CommandContext(t.Context(), "git", "-C", work, "push", "origin", "HEAD:refs/heads/topic").CombinedOutput()
	require.Error(t, err)
	require.Contains(t, string(blocked), "[secrets]")
	require.NotContains(t, string(blocked), value)
	require.Equal(t, tip, git(bare, "rev-parse", "refs/heads/topic"))
	git(work, "checkout", "-q", "-b", "clean", tip)
	git(work, "commit", "-qm", "safe", "--allow-empty")
	git(work, "push", "origin", "HEAD:refs/heads/clean")
	require.Equal(t, git(work, "rev-parse", "HEAD"), git(bare, "rev-parse", "refs/heads/clean"))
	mu.Lock()
	defer mu.Unlock()
	require.True(t, pending && consumed && triaged && serverChecked)
}
