package lib

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExtractRepoName(t *testing.T) {
	tests := []struct {
		name      string
		remoteURL string
		want      string
	}{
		{
			name:      "SSH format",
			remoteURL: "git@github.com:nullify-platform/cli.git",
			want:      "cli",
		},
		{
			name:      "SSH format without .git",
			remoteURL: "git@github.com:nullify-platform/cli",
			want:      "cli",
		},
		{
			name:      "HTTPS format",
			remoteURL: "https://github.com/nullify-platform/cli.git",
			want:      "cli",
		},
		{
			name:      "HTTPS format without .git",
			remoteURL: "https://github.com/nullify-platform/cli",
			want:      "cli",
		},
		{
			name:      "SSH with nested path",
			remoteURL: "git@github.com:org/subgroup/repo.git",
			want:      "repo",
		},
		{
			name:      "HTTPS with nested path",
			remoteURL: "https://gitlab.com/org/subgroup/repo.git",
			want:      "repo",
		},
		{
			name:      "just a name",
			remoteURL: "my-repo",
			want:      "my-repo",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ExtractRepoName(tt.remoteURL)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestExtractRepoOwner(t *testing.T) {
	tests := []struct {
		name      string
		remoteURL string
		want      string
	}{
		{"GitHub SSH", "git@github.com:acme-web/api.git", "acme-web"},
		{"GitHub SSH without .git", "git@github.com:acme-payments/web", "acme-payments"},
		{"GitHub HTTPS", "https://github.com/nullify-platform/cli.git", "nullify-platform"},
		{"GitHub HTTPS with credentials", "https://x-access-token:abc@github.com/acme/repo.git", "acme"},
		{"ssh scheme", "ssh://git@github.com/acme/repo.git", "acme"},
		{"ssh scheme with port", "ssh://git@github.com:22/acme/repo.git", "acme"},
		{"GitLab nested group", "https://gitlab.com/group/subgroup/repo.git", "group"},
		{"Bitbucket HTTPS with user", "https://jane@bitbucket.org/workspace/repo.git", "workspace"},
		{"Azure DevOps HTTPS", "https://dev.azure.com/contoso/project/_git/repo", "contoso"},
		{"Azure DevOps SSH", "git@ssh.dev.azure.com:v3/contoso/project/repo", "contoso"},
		{"Azure DevOps old host", "https://contoso.visualstudio.com/project/_git/repo", "contoso"},
		{"Bitbucket Data Center HTTPS", "https://bitbucket.example.com/scm/PROJ/repo.git", "PROJ"},
		{"just a name", "my-repo", ""},
		{"local path", "/srv/git/repo.git", ""},
		{"host only", "https://github.com/", ""},
		{"owner without repo", "https://github.com/acme", ""},
		{"empty", "", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, ExtractRepoOwner(tt.remoteURL))
		})
	}
}

func TestParseRepoFromGitConfigStillReadsOrigin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config")
	config := "[core]\n\tbare = false\n[remote \"upstream\"]\n\turl = git@github.com:other/fork.git\n" +
		"[remote \"origin\"]\n\turl = git@github.com:acme/widgets.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
	require.NoError(t, os.WriteFile(path, []byte(config), 0600))

	require.Equal(t, "widgets", ParseRepoFromGitConfig(path))
	require.Equal(t, "acme", ExtractRepoOwner(OriginURL(path)))
}

// A globex-web checkout picks globex-web whether it is a plain clone, a
// linked worktree or a submodule: in the last two .git is a file naming the
// real git dir, and a worktree's remote lives in its main repository's config.
func TestDetectOwnerFromGitInWorktreesAndSubmodules(t *testing.T) {
	root := t.TempDir()
	writeConfig := func(dir, owner string) {
		require.NoError(t, os.MkdirAll(dir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "config"),
			[]byte("[remote \"origin\"]\n\turl = git@github.com:"+owner+"/app.git\n"), 0o600))
	}

	clone := filepath.Join(root, "clone")
	writeConfig(filepath.Join(clone, ".git"), "globex-web")

	main := filepath.Join(root, "main")
	writeConfig(filepath.Join(main, ".git"), "globex-web")
	wtGitDir := filepath.Join(main, ".git", "worktrees", "feature")
	require.NoError(t, os.MkdirAll(wtGitDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(wtGitDir, "commondir"), []byte("../..\n"), 0o600))
	worktree := filepath.Join(root, "feature")
	require.NoError(t, os.MkdirAll(worktree, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(worktree, ".git"), []byte("gitdir: "+wtGitDir+"\n"), 0o600))

	super := filepath.Join(root, "super")
	writeConfig(filepath.Join(super, ".git"), "globex-ops")
	writeConfig(filepath.Join(super, ".git", "modules", "sub"), "globex-web")
	sub := filepath.Join(super, "sub")
	require.NoError(t, os.MkdirAll(filepath.Join(sub, "pkg"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(sub, ".git"), []byte("gitdir: ../.git/modules/sub\n"), 0o600))

	for _, dir := range []string{clone, worktree, filepath.Join(sub, "pkg")} {
		t.Chdir(dir)
		require.Equal(t, "globex-web", DetectOwnerFromGit(), dir)
		require.Equal(t, "app", DetectRepoFromGit(), dir)
		require.Equal(t, "globex-web/app", DetectRepoFullNameFromGit(), dir)
	}
}

func TestExtractRepoFullName(t *testing.T) {
	tests := []struct {
		name      string
		remoteURL string
		want      string
	}{
		{name: "SSH", remoteURL: "git@github.com:nullify-platform/cli.git", want: "nullify-platform/cli"},
		{name: "HTTPS", remoteURL: "https://github.com/nullify-platform/cli.git", want: "nullify-platform/cli"},
		{name: "HTTPS with a token", remoteURL: "https://x-access-token:abc@github.com/nullify-platform/cli", want: "nullify-platform/cli"},
		{name: "SSH URL", remoteURL: "ssh://git@github.com/nullify-platform/cli.git", want: "nullify-platform/cli"},
		{name: "nested GitLab group", remoteURL: "https://gitlab.com/group/sub/cli.git", want: "group/sub/cli"},
		{name: "Bitbucket Cloud with a user", remoteURL: "https://jane@bitbucket.org/workspace/cli.git", want: "workspace/cli"},
		{name: "Bitbucket Data Center HTTPS", remoteURL: "https://bitbucket.example.com/scm/PROJ/cli.git", want: "PROJ/cli"},
		{name: "Bitbucket Data Center HTTPS with a context path", remoteURL: "https://git.example.com/bitbucket/scm/PROJ/cli.git", want: "PROJ/cli"},
		{name: "Bitbucket Data Center SSH", remoteURL: "ssh://git@bitbucket.example.com:7999/PROJ/cli.git", want: "PROJ/cli"},
		{name: "Bitbucket Data Center personal repository", remoteURL: "https://bitbucket.example.com/scm/~jane/cli.git", want: "~jane/cli"},
		{name: "Azure DevOps HTTPS", remoteURL: "https://contoso@dev.azure.com/contoso/My%20Project/_git/cli", want: "My Project/cli"},
		{name: "Azure DevOps SSH", remoteURL: "git@ssh.dev.azure.com:v3/contoso/project/cli", want: "project/cli"},
		{name: "Azure DevOps old host", remoteURL: "https://contoso.visualstudio.com/DefaultCollection/project/_git/cli", want: "project/cli"},
		{name: "Azure DevOps project of the same name", remoteURL: "https://dev.azure.com/contoso/_git/cli", want: "cli/cli"},
		{name: "Azure DevOps Server", remoteURL: "https://tfs.example.com/tfs/DefaultCollection/project/_git/cli", want: "project/cli"},
		{name: "no remote", remoteURL: "", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, ExtractRepoFullName(tt.remoteURL))
		})
	}
}

func TestReadGitFile(t *testing.T) {
	tests := []struct {
		name    string
		create  func(dir, path string) error
		want    []byte
		wantErr error
	}{
		{name: "a regular file", create: func(_, path string) error { return os.WriteFile(path, []byte("ref: refs/heads/main\n"), 0o600) },
			want: []byte("ref: refs/heads/main\n")},
		{name: "a missing file", create: func(string, string) error { return nil }, wantErr: fs.ErrNotExist},
		{name: "a link to a regular file", create: func(dir, path string) error {
			if err := os.WriteFile(filepath.Join(dir, "target"), []byte("x"), 0o600); err != nil {
				return err
			}
			return os.Symlink(filepath.Join(dir, "target"), path)
		}, wantErr: ErrGitFile},
		{name: "a file larger than the limit", create: func(_, path string) error {
			return os.WriteFile(path, []byte(strings.Repeat("x", maxGitFileBytes+1)), 0o600)
		}, wantErr: ErrGitFile},
		{name: "a folder", create: func(_, path string) error { return os.Mkdir(path, 0o755) }, wantErr: ErrGitFile},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "HEAD")
			require.NoError(t, tt.create(dir, path))

			got, err := ReadGitFile(path)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestReadLinkedGitFile(t *testing.T) {
	tests := []struct {
		name    string
		create  func(dir, path string) error
		want    []byte
		wantErr error
	}{
		{name: "a link to a regular file", create: func(dir, path string) error {
			if err := os.WriteFile(filepath.Join(dir, "target"), []byte("[core]\n"), 0o600); err != nil {
				return err
			}
			return os.Symlink(filepath.Join(dir, "target"), path)
		}, want: []byte("[core]\n")},
		{name: "a link to a folder", create: func(dir, path string) error {
			if err := os.Mkdir(filepath.Join(dir, "target"), 0o755); err != nil {
				return err
			}
			return os.Symlink(filepath.Join(dir, "target"), path)
		}, wantErr: ErrGitFile},
		{name: "a link to a file larger than the limit", create: func(dir, path string) error {
			if err := os.WriteFile(filepath.Join(dir, "target"), []byte(strings.Repeat("x", maxGitFileBytes+1)), 0o600); err != nil {
				return err
			}
			return os.Symlink(filepath.Join(dir, "target"), path)
		}, wantErr: ErrGitFile},
		{name: "a broken link", create: func(dir, path string) error { return os.Symlink(filepath.Join(dir, "missing"), path) },
			wantErr: fs.ErrNotExist},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "config")
			require.NoError(t, tt.create(dir, path))

			got, err := ReadLinkedGitFile(path)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestGitDirs(t *testing.T) {
	tests := []struct {
		name       string
		files      map[string]string
		dotGit     string
		wantGitDir string
		wantCommon string
		wantOK     bool
	}{
		{name: "a plain clone", files: map[string]string{"repo/.git/config": ""}, dotGit: "repo/.git",
			wantGitDir: "/repo/.git", wantCommon: "/repo/.git", wantOK: true},
		{name: "a linked worktree", files: map[string]string{
			"main/.git/worktrees/wt/commondir": "../..\n", "wt/.git": "gitdir: ../main/.git/worktrees/wt\n"},
			dotGit: "wt/.git", wantGitDir: "/main/.git/worktrees/wt", wantCommon: "/main/.git", wantOK: true},
		{name: "a submodule", files: map[string]string{"super/.git/modules/sub/config": "", "super/sub/.git": "gitdir: ../.git/modules/sub\n"},
			dotGit: "super/sub/.git", wantGitDir: "/super/.git/modules/sub", wantCommon: "/super/.git/modules/sub", wantOK: true},
		{name: "a .git file that names no folder", files: map[string]string{"repo/.git": "not a git file\n"}, dotGit: "repo/.git"},
		{name: "no .git", files: map[string]string{"repo/a.txt": ""}, dotGit: "repo/.git"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			for name, content := range tt.files {
				require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0o755))
				require.NoError(t, os.WriteFile(filepath.Join(root, name), []byte(content), 0o600))
			}

			gitDir, commonDir, ok := GitDirs(filepath.Join(root, tt.dotGit))

			require.Equal(t, tt.wantOK, ok)
			require.Equal(t, []string{tt.wantGitDir, tt.wantCommon},
				[]string{filepath.ToSlash(strings.TrimPrefix(gitDir, root)), filepath.ToSlash(strings.TrimPrefix(commonDir, root))})
		})
	}
}
