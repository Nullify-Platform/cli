package permissions

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestFileDecisions(t *testing.T) {
	tests := []struct {
		name       string
		fixture    fixture
		tool       ToolKind
		paths      []string
		want       Behavior
		wantReason string
		wantRule   string
		wantLabels []string
	}{
		// Reads.
		{name: "read inside the project", fixture: fixture{files: map[string]string{"main.go": "package main"}},
			tool: ToolRead, paths: []string{"main.go"}, want: Allow, wantReason: "Reads inside the project folder are allowed."},
		{name: "read outside the project asks", fixture: fixture{files: map[string]string{"{home}/notes/a.txt": "x"}},
			tool: ToolRead, paths: []string{"{home}/notes/a.txt"}, want: Ask, wantReason: reasonOutside,
			wantLabels: []string{"Yes, and don't ask again for: Read(/{home}/notes/**)"}},
		{name: "read of a file in the home folder offers only the file", fixture: fixture{files: map[string]string{"{home}/notes.txt": "x"}},
			tool: ToolRead, paths: []string{"{home}/notes.txt"}, want: Ask, wantReason: reasonOutside,
			wantLabels: []string{"Yes, and don't ask again for: Read(/{home}/notes.txt)"}},
		{name: "read of a file in a settings folder offers only the file", fixture: fixture{files: map[string]string{"{home}/.config/tool.toml": "x"}},
			tool: ToolRead, paths: []string{"{home}/.config/tool.toml"}, want: Ask, wantReason: reasonOutside,
			wantLabels: []string{"Yes, and don't ask again for: Read(/{home}/.config/tool.toml)"}},
		{name: "read of a file in Library offers only the file", fixture: fixture{files: map[string]string{"{home}/Library/prefs.plist": "x"}},
			tool: ToolRead, paths: []string{"{home}/Library/prefs.plist"}, want: Ask, wantReason: reasonOutside,
			wantLabels: []string{"Yes, and don't ask again for: Read(/{home}/Library/prefs.plist)"}},
		{name: "read of a folder in a settings folder offers the folder", fixture: fixture{files: map[string]string{"{home}/.config/tool/a.toml": "x"}},
			tool: ToolRead, paths: []string{"{home}/.config/tool/a.toml"}, want: Ask, wantReason: reasonOutside,
			wantLabels: []string{"Yes, and don't ask again for: Read(/{home}/.config/tool/**)"}},
		{name: "read of the home folder offers nothing", tool: ToolRead, paths: []string{"{home}"}, want: Ask, wantReason: reasonOutside},
		{name: "read of a system folder offers nothing", tool: ToolRead, paths: []string{"/etc"}, want: Ask, wantReason: reasonOutside},
		{name: "read outside allowed by a user rule", fixture: fixture{files: map[string]string{"{home}/notes/a.txt": "x"},
			user: map[string][]string{"allow": {"Read(~/notes/**)"}}},
			tool: ToolRead, paths: []string{"{home}/notes/a.txt"}, want: Allow, wantReason: "Allowed by Read(~/notes/**)",
			wantRule: "Read(~/notes/**)"},
		{name: "sensitive file asks", fixture: fixture{files: map[string]string{".env": "A=1"}},
			tool: ToolRead, paths: []string{".env"}, want: Ask, wantReason: reasonSensitive,
			wantLabels: []string{"Yes, and don't ask again for: Read(/{root}/.env)"}},
		{name: "sensitive file in a sub folder asks", fixture: fixture{files: map[string]string{"deploy/prod.tfvars": "x"}},
			tool: ToolRead, paths: []string{"deploy/prod.tfvars"}, want: Ask, wantReason: reasonSensitive,
			wantLabels: []string{"Yes, and don't ask again for: Read(/{root}/deploy/prod.tfvars)"}},
		{name: "git folder is sensitive", fixture: fixture{files: map[string]string{".git/config": "[core]"}},
			tool: ToolRead, paths: []string{".git/config"}, want: Ask, wantReason: reasonSensitive,
			wantLabels: []string{"Yes, and don't ask again for: Read(/{root}/.git/config)"}},
		{name: "env example is not sensitive", fixture: fixture{files: map[string]string{".env.example": "A="}},
			tool: ToolRead, paths: []string{".env.example"}, want: Allow, wantReason: "Reads inside the project folder are allowed."},
		{name: "public key is not sensitive", fixture: fixture{files: map[string]string{"id_ed25519.pub": "k"}},
			tool: ToolRead, paths: []string{"id_ed25519.pub"}, want: Allow, wantReason: "Reads inside the project folder are allowed."},
		{name: "private key is sensitive", fixture: fixture{files: map[string]string{"id_ed25519": "k"}},
			tool: ToolRead, paths: []string{"id_ed25519"}, want: Ask, wantReason: reasonSensitive,
			wantLabels: []string{"Yes, and don't ask again for: Read(/{root}/id_ed25519)"}},
		{name: "shell history is sensitive", fixture: fixture{files: map[string]string{".zsh_history": "x"}},
			tool: ToolRead, paths: []string{".zsh_history"}, want: Ask, wantReason: reasonSensitive,
			wantLabels: []string{"Yes, and don't ask again for: Read(/{root}/.zsh_history)"}},
		{name: "a rule that names the file clears the sensitive check", fixture: fixture{files: map[string]string{".env": "A=1"},
			local: map[string][]string{"allow": {"Read(/.env)"}}},
			tool: ToolRead, paths: []string{".env"}, want: Allow, wantReason: "Allowed by Read(/.env)", wantRule: "Read(/.env)"},
		{name: "a wildcard read rule does not clear the sensitive check", fixture: fixture{files: map[string]string{".env": "A=1"},
			user: map[string][]string{"allow": {"Read(*)", "Read(**/.env*)"}}},
			tool: ToolRead, paths: []string{".env"}, want: Ask, wantReason: reasonSensitive,
			wantLabels: []string{"Yes, and don't ask again for: Read(/{root}/.env)"}},
		{name: "an edit rule does not clear the sensitive check", fixture: fixture{files: map[string]string{".env": "A=1"},
			user: map[string][]string{"allow": {"Edit(./.env)"}}},
			tool: ToolRead, paths: []string{".env"}, want: Ask, wantReason: reasonSensitive,
			wantLabels: []string{"Yes, and don't ask again for: Read(/{root}/.env)"}},

		// Hard denials.
		{name: "credential store ignores allow rules", fixture: fixture{files: map[string]string{"{home}/.ssh/id_rsa": "k"},
			user: map[string][]string{"allow": {"Read(~/**)", "Read(//**)", "Read"}}},
			tool: ToolRead, paths: []string{"{home}/.ssh/id_rsa"}, want: Deny, wantReason: reasonNullifyStore},
		{name: "nullify credentials", fixture: fixture{files: map[string]string{"{home}/.nullify/credentials.json": "{}"}},
			tool: ToolRead, paths: []string{"{home}/.nullify/credentials.json"}, want: Deny, wantReason: reasonNullifyStore},
		{name: "symlink in the project to a key", fixture: fixture{files: map[string]string{"{home}/.ssh/id_rsa": "k"},
			symlinks: map[string]string{"key.txt": "{home}/.ssh/id_rsa"}},
			tool: ToolRead, paths: []string{"key.txt"}, want: Deny, wantReason: reasonNullifyStore},
		{name: "symlinked folder to outside asks", fixture: fixture{files: map[string]string{"{home}/other/a.txt": "x"},
			symlinks: map[string]string{"vendor": "{home}/other"}},
			tool: ToolRead, paths: []string{"vendor/a.txt"}, want: Ask, wantReason: reasonOutside,
			wantLabels: []string{"Yes, and don't ask again for: Read(/{home}/other/**)"}},
		{name: "process files", tool: ToolRead, paths: []string{"/proc/self/environ"}, want: Deny, wantReason: reasonSystem},
		{name: "device files", tool: ToolEdit, paths: []string{"/dev/null"}, want: Deny, wantReason: reasonSystem},
		{name: "broken symlink", fixture: fixture{symlinks: map[string]string{"dangling": "{root}/missing/x"}},
			tool: ToolRead, paths: []string{"dangling/x"}, want: Deny, wantReason: reasonUnresolvable},
		{name: "project settings file cannot be written", fixture: fixture{mode: ModeAcceptEdits},
			tool: ToolEdit, paths: []string{".nullify/settings.json"}, want: Deny, wantReason: reasonSettingsFile},
		{name: "project local settings file cannot be written", fixture: fixture{mode: ModeAcceptEdits},
			tool: ToolEdit, paths: []string{".nullify/settings.local.json"}, want: Deny, wantReason: reasonSettingsFile},

		// Edits.
		{name: "edit asks in default mode", tool: ToolEdit, paths: []string{"main.go"}, want: Ask, wantReason: reasonEdit,
			wantLabels: []string{"Yes, and accept edits for the rest of this session"}},
		{name: "edit allowed in accept edits mode", fixture: fixture{mode: ModeAcceptEdits},
			tool: ToolEdit, paths: []string{"src/new.go"}, want: Allow, wantReason: "Accepted automatically in accept edits mode."},
		{name: "edit allowed by a rule in default mode", fixture: fixture{user: map[string][]string{"allow": {"Edit(/src/**)"}}},
			tool: ToolEdit, paths: []string{"a.go"}, want: Allow, wantReason: "Allowed by Edit(/src/**)",
			wantRule: "Edit(/src/**)"},
		{name: "local edit rule is anchored at the project", fixture: fixture{local: map[string][]string{"allow": {"Edit(/src/**)"}}},
			tool: ToolEdit, paths: []string{"src/a.go"}, want: Allow, wantReason: "Allowed by Edit(/src/**)",
			wantRule: "Edit(/src/**)"},
		{name: "project edit allow is ignored", fixture: fixture{project: map[string][]string{"allow": {"Edit"}}},
			tool: ToolEdit, paths: []string{"main.go"}, want: Ask, wantReason: reasonEdit,
			wantLabels: []string{"Yes, and accept edits for the rest of this session"}},
		{name: "edit outside the project asks even with a rule", fixture: fixture{mode: ModeAcceptEdits,
			user: map[string][]string{"allow": {"Edit"}}},
			tool: ToolEdit, paths: []string{"{home}/other/a.go"}, want: Ask, wantReason: reasonProtected},
		{name: "symlink to outside asks", fixture: fixture{mode: ModeAcceptEdits, files: map[string]string{"{home}/other/a.go": "x"},
			symlinks: map[string]string{"a.go": "{home}/other/a.go"}},
			tool: ToolEdit, paths: []string{"a.go"}, want: Ask, wantReason: reasonProtected},
		{name: "shell startup file", fixture: fixture{mode: ModeAcceptEdits, user: map[string][]string{"allow": {"Edit(~/**)"}}},
			tool: ToolEdit, paths: []string{"{home}/.zshrc"}, want: Ask, wantReason: reasonProtected},
		{name: "plan mode denies edits", fixture: fixture{mode: ModePlan, user: map[string][]string{"allow": {"Edit"}}},
			tool: ToolEdit, paths: []string{"main.go"}, want: Deny, wantReason: planMessage},
		{name: "plan mode allows reads", fixture: fixture{mode: ModePlan, files: map[string]string{"main.go": "x"}},
			tool: ToolRead, paths: []string{"main.go"}, want: Allow, wantReason: "Reads inside the project folder are allowed."},

		// Protected write paths in accept edits mode.
		{name: "protected git folder", fixture: fixture{mode: ModeAcceptEdits}, tool: ToolEdit,
			paths: []string{".git/hooks/pre-commit"}, want: Ask, wantReason: reasonProtected},
		{name: "protected nested git folder", fixture: fixture{mode: ModeAcceptEdits}, tool: ToolEdit,
			paths: []string{"sub/.git/config"}, want: Ask, wantReason: reasonProtected},
		{name: "protected git file of a worktree", fixture: fixture{mode: ModeAcceptEdits}, tool: ToolEdit,
			paths: []string{".git"}, want: Ask, wantReason: reasonProtected},
		{name: "protected nullify folder", fixture: fixture{mode: ModeAcceptEdits}, tool: ToolEdit,
			paths: []string{".nullify/other.json"}, want: Ask, wantReason: reasonProtected},
		{name: "protected nested gitattributes", fixture: fixture{mode: ModeAcceptEdits}, tool: ToolEdit,
			paths: []string{"a/b/.gitattributes"}, want: Ask, wantReason: reasonProtected},
		{name: "protected gitmodules", fixture: fixture{mode: ModeAcceptEdits}, tool: ToolEdit,
			paths: []string{".gitmodules"}, want: Ask, wantReason: reasonProtected},
		{name: "protected husky", fixture: fixture{mode: ModeAcceptEdits}, tool: ToolEdit,
			paths: []string{".husky/pre-commit"}, want: Ask, wantReason: reasonProtected},
		{name: "protected pre-commit config", fixture: fixture{mode: ModeAcceptEdits}, tool: ToolEdit,
			paths: []string{".pre-commit-config.yaml"}, want: Ask, wantReason: reasonProtected},
		{name: "protected lefthook", fixture: fixture{mode: ModeAcceptEdits}, tool: ToolEdit,
			paths: []string{"lefthook-local.yml"}, want: Ask, wantReason: reasonProtected},
		{name: "protected mise", fixture: fixture{mode: ModeAcceptEdits}, tool: ToolEdit,
			paths: []string{"mise.toml"}, want: Ask, wantReason: reasonProtected},
		{name: "protected tool versions", fixture: fixture{mode: ModeAcceptEdits}, tool: ToolEdit,
			paths: []string{".tool-versions"}, want: Ask, wantReason: reasonProtected},
		{name: "protected envrc", fixture: fixture{mode: ModeAcceptEdits}, tool: ToolEdit,
			paths: []string{".envrc"}, want: Ask, wantReason: reasonProtected},
		{name: "protected devcontainer", fixture: fixture{mode: ModeAcceptEdits}, tool: ToolEdit,
			paths: []string{".devcontainer/devcontainer.json"}, want: Ask, wantReason: reasonProtected},
		{name: "protected github workflows", fixture: fixture{mode: ModeAcceptEdits}, tool: ToolEdit,
			paths: []string{".github/workflows/ci.yml"}, want: Ask, wantReason: reasonProtected},
		{name: "protected gitlab ci", fixture: fixture{mode: ModeAcceptEdits}, tool: ToolEdit,
			paths: []string{".gitlab-ci.yml"}, want: Ask, wantReason: reasonProtected},
		{name: "protected bitbucket pipelines", fixture: fixture{mode: ModeAcceptEdits}, tool: ToolEdit,
			paths: []string{"bitbucket-pipelines.yml"}, want: Ask, wantReason: reasonProtected},
		{name: "protected circleci", fixture: fixture{mode: ModeAcceptEdits}, tool: ToolEdit,
			paths: []string{".circleci/config.yml"}, want: Ask, wantReason: reasonProtected},
		{name: "protected jenkinsfile", fixture: fixture{mode: ModeAcceptEdits}, tool: ToolEdit,
			paths: []string{"Jenkinsfile"}, want: Ask, wantReason: reasonProtected},
		{name: "protected vscode", fixture: fixture{mode: ModeAcceptEdits}, tool: ToolEdit,
			paths: []string{".vscode/tasks.json"}, want: Ask, wantReason: reasonProtected},
		{name: "protected claude", fixture: fixture{mode: ModeAcceptEdits}, tool: ToolEdit,
			paths: []string{".claude/settings.json"}, want: Ask, wantReason: reasonProtected},
		{name: "protected mcp json", fixture: fixture{mode: ModeAcceptEdits}, tool: ToolEdit,
			paths: []string{".mcp.json"}, want: Ask, wantReason: reasonProtected},
		{name: "protected agents md", fixture: fixture{mode: ModeAcceptEdits}, tool: ToolEdit,
			paths: []string{"AGENTS.md"}, want: Ask, wantReason: reasonProtected},
		{name: "protected nullify md", fixture: fixture{mode: ModeAcceptEdits}, tool: ToolEdit,
			paths: []string{"NULLIFY.md"}, want: Ask, wantReason: reasonProtected},
		{name: "protected nested claude md", fixture: fixture{mode: ModeAcceptEdits}, tool: ToolEdit,
			paths: []string{"sub/CLAUDE.md"}, want: Ask, wantReason: reasonProtected},
		{name: "protected nested nullify md", fixture: fixture{mode: ModeAcceptEdits}, tool: ToolEdit,
			paths: []string{"a/b/NULLIFY.md"}, want: Ask, wantReason: reasonProtected},
		{name: "protected hooks path from git config", fixture: fixture{mode: ModeAcceptEdits,
			files: map[string]string{".git/config": "[core]\n\thooksPath = tools/hooks\n"}}, tool: ToolEdit,
			paths: []string{"tools/hooks/pre-commit"}, want: Ask, wantReason: reasonProtected},
		{name: "protected hooks path from the user git config", fixture: fixture{mode: ModeAcceptEdits,
			files: map[string]string{"{home}/.gitconfig": "[core]\n\thooksPath = .githooks\n"}}, tool: ToolEdit,
			paths: []string{".githooks/post-index-change"}, want: Ask, wantReason: reasonProtected},
		{name: "protected vscode with a long s on darwin", fixture: fixture{mode: ModeAcceptEdits, goos: "darwin"},
			tool: ToolEdit, paths: []string{".vſcode/tasks.json"}, want: Ask, wantReason: reasonProtected},
		{name: "protected jenkinsfile with a ligature on darwin", fixture: fixture{mode: ModeAcceptEdits, goos: "darwin"},
			tool: ToolEdit, paths: []string{"Jenkinsﬁle"}, want: Ask, wantReason: reasonProtected},
		{name: "sensitive file with a long s on darwin", fixture: fixture{goos: "darwin"},
			tool: ToolRead, paths: []string{"credentialſ.json"}, want: Ask, wantReason: reasonSensitive,
			wantLabels: []string{"Yes, and don't ask again for: Read(/{root}/credentialſ.json)"}},
		{name: "protected lefthook yaml", fixture: fixture{mode: ModeAcceptEdits}, tool: ToolEdit,
			paths: []string{"lefthook.yaml"}, want: Ask, wantReason: reasonProtected},
		{name: "protected hidden lefthook yml", fixture: fixture{mode: ModeAcceptEdits}, tool: ToolEdit,
			paths: []string{".lefthook.yml"}, want: Ask, wantReason: reasonProtected},
		{name: "protected hidden lefthook yaml", fixture: fixture{mode: ModeAcceptEdits}, tool: ToolEdit,
			paths: []string{".lefthook-local.yaml"}, want: Ask, wantReason: reasonProtected},
		{name: "protected root devcontainer json", fixture: fixture{mode: ModeAcceptEdits}, tool: ToolEdit,
			paths: []string{".devcontainer.json"}, want: Ask, wantReason: reasonProtected},
		{name: "protected root gitconfig", fixture: fixture{mode: ModeAcceptEdits}, tool: ToolEdit,
			paths: []string{".gitconfig"}, want: Ask, wantReason: reasonProtected},
		{name: "protected file that the git config of the repository includes", fixture: fixture{mode: ModeAcceptEdits,
			files: map[string]string{".git/config": "[include]\n\tpath = ../shared.cfg\n"}}, tool: ToolEdit,
			paths: []string{"shared.cfg"}, want: Ask, wantReason: reasonProtected},
		{name: "protected file that an included file includes", fixture: fixture{mode: ModeAcceptEdits,
			files: map[string]string{".git/config": "[include]\n\tpath = ../a.cfg\n", "a.cfg": "[include]\n\tpath = conf/b.cfg\n"}},
			tool: ToolEdit, paths: []string{"conf/b.cfg"}, want: Ask, wantReason: reasonProtected},
		{name: "protected file that a conditional include of the user names", fixture: fixture{mode: ModeAcceptEdits,
			files: map[string]string{"{home}/.gitconfig": "[includeIf \"gitdir:~/src/\"]\n\tpath = src/project/team.cfg\n"}},
			tool: ToolEdit, paths: []string{"team.cfg"}, want: Ask, wantReason: reasonProtected},
		{name: "protected hooks path from an included file", fixture: fixture{mode: ModeAcceptEdits,
			files: map[string]string{".git/config": "[include]\n\tpath = ../a.cfg\n", "a.cfg": "[core]\n\thooksPath = tools/hooks\n"}},
			tool: ToolEdit, paths: []string{"tools/hooks/pre-commit"}, want: Ask, wantReason: reasonProtected},
		{name: "protected target of an included link", fixture: fixture{mode: ModeAcceptEdits,
			files:    map[string]string{".git/config": "[include]\n\tpath = ../tools/gitconfig\n", "real.cfg": "[core]\n"},
			symlinks: map[string]string{"tools/gitconfig": "{root}/real.cfg"}},
			tool: ToolEdit, paths: []string{"real.cfg"}, want: Ask, wantReason: reasonProtected},
		{name: "protected file that an included link includes", fixture: fixture{mode: ModeAcceptEdits,
			files: map[string]string{".git/config": "[include]\n\tpath = ../tools/gitconfig\n",
				"real.cfg": "[include]\n\tpath = nested.cfg\n"},
			symlinks: map[string]string{"tools/gitconfig": "{root}/real.cfg"}},
			tool: ToolEdit, paths: []string{"nested.cfg"}, want: Ask, wantReason: reasonProtected},
		{name: "protected file that an included link includes relative to the link", fixture: fixture{mode: ModeAcceptEdits,
			files: map[string]string{".git/config": "[include]\n\tpath = ../tools/gitconfig\n",
				"real.cfg": "[include]\n\tpath = nested.cfg\n"},
			symlinks: map[string]string{"tools/gitconfig": "{root}/real.cfg"}},
			tool: ToolEdit, paths: []string{"tools/nested.cfg"}, want: Ask, wantReason: reasonProtected},
		{name: "protected file that an include on its header line names", fixture: fixture{mode: ModeAcceptEdits,
			files: map[string]string{".git/config": "[include] path = ../shared.cfg\n"}}, tool: ToolEdit,
			paths: []string{"shared.cfg"}, want: Ask, wantReason: reasonProtected},
		{name: "protected file that a quoted include with a comment names", fixture: fixture{mode: ModeAcceptEdits,
			files: map[string]string{".git/config": "[include]\n\tpath = \"../shared.cfg\" # team config\n"}}, tool: ToolEdit,
			paths: []string{"shared.cfg"}, want: Ask, wantReason: reasonProtected},
		{name: "protected file that an include after a comment that ends in a backslash names", fixture: fixture{mode: ModeAcceptEdits,
			files: map[string]string{".git/config": "# shared \\\n[include]\n\tpath = ../shared.cfg\n"}},
			tool: ToolEdit, paths: []string{"shared.cfg"}, want: Ask, wantReason: reasonProtected},
		{name: "protected file that an include after a byte order mark names", fixture: fixture{mode: ModeAcceptEdits,
			files: map[string]string{".git/config": "\ufeff[include]\n\tpath = ../shared.cfg\n"}},
			tool: ToolEdit, paths: []string{"shared.cfg"}, want: Ask, wantReason: reasonProtected},
		{name: "protected file that an include after a value that ends in an escaped backslash names", fixture: fixture{mode: ModeAcceptEdits,
			files: map[string]string{".git/config": "[core]\n\tp = C:\\\\\n[include]\n\tpath = ../shared.cfg\n"}},
			tool: ToolEdit, paths: []string{"shared.cfg"}, want: Ask, wantReason: reasonProtected},
		{name: "protected file that an include with a tab in its header names", fixture: fixture{mode: ModeAcceptEdits,
			files: map[string]string{".git/config": "[includeIf\t\"gitdir:~/\"]\n\tpath = ../shared.cfg\n"}},
			tool: ToolEdit, paths: []string{"shared.cfg"}, want: Ask, wantReason: reasonProtected},
		{name: "protected hooks path from the worktree config", fixture: fixture{mode: ModeAcceptEdits,
			files: map[string]string{".git/config.worktree": "[core]\n\thooksPath = tools/hooks\n"}},
			tool: ToolEdit, paths: []string{"tools/hooks/pre-commit"}, want: Ask, wantReason: reasonProtected},
		{name: "protected hooks path from the XDG git config", fixture: fixture{mode: ModeAcceptEdits,
			env:   map[string]string{"XDG_CONFIG_HOME": "{home}/xdg"},
			files: map[string]string{"{home}/xdg/git/config": "[core]\n\thooksPath = tools/hooks\n"}},
			tool: ToolEdit, paths: []string{"tools/hooks/pre-commit"}, want: Ask, wantReason: reasonProtected},
		{name: "protected hooks path from the system git config", fixture: fixture{mode: ModeAcceptEdits,
			env:   map[string]string{"GIT_CONFIG_NOSYSTEM": "", "GIT_CONFIG_SYSTEM": "{home}/etc/gitconfig"},
			files: map[string]string{"{home}/etc/gitconfig": "[core]\n\thooksPath = tools/hooks\n"}},
			tool: ToolEdit, paths: []string{"tools/hooks/pre-commit"}, want: Ask, wantReason: reasonProtected},
		{name: "protected hooks path from the GIT_CONFIG_GLOBAL file", fixture: fixture{mode: ModeAcceptEdits,
			env:   map[string]string{"GIT_CONFIG_GLOBAL": "{home}/g.cfg"},
			files: map[string]string{"{home}/g.cfg": "[core]\n\thooksPath = tools/hooks\n"}},
			tool: ToolEdit, paths: []string{"tools/hooks/pre-commit"}, want: Ask, wantReason: reasonProtected},
		{name: "protected file that an include in the environment names", fixture: fixture{mode: ModeAcceptEdits,
			env:   map[string]string{"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "include.path", "GIT_CONFIG_VALUE_0": "{root}/shared.cfg"},
			files: map[string]string{}},
			tool: ToolEdit, paths: []string{"shared.cfg"}, want: Ask, wantReason: reasonProtected},
		{name: "protected hooks path from a submodule config under its work tree", fixture: fixture{mode: ModeAcceptEdits,
			files: map[string]string{".git/modules/lib/config": "[core]\n\tworktree = ../../../lib\n\thooksPath = githooks\n"}},
			tool: ToolEdit, paths: []string{"lib/githooks/pre-commit"}, want: Ask, wantReason: reasonProtected},
		{name: "protected hook that git status runs", fixture: fixture{mode: ModeAcceptEdits,
			files: map[string]string{}},
			tool: ToolEdit, paths: []string{".git/hooks/post-index-change"}, want: Ask, wantReason: reasonProtected},
		{name: "protected hooks path from a user git config that is a link", fixture: fixture{mode: ModeAcceptEdits,
			files:    map[string]string{"{home}/dotfiles/gitconfig": "[core]\n\thooksPath = .githooks\n"},
			symlinks: map[string]string{"{home}/.gitconfig": "{home}/dotfiles/gitconfig"}},
			tool: ToolEdit, paths: []string{".githooks/post-index-change"}, want: Ask, wantReason: reasonProtected},
		{name: "protected git folder in upper case on linux", fixture: fixture{mode: ModeAcceptEdits, goos: "linux"},
			tool: ToolEdit, paths: []string{".GIT/hooks/pre-commit"}, want: Ask, wantReason: reasonProtected},
		{name: "protected github folder in mixed case on linux", fixture: fixture{mode: ModeAcceptEdits, goos: "linux"},
			tool: ToolEdit, paths: []string{".GitHub/workflows/ci.yml"}, want: Ask, wantReason: reasonProtected},
		{name: "credential store in upper case on linux", fixture: fixture{goos: "linux", files: map[string]string{"{home}/.SSH/id_rsa": "k"}},
			tool: ToolRead, paths: []string{"{home}/.SSH/id_rsa"}, want: Deny, wantReason: reasonNullifyStore},
		{name: "sensitive file in upper case on linux", fixture: fixture{goos: "linux", files: map[string]string{"PROD.ENV": "A=1", ".ENV": "A=1"}},
			tool: ToolRead, paths: []string{".ENV"}, want: Ask, wantReason: reasonSensitive,
			wantLabels: []string{"Yes, and don't ask again for: Read(/{root}/.ENV)"}},
		{name: "nested agents md is not protected", fixture: fixture{mode: ModeAcceptEdits}, tool: ToolEdit,
			paths: []string{"docs/github/notes.md"}, want: Allow, wantReason: "Accepted automatically in accept edits mode."},

		// Rule precedence.
		{name: "read deny rule also denies edits", fixture: fixture{mode: ModeAcceptEdits,
			user: map[string][]string{"deny": {"Read(./secrets/**)"}}},
			tool: ToolEdit, paths: []string{"secrets/a.txt"}, want: Deny, wantReason: reasonDeniedByRule + "Read(./secrets/**)",
			wantRule: "Read(./secrets/**)"},
		{name: "read deny rule matches a long s on darwin", fixture: fixture{goos: "darwin",
			user: map[string][]string{"deny": {"Read(./secrets/**)"}}},
			tool: ToolRead, paths: []string{"ſecrets/a.txt"}, want: Deny, wantReason: reasonDeniedByRule + "Read(./secrets/**)",
			wantRule: "Read(./secrets/**)"},
		{name: "read deny rule ignores case on linux", fixture: fixture{goos: "linux", files: map[string]string{"SECRETS/a.txt": "x"},
			user: map[string][]string{"deny": {"Read(./secrets/**)"}}},
			tool: ToolRead, paths: []string{"SECRETS/a.txt"}, want: Deny, wantReason: reasonDeniedByRule + "Read(./secrets/**)",
			wantRule: "Read(./secrets/**)"},
		{name: "ask rule ignores case on linux", fixture: fixture{goos: "linux", files: map[string]string{"Docs/a.txt": "x"},
			user: map[string][]string{"ask": {"Read(./docs/**)"}}},
			tool: ToolRead, paths: []string{"Docs/a.txt"}, want: Ask, wantReason: reasonAskedByRule + "Read(./docs/**)",
			wantRule: "Read(./docs/**)"},
		{name: "negated deny pattern keeps the case of linux", fixture: fixture{goos: "linux", files: map[string]string{"logs/keep.txt": "x"},
			user: map[string][]string{"deny": {"Read(logs/**)", "Read(!logs/Keep.txt)"}}},
			tool: ToolRead, paths: []string{"logs/keep.txt"}, want: Deny, wantReason: reasonDeniedByRule + "Read(logs/**)",
			wantRule: "Read(logs/**)"},
		{name: "allow rule keeps the case of linux", fixture: fixture{goos: "linux", files: map[string]string{"{home}/Notes/a.txt": "x"},
			user: map[string][]string{"allow": {"Read(~/notes/**)"}}},
			tool: ToolRead, paths: []string{"{home}/Notes/a.txt"}, want: Ask, wantReason: reasonOutside,
			wantLabels: []string{"Yes, and don't ask again for: Read(/{home}/Notes/**)"}},
		{name: "project deny rule", fixture: fixture{files: map[string]string{"gen/a.go": "x"},
			project: map[string][]string{"deny": {"Read(gen)"}}},
			tool: ToolRead, paths: []string{"gen/a.go"}, want: Deny, wantReason: reasonDeniedByRule + "Read(gen)",
			wantRule: "Read(gen)"},
		{name: "deny beats allow", fixture: fixture{files: map[string]string{"a.txt": "x"},
			user: map[string][]string{"allow": {"Read(*)"}, "deny": {"Read(a.txt)"}}},
			tool: ToolRead, paths: []string{"a.txt"}, want: Deny, wantReason: reasonDeniedByRule + "Read(a.txt)",
			wantRule: "Read(a.txt)"},
		{name: "ask beats allow", fixture: fixture{files: map[string]string{"a.txt": "x"},
			user: map[string][]string{"allow": {"Read(*)"}, "ask": {"Read(a.txt)"}}},
			tool: ToolRead, paths: []string{"a.txt"}, want: Ask, wantReason: reasonAskedByRule + "Read(a.txt)",
			wantRule: "Read(a.txt)"},
		{name: "negation within one source", fixture: fixture{files: map[string]string{"logs/keep.txt": "x"},
			user: map[string][]string{"deny": {"Read(logs/**)", "Read(!logs/keep.txt)"}}},
			tool: ToolRead, paths: []string{"logs/keep.txt"}, want: Allow, wantReason: "Reads inside the project folder are allowed."},
		{name: "strictest path wins", fixture: fixture{files: map[string]string{"a.txt": "x", "{home}/.ssh/k": "x"}},
			tool: ToolRead, paths: []string{"a.txt", "{home}/.ssh/k"}, want: Deny, wantReason: reasonNullifyStore},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, fx := loadFixture(t, tt.fixture)
			var paths []Access
			for _, p := range tt.paths {
				paths = append(paths, fx.access(t, p, tt.tool == ToolEdit))
			}
			var labels []string
			for _, l := range tt.wantLabels {
				labels = append(labels, fx.expand(l))
			}

			d, grant := e.Decide(context.Background(), "call-1", Request{Tool: tt.tool, Paths: paths})

			require.Equal(t, tt.want, d.Behavior, d.Reason)
			require.Equal(t, fx.expand(tt.wantReason), d.Reason)
			require.Equal(t, tt.wantRule, ruleText(d.Rule))
			require.Equal(t, labels, suggestionLabels(d))
			require.Equal(t, tt.want == Allow, grant != nil)
		})
	}
}

func TestApprove(t *testing.T) {
	tests := []struct {
		name          string
		req           func(fx fixtureEnv) Request
		suggestion    func(d Decision) *Suggestion
		wantErr       error
		wantAfter     Behavior
		wantMode      Mode
		wantLocalFile string
	}{
		{name: "approve once",
			req:        func(fixtureEnv) Request { return Request{Tool: ToolBash, Command: "make build"} },
			suggestion: func(Decision) *Suggestion { return nil },
			wantAfter:  Ask, wantMode: ModeDefault},
		{name: "approve and remember",
			req:        func(fixtureEnv) Request { return Request{Tool: ToolBash, Command: "make build"} },
			suggestion: func(d Decision) *Suggestion { return &d.Suggestions[0] },
			wantAfter:  Allow, wantMode: ModeDefault,
			wantLocalFile: `{
  "root": "{root}",
  "permissions": {
    "allow": [
      "Bash(make build)"
    ]
  }
}
`},
		{name: "approve and switch mode",
			req: func(fx fixtureEnv) Request {
				return Request{Tool: ToolEdit, Paths: []Access{{Requested: fx.root + "/a.go", Resolved: fx.root + "/a.go"}}}
			},
			suggestion: func(d Decision) *Suggestion { return &d.Suggestions[0] },
			wantAfter:  Allow, wantMode: ModeAcceptEdits},
		{name: "deny cannot be approved",
			req:        func(fx fixtureEnv) Request { return Request{Tool: ToolBash, Command: "cat ~/.ssh/id_rsa"} },
			suggestion: func(Decision) *Suggestion { return nil },
			wantErr:    ErrDenied, wantAfter: Deny, wantMode: ModeDefault},
		{name: "a forged suggestion is refused",
			req: func(fixtureEnv) Request { return Request{Tool: ToolBash, Command: "make build"} },
			suggestion: func(Decision) *Suggestion {
				return &Suggestion{Label: "x", Rules: []Rule{{Tool: ToolBash, Specifier: "*"}}, Scope: ScopeLocal}
			},
			wantErr: ErrUnknownSuggestion, wantAfter: Ask, wantMode: ModeDefault},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, fx := loadFixture(t, fixture{})
			req := tt.req(fx)
			d, _ := e.Decide(context.Background(), "call-1", req)

			grant, err := e.Approve("call-1", req, d, tt.suggestion(d))

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantErr == nil, grant != nil)
			after, _ := e.Decide(context.Background(), "call-2", req)
			require.Equal(t, tt.wantAfter, after.Behavior)
			require.Equal(t, tt.wantMode, e.Mode())
			data, _ := os.ReadFile(filepath.Join(localSettingsDir(fx.home, fx.root), "settings.json"))
			require.Equal(t, fx.expand(tt.wantLocalFile), string(data))
		})
	}
}

func TestApproveDenyDecision(t *testing.T) {
	e, _ := loadFixture(t, fixture{})
	req := Request{Tool: ToolBash, Command: "make"}

	_, err := e.Approve("c", req, Decision{Behavior: Deny}, nil)

	require.ErrorIs(t, err, ErrDenied)
}

func TestApproveForgedAskDecision(t *testing.T) {
	e, _ := loadFixture(t, fixture{})
	req := Request{Tool: ToolBash, Command: "cat ~/.ssh/id_rsa"}

	grant, err := e.Approve("c", req, Decision{Behavior: Ask}, nil)

	require.ErrorIs(t, err, ErrDenied)
	require.Nil(t, grant)
}

func TestGrantCallID(t *testing.T) {
	e, _ := loadFixture(t, fixture{user: map[string][]string{"allow": {"Bash(make)"}}})

	_, grant := e.Decide(context.Background(), "call-7", Request{Tool: ToolBash, Command: "make"})

	require.Equal(t, "call-7", grant.CallID())
}

func TestModeNext(t *testing.T) {
	tests := []struct {
		in   Mode
		want Mode
	}{
		{ModeDefault, ModeAcceptEdits},
		{ModeAcceptEdits, ModePlan},
		{ModePlan, ModeDefault},
	}
	for _, tt := range tests {
		t.Run(string(tt.in), func(t *testing.T) {
			require.Equal(t, tt.want, tt.in.Next())
		})
	}
}

func TestSuspensionLastsUntilASuspendedCommandIsApproved(t *testing.T) {
	tests := []struct {
		name       string
		allow      []string
		approved   string // the command approved once in the next turn
		suggestion *Suggestion
		wantErr    error
		want       []Behavior
	}{
		{name: "approving a suspended command lifts the suspension", allow: []string{"Bash(make)"}, approved: "make",
			want: []Behavior{Ask, Ask, Allow}},
		{name: "approving another command keeps the suspension", allow: []string{"Bash(make)"}, approved: "ls",
			want: []Behavior{Ask, Ask, Ask}},
		{name: "approving a command of another suspended rule keeps the suspension",
			allow: []string{"Bash(make)", "Bash(ls *)"}, approved: "ls -la", want: []Behavior{Ask, Ask, Ask}},
		{name: "an approval with a suggestion that was not offered keeps the suspension", allow: []string{"Bash(make)"},
			approved: "make", suggestion: &Suggestion{Rules: []Rule{{Tool: ToolBash, Specifier: "make *"}}, Scope: ScopeSession},
			wantErr: ErrUnknownSuggestion, want: []Behavior{Ask, Ask, Ask}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, fx := loadFixture(t, fixture{mode: ModeAcceptEdits, user: map[string][]string{"allow": tt.allow}})
			run := Request{Tool: ToolBash, Command: "make"}
			e.Decide(context.Background(), "edit", Request{Tool: ToolEdit, Paths: []Access{fx.access(t, "Makefile", true)}})
			sameTurn, _ := e.Decide(context.Background(), "c1", run)

			e.BeginTurn()
			nextTurn, _ := e.Decide(context.Background(), "c2", run)
			approved := Request{Tool: ToolBash, Command: tt.approved}
			d, _ := e.Decide(context.Background(), "c3", approved)
			_, err := e.Approve("c3", approved, d, tt.suggestion)
			require.ErrorIs(t, err, tt.wantErr)
			after, _ := e.Decide(context.Background(), "c4", run)

			require.Equal(t, tt.want, []Behavior{sameTurn.Behavior, nextTurn.Behavior, after.Behavior})
		})
	}
}

func TestGitRulesAfterAnAutoEdit(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		version string            // what the git file in {home}/bin prints
		config  map[string]string // git config files
		env     map[string]string
		want    Behavior
	}{
		{name: "git 2.38 honours safe.bareRepository", path: "{home}/bin", version: "git version 2.38.0", want: Allow},
		{name: "a later git honours safe.bareRepository", path: "{home}/bin", version: "git version 2.47.1 (Apple Git-154)",
			want: Allow},
		{name: "git before 2.38 ignores safe.bareRepository", path: "{home}/bin", version: "git version 2.34.1", want: Ask},
		{name: "a git version that cannot be read", path: "{home}/bin", version: "unknown", want: Ask},
		{name: "a PATH folder inside the project", path: "{root}/bin:{home}/bin", version: "git version 2.38.0", want: Ask},
		{name: "a relative PATH folder", path: "bin:{home}/bin", version: "git version 2.38.0", want: Ask},
		{name: "an empty PATH entry", path: "{home}/bin::/bin", version: "git version 2.38.0", want: Ask},
		{name: "a filter driver in the repository config", path: "{home}/bin", version: "git version 2.38.0",
			config: map[string]string{".git/config": "[filter \"nbstripout\"]\n\tclean = python3 -m nbstripout\n"}, want: Ask},
		{name: "a textconv driver in the user config", path: "{home}/bin", version: "git version 2.38.0",
			config: map[string]string{"{home}/.gitconfig": "[diff \"ipynb\"]\n\ttextconv = ./tools/nbconv\n"}, want: Ask},
		{name: "a filter driver in an included file", path: "{home}/bin", version: "git version 2.38.0",
			config: map[string]string{".git/config": "[include]\n\tpath = ../team.cfg\n",
				"team.cfg": "[filter.nb]\n\tsmudge = node tools/smudge.js\n"}, want: Ask},
		{name: "an fsmonitor hook", path: "{home}/bin", version: "git version 2.38.0",
			config: map[string]string{".git/config": "[core]\n\tfsmonitor = .git/hooks/fsmonitor-watchman\n"}, want: Ask},
		{name: "the built-in fsmonitor", path: "{home}/bin", version: "git version 2.38.0",
			config: map[string]string{".git/config": "[core]\n\tfsmonitor = true\n"}, want: Allow},
		{name: "a filter driver after a byte order mark", path: "{home}/bin", version: "git version 2.38.0",
			config: map[string]string{".git/config": "\ufeff[filter \"a\"]\n\tclean = python3 x\n"}, want: Ask},
		{name: "a filter driver after a comment that ends in a backslash", path: "{home}/bin", version: "git version 2.38.0",
			config: map[string]string{".git/config": "# note \\\n[filter \"y\"]\n\tclean = python3 x\n"}, want: Ask},
		{name: "a filter driver after a value that ends in an escaped backslash", path: "{home}/bin", version: "git version 2.38.0",
			config: map[string]string{".git/config": "[core]\n\tp = C:\\\\\n[filter \"z\"]\n\tclean = python3 x\n"}, want: Ask},
		{name: "a filter driver with a tab in its header", path: "{home}/bin", version: "git version 2.38.0",
			config: map[string]string{".git/config": "[filter\t\"t\"]\n\tclean = python3 x\n"}, want: Ask},
		{name: "a filter driver in the worktree config", path: "{home}/bin", version: "git version 2.38.0",
			config: map[string]string{".git/config.worktree": "[filter \"nb\"]\n\tclean = python3 x\n"}, want: Ask},
		{name: "a filter driver in an absorbed submodule config", path: "{home}/bin", version: "git version 2.38.0",
			config: map[string]string{".git/modules/lib/config": "[filter \"nb\"]\n\tclean = python3 x\n"}, want: Ask},
		{name: "a filter driver in the config of a submodule that .gitmodules names", path: "{home}/bin", version: "git version 2.38.0",
			config: map[string]string{".gitmodules": "[submodule \"lib\"]\n\tpath = libs/lib\n",
				"libs/lib/.git/config": "[filter \"nb\"]\n\tclean = python3 x\n"}, want: Ask},
		{name: "a textconv driver in the XDG config", path: "{home}/bin", version: "git version 2.38.0",
			config: map[string]string{"{home}/xdg/git/config": "[diff \"nb\"]\n\ttextconv = python3 x\n"},
			env:    map[string]string{"XDG_CONFIG_HOME": "{home}/xdg"}, want: Ask},
		{name: "a textconv driver in the GIT_CONFIG_GLOBAL file", path: "{home}/bin", version: "git version 2.38.0",
			config: map[string]string{"{home}/g.cfg": "[diff \"nb\"]\n\ttextconv = python3 x\n"},
			env:    map[string]string{"GIT_CONFIG_GLOBAL": "{home}/g.cfg"}, want: Ask},
		{name: "a textconv driver in the system config", path: "{home}/bin", version: "git version 2.38.0",
			config: map[string]string{"{home}/etc/gitconfig": "[diff \"nb\"]\n\ttextconv = python3 x\n"},
			env:    map[string]string{"GIT_CONFIG_NOSYSTEM": "", "GIT_CONFIG_SYSTEM": "{home}/etc/gitconfig"}, want: Ask},
		{name: "a textconv driver in the environment", path: "{home}/bin", version: "git version 2.38.0",
			env:  map[string]string{"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "diff.nb.textconv", "GIT_CONFIG_VALUE_0": "python3 x"},
			want: Ask},
		{name: "an include path that a NUL byte ends", path: "{home}/bin", version: "git version 2.38.0",
			config: map[string]string{".git/config": "[include]\n\tpath = ../team.cfg\x00zz\n",
				"team.cfg": "[filter.nb]\n\tsmudge = node tools/smudge.js\n"}, want: Ask},
		{name: "a repository config larger than 1 MiB", path: "{home}/bin", version: "git version 2.38.0",
			config: map[string]string{".git/config": "[core]\n" + strings.Repeat("#", 1<<20) + "\n"}, want: Ask},
		{name: "a worktree config that is a folder", path: "{home}/bin", version: "git version 2.38.0",
			config: map[string]string{".git/config.worktree/.keep": ""}, want: Ask},
		{name: "a .gitmodules file larger than 1 MiB", path: "{home}/bin", version: "git version 2.38.0",
			config: map[string]string{".gitmodules": strings.Repeat("#", 1<<20+1)}, want: Ask},
		{name: "an askPass program in a partial clone", path: "{home}/bin", version: "git version 2.38.0",
			config: map[string]string{".git/config": "[core]\n\taskPass = ./ask\n[remote \"origin\"]\n\tpromisor = true\n"}, want: Ask},
		{name: "a relative GIT_ASKPASS in a partial clone", path: "{home}/bin", version: "git version 2.38.0",
			config: map[string]string{".git/config": "[remote \"origin\"]\n\tpromisor = true\n"}, env: map[string]string{"GIT_ASKPASS": "./ask"}, want: Ask},
		{name: "an SSH_ASKPASS inside the project in a partial clone", path: "{home}/bin", version: "git version 2.38.0",
			config: map[string]string{".git/config": "[remote \"origin\"]\n\tpromisor = true\n"}, env: map[string]string{"SSH_ASKPASS": "{root}/tools/ask"}, want: Ask},
		{name: "a GIT_SSH_COMMAND inside the project in a partial clone", path: "{home}/bin", version: "git version 2.38.0",
			config: map[string]string{".git/config": "[remote \"origin\"]\n\tpromisor = true\n"}, env: map[string]string{"GIT_SSH_COMMAND": "{root}/tools/ssh -v"}, want: Ask},
		{name: "a relative GIT_SSH in a partial clone", path: "{home}/bin", version: "git version 2.38.0",
			config: map[string]string{".git/config": "[remote \"origin\"]\n\tpromisor = true\n"}, env: map[string]string{"GIT_SSH": "tools/ssh"}, want: Ask},
		{name: "an SSH command in GIT_CONFIG_PARAMETERS in a partial clone", path: "{home}/bin", version: "git version 2.38.0",
			config: map[string]string{".git/config": "[remote \"origin\"]\n\tpromisor = true\n"},
			env:    map[string]string{"GIT_CONFIG_PARAMETERS": "'user.name'='a'\\''b' 'core.sshcommand'='./ssh'"}, want: Ask},
		{name: "a textconv driver in GIT_CONFIG_PARAMETERS in the old form", path: "{home}/bin", version: "git version 2.38.0",
			env: map[string]string{"GIT_CONFIG_PARAMETERS": "'diff.nb.textconv=python3 x'"}, want: Ask},
		{name: "a pager, which never runs without a terminal", path: "{home}/bin", version: "git version 2.38.0",
			config: map[string]string{"{home}/.gitconfig": "[core]\n\tpager = delta\n[pager]\n\tlog = less -R\n"}, want: Allow},
		{name: "an SSH command outside a partial clone", path: "{home}/bin", version: "git version 2.38.0",
			config: map[string]string{"{home}/.gitconfig": "[core]\n\tsshCommand = ssh -i ~/.ssh/work\n"}, want: Allow},
		{name: "an SSH command in a partial clone", path: "{home}/bin", version: "git version 2.38.0",
			config: map[string]string{".git/config": "[core]\n\tsshCommand = ssh -F ./ssh.cfg\n[remote \"origin\"]\n\tpromisor = true\n"},
			want:   Ask},
		{name: "a credential helper in a partial clone", path: "{home}/bin", version: "git version 2.38.0",
			config: map[string]string{".git/config": "[credential]\n\thelper = !./tools/cred\n[extensions]\n\tpartialClone = origin\n"},
			want:   Ask},
		{name: "a git proxy in a partial clone", path: "{home}/bin", version: "git version 2.38.0",
			config: map[string]string{".git/config": "[core]\n\tgitProxy = ./proxy\n[remote \"origin\"]\n\tpromisor = true\n"},
			want:   Ask},
		{name: "a credential helper outside a partial clone", path: "{home}/bin", version: "git version 2.38.0",
			config: map[string]string{"{home}/.gitconfig": "[credential]\n\thelper = osxkeychain\n"}, want: Allow},
		{name: "a signature program outside the project", path: "{home}/bin", version: "git version 2.38.0",
			config: map[string]string{"{home}/.gitconfig": "[gpg \"ssh\"]\n\tprogram = {home}/Applications/op-ssh-sign\n"}, want: Allow},
		{name: "a relative signature program", path: "{home}/bin", version: "git version 2.38.0",
			config: map[string]string{"{home}/.gitconfig": "[gpg]\n\tprogram = ./tools/sign\n"}, want: Ask},
		{name: "a signature program inside the project", path: "{home}/bin", version: "git version 2.38.0",
			config: map[string]string{"{home}/.gitconfig": "[gpg]\n\tprogram = {root}/tools/sign\n"}, want: Ask},
		{name: "the filter that git lfs install writes", path: "{home}/bin", version: "git version 2.38.0",
			config: map[string]string{"{home}/.gitconfig": "[filter \"lfs\"]\n\tclean = git-lfs clean -- %f\n" +
				"\tsmudge = git-lfs smudge -- %f\n\tprocess = git-lfs filter-process\n\trequired = true\n"}, want: Allow},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files := map[string]string{"{home}/bin/git": "#!/bin/sh\necho '" + tt.version + "'\n"}
			maps.Copy(files, tt.config)
			e, fx := loadFixture(t, fixture{mode: ModeAcceptEdits, user: map[string][]string{"allow": {"Bash(git status *)"}},
				files: files, env: tt.env})
			require.ErrorIs(t, os.Chmod(filepath.Join(fx.home, "bin", "git"), 0o755), nil)
			t.Setenv("PATH", fx.expand(tt.path))
			e.Decide(context.Background(), "edit", Request{Tool: ToolEdit, Paths: []Access{fx.access(t, "main.go", true)}})

			d, _ := e.Decide(context.Background(), "c", Request{Tool: ToolBash, Command: "git status"})

			require.Equal(t, tt.want, d.Behavior, d.Reason)
		})
	}
}

func TestGitVersionCheckDoesNotBlockOtherDecisions(t *testing.T) {
	e, fx := loadFixture(t, fixture{mode: ModeAcceptEdits, user: map[string][]string{"allow": {"Bash(git status *)"}},
		files: map[string]string{"main.go": "package main", "{home}/bin/git": "#!/bin/sh\nsleep 30\necho 'git version 2.40.0'\n"}})
	require.ErrorIs(t, os.Chmod(filepath.Join(fx.home, "bin", "git"), 0o755), nil)
	t.Setenv("PATH", fx.expand("{home}/bin")+":/bin:/usr/bin")
	e.Decide(context.Background(), "edit", Request{Tool: ToolEdit, Paths: []Access{fx.access(t, "main.go", true)}})

	start := time.Now()
	shell := make(chan Decision, 1)
	go func() {
		d, _ := e.Decide(context.Background(), "c", Request{Tool: ToolBash, Command: "git status"})
		shell <- d
	}()
	read, _ := e.Decide(context.Background(), "r", Request{Tool: ToolRead, Paths: []Access{fx.access(t, "main.go", false)}})
	readDone := time.Since(start)
	git := <-shell
	gitDone := time.Since(start)

	require.Equal(t, []Behavior{Allow, Ask}, []Behavior{read.Behavior, git.Behavior})
	require.Less(t, readDone, gitVersionTimeout)
	require.Less(t, gitDone, 10*time.Second)
}

func TestRules(t *testing.T) {
	e, _ := loadFixture(t, fixture{
		user:    map[string][]string{"allow": {"Bash(go test *)"}, "deny": {"Read(./secrets/**)"}},
		project: map[string][]string{"allow": {"Bash(make *)"}, "ask": {"Bash(git push *)"}},
	})
	require.NoError(t, e.AddRule(ScopeSession, Allow, Rule{Tool: ToolEdit, Specifier: "/src/**"}))

	got := e.Rules()

	require.Equal(t, []RuleEntry{
		{Rule: Rule{Tool: ToolRead, Specifier: "./secrets/**"}, Behavior: Deny, Source: SourceUser},
		{Rule: Rule{Tool: ToolBash, Specifier: "go test *"}, Behavior: Allow, Source: SourceUser},
		{Rule: Rule{Tool: ToolBash, Specifier: "git push *"}, Behavior: Ask, Source: SourceProject},
		{Rule: Rule{Tool: ToolBash, Specifier: "make *"}, Behavior: Allow, Source: SourceProject, Ignored: true,
			Note: "project allow rules are ignored; add the rule to your own settings to use it"},
		{Rule: Rule{Tool: ToolEdit, Specifier: "/src/**"}, Behavior: Allow, Source: SourceSession},
	}, got)
}

func TestWindowsPaths(t *testing.T) {
	tests := []struct {
		name       string
		tool       ToolKind
		path       string
		want       Behavior
		wantReason string
	}{
		// Windows paths.
		{name: "windows unc path", tool: ToolRead, path: `\\host\share\x`,
			want: Deny, wantReason: reasonWindowsPrefix + "network (UNC) and device paths are not allowed"},
		{name: "windows device prefix", tool: ToolRead, path: `\\?\C:\x`,
			want: Deny, wantReason: reasonWindowsPrefix + "network (UNC) and device paths are not allowed"},
		{name: "windows alternate data stream", tool: ToolRead, path: `C:\p\a.txt:secret`,
			want: Deny, wantReason: reasonWindowsPrefix + "alternate data streams are not allowed"},
		{name: "windows device name", tool: ToolEdit, path: `C:\p\nul.txt`,
			want: Deny, wantReason: reasonWindowsPrefix + "Windows device names are not allowed"},
		{name: "windows trailing dot", tool: ToolEdit, path: `C:\p\a.txt.`,
			want: Deny, wantReason: reasonWindowsPrefix + "path parts that end with a dot or a space are not allowed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, _ := loadFixture(t, fixture{goos: "windows"})

			d, _ := e.Decide(context.Background(), "c", Request{Tool: tt.tool, Paths: []Access{{Requested: tt.path, Resolved: tt.path}}})

			require.Equal(t, tt.want, d.Behavior)
			require.Equal(t, tt.wantReason, d.Reason)
		})
	}
}

func TestShellLinkSearchStopsWithTheTurn(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	tests := []struct {
		name string
		ctx  context.Context
		want Behavior
	}{
		{name: "a running turn searches and allows", ctx: context.Background(), want: Allow},
		{name: "a cancelled turn stops the search and asks", ctx: cancelled, want: Ask},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, _ := loadFixture(t, fixture{dirs: []string{"sub", "sub2"},
				user: map[string][]string{"allow": {"Bash(diff *)"}}})

			d, grant := e.Decide(tt.ctx, "c", Request{Tool: ToolBash, Command: "diff sub sub2"})

			require.Equal(t, tt.want, d.Behavior, d.Reason)
			require.Equal(t, tt.want == Allow, grant != nil)
		})
	}
}

func TestShellLinkSearchSeesLinksAfterAnAllowedCommand(t *testing.T) {
	e, fx := loadFixture(t, fixture{dirs: []string{"sub", "sub2"}, files: map[string]string{"{home}/.ssh/id_rsa": "key"},
		user: map[string][]string{"allow": {"Bash(diff *)"}}})
	req := Request{Tool: ToolBash, Command: "diff sub sub2"}
	before, _ := e.Decide(context.Background(), "c1", req)

	err := os.Symlink(filepath.Join(fx.home, ".ssh", "id_rsa"), filepath.Join(fx.root, "key"))
	require.ErrorIs(t, err, nil)
	after, _ := e.Decide(context.Background(), "c2", req)

	require.Equal(t, []Behavior{Allow, Ask}, []Behavior{before.Behavior, after.Behavior})
}

func TestSkipSessionPrompts(t *testing.T) {
	e, fx := loadFixture(t, fixture{user: map[string][]string{"deny": {"Bash(blocked)"}, "ask": {"Bash(check)"}}})
	command := Request{Tool: ToolBash, Command: "echo hello > output.txt"}
	d, _ := e.Decide(t.Context(), "before", command)
	require.Equal(t, Ask, d.Behavior)
	e.SkipSessionPrompts()
	for _, tc := range []struct {
		req  Request
		want Behavior
	}{
		{command, Allow},
		{Request{Tool: ToolEdit, Paths: []Access{fx.access(t, "output.txt", true)}}, Allow},
		{Request{Tool: ToolBash, Command: "blocked"}, Deny},
		{Request{Tool: ToolBash, Command: "check"}, Ask},
		{Request{Tool: ToolSelfhosted, Change: true}, Ask},
	} {
		d, grant := e.Decide(t.Context(), "after", tc.req)
		require.Equal(t, tc.want, d.Behavior)
		require.Equal(t, tc.want == Allow, grant != nil)
	}

	locked, err := Load(t.Context(), Options{Root: fx.root, Cwd: fx.root, Home: fx.home, GOOS: "linux", Managed: Managed{NoBypass: true}})
	require.NoError(t, err)
	locked.SkipSessionPrompts()
	d, _ = locked.Decide(t.Context(), "locked", command)
	require.Equal(t, Ask, d.Behavior)
}
