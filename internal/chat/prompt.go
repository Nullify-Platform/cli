package chat

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/nullify-platform/cli/internal/lib"
)

// maxExtraPromptBytes keeps the extra system prompt under the server's 1000 character cap.
const maxExtraPromptBytes = 900

// Repo describes the git repository around a folder. The CLI reads it from the files in .git, so it runs no git
// command before the user trusts the folder.
type Repo struct {
	// Root is the folder that contains .git, or "" when the folder is not in a repository.
	Root string
	// Remote is host/owner/name of the origin remote, without credentials.
	Remote string
	// Branch is the checked-out branch, or "" for a detached HEAD.
	Branch string
}

// ReadRepo finds the repository that contains dir and reads its branch and origin remote. It reads only small
// regular files, so a repository that the user does not trust yet cannot make it wait or use all memory.
func ReadRepo(dir string) Repo {
	for current := dir; ; {
		gitPath := filepath.Join(current, ".git")
		if _, err := os.Stat(gitPath); err == nil {
			repo := Repo{Root: current}
			if gitDir, commonDir, ok := lib.GitDirs(gitPath); ok {
				repo.Branch = readBranch(filepath.Join(gitDir, "HEAD"))
				repo.Remote = RemoteName(lib.OriginURL(filepath.Join(commonDir, "config")))
			}
			return repo
		}
		parent := filepath.Dir(current)
		if parent == current {
			return Repo{}
		}
		current = parent
	}
}

func readBranch(headPath string) string {
	data, err := lib.ReadGitFile(headPath)
	if err != nil {
		return ""
	}
	branch, ok := strings.CutPrefix(strings.TrimSpace(string(data)), "ref: refs/heads/")
	if !ok {
		return ""
	}
	return SafeLine(branch)
}

// RemoteName returns host/owner/name for a git remote URL. It drops credentials, ports, schemes and a .git suffix,
// and returns "" for a URL it cannot read. It keeps the full path, so a GitLab subgroup stays in it. An Azure DevOps
// remote becomes dev.azure.com/<organization>/<project>/_git/<name> in every form (HTTPS, SSH and the old
// visualstudio.com host), because Nullify binds an Azure repository only when its organization matches.
func RemoteName(remote string) string {
	var host, path string
	switch {
	case strings.Contains(remote, "://"):
		u, err := url.Parse(remote)
		if err != nil {
			return ""
		}
		host, path = u.Hostname(), u.Path
	case strings.Contains(remote, ":"):
		hostPart, pathPart, _ := strings.Cut(remote, ":")
		if at := strings.LastIndex(hostPart, "@"); at >= 0 {
			hostPart = hostPart[at+1:]
		}
		if len(hostPart) <= 1 {
			return ""
		}
		host, path = hostPart, pathPart
	default:
		return ""
	}

	path = strings.TrimSuffix(strings.Trim(path, "/"), ".git")
	if host == "" || path == "" {
		return ""
	}
	host = strings.ToLower(host)
	if azureHost, azurePath, ok := azureRemote(host, path); ok {
		host, path = azureHost, azurePath
	}
	return SafeLine(host + "/" + path)
}

// azureRemote returns the dev.azure.com form of an Azure DevOps remote. ok is false for a host that is not Azure
// DevOps, or a path that does not name an organization, a project and a repository.
func azureRemote(host, path string) (string, string, bool) {
	parts := strings.Split(path, "/")
	switch {
	case host == "ssh.dev.azure.com" || host == "vs-ssh.visualstudio.com":
		if len(parts) != 4 || parts[0] != "v3" {
			return "", "", false
		}
		return "dev.azure.com", parts[1] + "/" + parts[2] + "/_git/" + parts[3], true
	case strings.HasSuffix(host, ".visualstudio.com"):
		organization := strings.TrimSuffix(host, ".visualstudio.com")
		if strings.EqualFold(parts[0], "DefaultCollection") {
			parts = parts[1:]
		}
		if len(parts) != 3 || parts[1] != "_git" {
			return "", "", false
		}
		return "dev.azure.com", organization + "/" + strings.Join(parts, "/"), true
	}
	return "", "", false
}

// PromptContext is what the extra system prompt tells Nullify about the terminal session.
type PromptContext struct {
	Cwd  string
	Repo Repo
	OS   string
	// Mode is the permission mode: default, acceptEdits or plan.
	Mode string
	// PersonaMode selects Developer ("dev") or Security Engineer ("sec") framing.
	PersonaMode string
	// LocalTools is set when the turn declares local tools.
	LocalTools bool
	// RepoSent is set when the message carries the repository in Message.LocalRepository, so the prompt leaves it out.
	RepoSent bool
}

// LocalRepositoryOf returns the LocalRepository of repo, or nil when repo has no remote.
func LocalRepositoryOf(repo Repo) *LocalRepository {
	if repo.Remote == "" {
		return nil
	}
	return &LocalRepository{Remote: repo.Remote, Branch: repo.Branch}
}

// PersonaSystemPrompt returns a full system prompt tailored to personaMode ("dev" or "sec")
// for direct AI Gateway sessions.
func PersonaSystemPrompt(personaMode string) string {
	switch strings.ToLower(strings.TrimSpace(personaMode)) {
	case "dev":
		return "You are Nullify in Developer Mode — an autonomous software engineering partner with built-in security guardrails. " +
			"Prioritize shipping clean, well-tested code, following repository execution recipes and standing ground rules, " +
			"checking packages against the Developer firewall package policy before adding dependencies, and preventing security regressions in diffs and PRs."
	case "sec":
		return "You are Nullify in Security Engineer Mode — a product security and SecOps command center partner. " +
			"Prioritize triaging findings by exploitability and blast radius, analyzing cloud exposures, attack paths, and IAM posture, " +
			"auditing break-glass firewall overrides, driving remediation campaigns, and producing precise, evidence-backed security guidance."
	default:
		return "You are Nullify, a security-aware engineering assistant in the terminal. " +
			"Use available local and Nullify platform tools to answer accurately with evidence from the workspace and organization."
	}
}

// ExtraSystemPrompt returns the extra system prompt of a turn, at most 900 bytes. The mode and local tool
// instructions come first, so a long folder path cannot push them past the limit.
func ExtraSystemPrompt(pc PromptContext) string {
	var b strings.Builder
	b.WriteString("Terminal session in the Nullify CLI.")
	switch strings.ToLower(strings.TrimSpace(pc.PersonaMode)) {
	case "dev":
		b.WriteString(" Persona: Developer (software engineer: prioritize clean implementation, tests, recipes, and preventing regressions).")
	case "sec":
		b.WriteString(" Persona: Security Engineer (AppSec/SecOps: prioritize risk triage, blast radius, campaigns, overrides, and posture).")
	}
	if !pc.LocalTools {
		b.WriteString(" Local tools are off in this session: you cannot read or change files on the user's computer.")
	} else {
		b.WriteString(" Mode: " + pc.Mode + ".")
		switch pc.Mode {
		case "plan":
			b.WriteString(" Plan mode: do not change files or run commands; read what you need and give a plan.")
		case "acceptEdits":
			b.WriteString(" File edits in the folder run without asking; commands still ask.")
		}
	}

	b.WriteString(" os=" + pc.OS)
	if pc.Repo.Remote != "" && !pc.RepoSent {
		b.WriteString("; repo=" + pc.Repo.Remote)
	}
	if pc.Repo.Branch != "" && !pc.RepoSent {
		b.WriteString(" branch=" + pc.Repo.Branch)
	}
	b.WriteString("; cwd=" + pc.Cwd)
	return truncateUTF8(b.String(), maxExtraPromptBytes)
}

func truncateUTF8(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	s = s[:limit]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}
