package chat

import (
	"bufio"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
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

// ReadRepo finds the repository that contains dir and reads its branch and origin remote.
func ReadRepo(dir string) Repo {
	for current := dir; ; {
		gitPath := filepath.Join(current, ".git")
		if info, err := os.Stat(gitPath); err == nil {
			gitDir, commonDir := gitDirs(gitPath, info)
			return Repo{
				Root:   current,
				Branch: readBranch(filepath.Join(gitDir, "HEAD")),
				Remote: readOriginRemote(filepath.Join(commonDir, "config")),
			}
		}
		parent := filepath.Dir(current)
		if parent == current {
			return Repo{}
		}
		current = parent
	}
}

// gitDirs returns the git directory and the common directory for a .git path. A worktree has a .git file that
// points to its git directory, and that directory names the common directory.
func gitDirs(gitPath string, info os.FileInfo) (string, string) {
	if info.IsDir() {
		return gitPath, gitPath
	}

	data, err := os.ReadFile(gitPath)
	if err != nil {
		return gitPath, gitPath
	}
	gitDir, ok := strings.CutPrefix(strings.TrimSpace(string(data)), "gitdir:")
	if !ok {
		return gitPath, gitPath
	}
	gitDir = strings.TrimSpace(gitDir)
	if !filepath.IsAbs(gitDir) {
		gitDir = filepath.Join(filepath.Dir(gitPath), gitDir)
	}

	common, err := os.ReadFile(filepath.Join(gitDir, "commondir"))
	if err != nil {
		return gitDir, gitDir
	}
	commonDir := strings.TrimSpace(string(common))
	if !filepath.IsAbs(commonDir) {
		commonDir = filepath.Join(gitDir, commonDir)
	}
	return gitDir, filepath.Clean(commonDir)
}

func readBranch(headPath string) string {
	data, err := os.ReadFile(headPath)
	if err != nil {
		return ""
	}
	branch, ok := strings.CutPrefix(strings.TrimSpace(string(data)), "ref: refs/heads/")
	if !ok {
		return ""
	}
	return SafeLine(branch)
}

func readOriginRemote(configPath string) string {
	f, err := os.Open(configPath)
	if err != nil {
		return ""
	}
	defer f.Close()

	inOrigin := false
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "[") {
			inOrigin = line == `[remote "origin"]`
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if inOrigin && ok && strings.TrimSpace(key) == "url" {
			return RemoteName(strings.TrimSpace(value))
		}
	}
	return ""
}

// RemoteName returns host/owner/name for a git remote URL. It drops credentials, ports, schemes and a .git suffix,
// and returns "" for a URL it cannot read.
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
	return SafeLine(strings.ToLower(host) + "/" + path)
}

// PromptContext is what the extra system prompt tells Nullify about the terminal session.
type PromptContext struct {
	Cwd  string
	Repo Repo
	OS   string
	// Mode is the permission mode: default, acceptEdits or plan.
	Mode string
	// LocalTools is set when the turn declares local tools.
	LocalTools bool
}

// ExtraSystemPrompt returns the extra system prompt of a turn, at most 900 bytes. The mode and local tool
// instructions come first, so a long folder path cannot push them past the limit.
func ExtraSystemPrompt(pc PromptContext) string {
	var b strings.Builder
	b.WriteString("Terminal session in the Nullify CLI.")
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
		b.WriteString(" If NULLIFY.md exists in cwd, read it before working on code.")
	}

	b.WriteString(" os=" + pc.OS)
	if pc.Repo.Remote != "" {
		b.WriteString("; repo=" + pc.Repo.Remote)
	}
	if pc.Repo.Branch != "" {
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
