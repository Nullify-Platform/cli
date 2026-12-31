package chat

import (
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
	parsed, ok := lib.ParseRemote(remote)
	if !ok {
		return ""
	}
	return SafeLine(parsed.Hostname() + "/" + strings.Join(parsed.Path, "/"))
}

// PromptContext is what the extra system prompt tells Nullify about the terminal session.
type PromptContext struct {
	Cwd  string
	Repo Repo
	OS   string
	// Mode is the permission mode: default, acceptEdits or plan.
	Mode string
	// PersonaMode selects Developer ("dev"), Security Engineer ("sec"), or Workforce ("workforce") framing.
	PersonaMode string
	// UserType is the caller's canonical persona (security_leader, engineering_leader, security_engineer, software_engineer, employee).
	UserType string
	// LeadTeamIDs are the team IDs that the user leads, if any.
	LeadTeamIDs []string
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

// PersonaSystemPrompt returns a full system prompt tailored to personaMode ("dev", "sec", or "workforce")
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
	case "workforce":
		return "You are Nullify in Workforce Mode — a calm, helpful enterprise AI assistant with built-in security guidance. " +
			"Answer clearly without unnecessary security jargon, follow organizational ways of working and policies, " +
			"and help the user with action items, knowledge search, and everyday workflows."
	default:
		return "You are Nullify, a security-aware engineering assistant in the terminal. " +
			"Use available local and Nullify platform tools to answer accurately with evidence from the workspace and organization."
	}
}

// PersonaSystemPromptFor returns PersonaSystemPrompt enriched with specific canonical userType and team-leader context.
func PersonaSystemPromptFor(personaMode, userType string, leadTeamIDs []string) string {
	var b strings.Builder
	b.WriteString(PersonaSystemPrompt(personaMode))
	switch strings.ToLower(strings.TrimSpace(userType)) {
	case "security_leader":
		b.WriteString(" Caller role: Security leader (focus on program posture, risk trends, remediation campaigns, policy governance, and executive summaries).")
	case "engineering_leader":
		b.WriteString(" Caller role: Engineering leader (focus on team delivery velocity, PR review health, security debt ownership, and team ways of working).")
	case "security_engineer":
		b.WriteString(" Caller role: Security engineer (focus on exploitability triage, blast radius, attack paths, and remediation).")
	case "software_engineer":
		b.WriteString(" Caller role: Software engineer (focus on code quality, tests, dependency safety, and preventing regressions).")
	case "employee":
		b.WriteString(" Caller role: Employee (focus on clear, plain-language assistance, action items, and organizational ways of working).")
	}
	if safeTeams := safeIDList(leadTeamIDs); len(safeTeams) > 0 {
		b.WriteString(" Leads teams: " + strings.Join(safeTeams, ", ") + " (can manage ways of working for those teams).")
	}
	return b.String()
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
	case "workforce":
		b.WriteString(" Persona: Workforce (employee: prioritize clear plain-language help, action items, search, and ways of working).")
	}
	if ut := SafeLine(strings.TrimSpace(pc.UserType)); ut != "" {
		b.WriteString(" Role: " + ut + ".")
	}
	if safeTeams := safeIDList(pc.LeadTeamIDs); len(safeTeams) > 0 {
		b.WriteString(" LeadTeams: " + strings.Join(safeTeams, ",") + ".")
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

func safeIDList(ids []string) []string {
	var out []string
	for _, id := range ids {
		if cleaned := SafeLine(strings.TrimSpace(id)); cleaned != "" {
			out = append(out, cleaned)
		}
	}
	return out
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
