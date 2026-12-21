package permissions

import (
	"path"
	"path/filepath"
	"strings"
)

// homeCredentialStores are hard-denied to every tool in every mode. The paths are relative to the home folder.
var homeCredentialStores = []string{
	".nullify",
	".ssh",
	".aws",
	".gnupg",
	".config/gcloud",
	".azure",
	".kube/config",
	".docker/config.json",
	".netrc",
	".npmrc",
	".pypirc",
	".git-credentials",
	".config/gh",
}

// systemTrees are hard-denied to the file tools.
var systemTrees = []string{"/proc", "/sys", "/dev"}

// protectedAnyDepth are path elements that make a write ask at any depth below the trusted root. The project
// instruction files are among them, because the chat reads them in every folder from the root down (see
// chat.MemoryFileNames), so a write to one changes what every later chat is told.
var protectedAnyDepth = []string{".git", ".nullify", ".gitattributes", "NULLIFY.md", "AGENTS.md", "CLAUDE.md"}

// protectedAtRoot are paths relative to the trusted root that make a write ask.
var protectedAtRoot = []string{
	".gitmodules",
	".husky",
	".pre-commit-config.yaml",
	"{,.}lefthook*.{yml,yaml,json,toml}",
	".lefthook",
	"mise.toml",
	".mise.toml",
	".tool-versions",
	".envrc",
	".devcontainer",
	".devcontainer.json",
	".gitconfig",
	".github",
	".gitlab",
	".gitlab-ci.yml",
	"bitbucket-pipelines.yml",
	"azure-pipelines.yml",
	".circleci",
	".buildkite",
	"Jenkinsfile",
	".vscode",
	".idea",
	".claude",
	".cursor",
	".mcp.json",
}

// shellStartupFiles are paths relative to the home folder that make a write ask.
var shellStartupFiles = []string{
	".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile",
	".zshrc", ".zprofile", ".zshenv", ".zlogin", ".zlogout",
	".config/fish", ".config/powershell",
}

// sensitiveNames are base-name patterns of files whose contents are likely secrets. Reading them asks.
var sensitiveNames = []string{
	".env", ".env.*",
	"*.pem", "*.key", "*.p12", "*.pfx", "*.p8", "*.ppk", "*.jks", "*.keystore",
	"id_*",
	"*.tfstate*", "*.tfvars", "*.tfvars.json",
	"credentials", "credentials.json",
	".npmrc", ".pypirc", ".netrc", ".vault-token", ".git-credentials", ".yarnrc.yml", ".s3cfg", ".boto",
	".htpasswd", ".pgpass",
	"kubeconfig*", "secrets.*", "*.secret*",
	".*history",
}

// sensitiveExceptions are base names that match sensitiveNames but hold no secrets by convention.
var sensitiveExceptions = []string{".env.example", ".env.sample", ".env.template", "id_*.pub"}

// guards holds the built-in path checks, compiled for one root and home folder. The credential stores, the settings
// file, the protected paths and the sensitive names always match without regard to case, on every system. A folder
// on Linux can ignore case too, such as a WSL mount of a Windows drive or an ext4 folder with casefold set, and a
// check that matches more names only asks or refuses more often.
type guards struct {
	root        []string // spellings of the trusted root, folded when the file system ignores case
	hardDeny    []pathPattern
	hardDenyFS  []pathPattern // file tools only
	settings    []pathPattern // <root>/.nullify/settings.json and settings.local.json, hard-denied to writes
	protected   []pathPattern
	sensitive   []string
	sensitiveOK []string
	gitRunsCode bool     // the git config names a program that a curated git subcommand can run (see gitKeyRunsCode)
	ignoreFiles []string // the global ignore files of git, which rg reads too
}

func newGuards(root, home, goos string) guards {
	g := guards{
		root:        anchorSpellings(root, foldCase(goos)),
		sensitive:   foldAll(sensitiveNames, true),
		sensitiveOK: foldAll(sensitiveExceptions, true),
	}
	for _, p := range homeCredentialStores {
		g.hardDeny = append(g.hardDeny, fixedPattern(home, p, true))
	}
	for _, p := range systemTrees {
		g.hardDenyFS = append(g.hardDenyFS, fixedPattern(p, "**", true))
	}
	g.settings = append(g.settings, fixedPattern(root, ".nullify/settings.json", true),
		fixedPattern(root, ".nullify/settings.local.json", true))
	rootAnchors := anchorSpellings(root, true)
	for _, p := range protectedAnyDepth {
		g.protected = append(g.protected, pathPattern{anchors: rootAnchors, pattern: foldString(p, true), anyDepth: true})
	}
	for _, p := range protectedAtRoot {
		g.protected = append(g.protected, fixedPattern(root, p, true))
	}
	for _, p := range shellStartupFiles {
		g.protected = append(g.protected, fixedPattern(home, p, true))
	}
	cfg := readGitConfigs(root, home)
	for _, hooks := range cfg.hooksPaths {
		g.protected = append(g.protected, fixedPattern(hooks, "**", true))
	}
	for _, f := range cfg.includes {
		g.protected = append(g.protected, fixedPattern(filepath.Dir(f), escapeGlob(filepath.Base(f)), true))
	}
	g.gitRunsCode = cfg.runsCode
	g.ignoreFiles = cfg.excludes
	return g
}

// fixedPattern is a pattern relative to dir, matched under every spelling of dir.
func fixedPattern(dir, rel string, fold bool) pathPattern {
	return pathPattern{anchors: anchorSpellings(dir, fold), pattern: foldString(rel, fold)}
}

func foldAll(in []string, fold bool) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = foldString(s, fold)
	}
	return out
}

// hardDenied reports whether p (slash form, folded when the file system ignores case) is a credential store or
// Nullify's own folder.
func (g guards) hardDenied(p string, fileTool bool) bool {
	p = foldString(p, true)
	if matchAny(g.hardDeny, p) {
		return true
	}
	return fileTool && matchAny(g.hardDenyFS, p)
}

// isSettingsFile reports whether p is a settings file of the project, which no tool may write. The files can hold
// hooks, which run commands.
func (g guards) isSettingsFile(p string) bool {
	return matchAny(g.settings, foldString(p, true))
}

// isProtected reports whether a write to p always asks.
func (g guards) isProtected(p string) bool {
	return !g.insideRoot(p) || matchAny(g.protected, foldString(p, true))
}

// insideRoot reports whether p is the trusted root or below it.
// scopeRoot returns the spellings of scope when scope is in root, and root when it is not.
func scopeRoot(root []string, scope string, fold bool) []string {
	if scope == "" {
		return root
	}
	spellings := anchorSpellings(scope, fold)
	for _, r := range root {
		for _, s := range spellings {
			if _, ok := relWithin(r, s); ok {
				return spellings
			}
		}
	}
	return root
}

func (g guards) insideRoot(p string) bool {
	for _, r := range g.root {
		if _, ok := relWithin(r, p); ok {
			return true
		}
	}
	return false
}

// IsSensitive reports whether the file at path p (any form) likely holds secrets, such as .env or a private key.
// Reading such a file asks the user unless a rule names it. The names match without regard to case on every system,
// as the guards do.
func IsSensitive(p, _ string) bool {
	return sensitiveName(foldString(slashClean(p), true), foldAll(sensitiveNames, true), foldAll(sensitiveExceptions, true))
}

// isSensitive reports whether reading p sends a likely secret to Nullify.
func (g guards) isSensitive(p string) bool {
	return sensitiveName(foldString(p, true), g.sensitive, g.sensitiveOK)
}

// sensitiveName applies the sensitive-file patterns to a slash path that is already folded when needed.
func sensitiveName(p string, sensitive, exceptions []string) bool {
	elems := strings.Split(p, "/")
	for _, e := range elems[:len(elems)-1] {
		if e == ".git" {
			return true
		}
	}
	base := path.Base(p)
	if base == ".git" {
		return true
	}
	for _, pat := range exceptions {
		if ok, _ := path.Match(pat, base); ok {
			return false
		}
	}
	for _, pat := range sensitive {
		if ok, _ := path.Match(pat, base); ok {
			return true
		}
	}
	return false
}

// windowsProblem returns why a Windows path is refused, or "".
func windowsProblem(p string) string {
	switch {
	case strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, `//`):
		return "network (UNC) and device paths are not allowed"
	}
	rest := p
	if len(rest) >= 2 && rest[1] == ':' {
		rest = rest[2:]
	}
	if strings.Contains(rest, ":") {
		return "alternate data streams are not allowed"
	}
	for _, part := range strings.FieldsFunc(rest, func(r rune) bool { return r == '\\' || r == '/' }) {
		if part == "." || part == ".." {
			continue
		}
		if strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
			return "path parts that end with a dot or a space are not allowed"
		}
		stem, _, _ := strings.Cut(strings.ToUpper(part), ".")
		if windowsDeviceNames[strings.TrimSpace(stem)] {
			return "Windows device names are not allowed"
		}
	}
	return ""
}

var windowsDeviceNames = map[string]bool{
	"CON": true, "PRN": true, "AUX": true, "NUL": true, "CONIN$": true, "CONOUT$": true,
	"COM1": true, "COM2": true, "COM3": true, "COM4": true, "COM5": true, "COM6": true, "COM7": true, "COM8": true,
	"COM9": true, "LPT1": true, "LPT2": true, "LPT3": true, "LPT4": true, "LPT5": true, "LPT6": true, "LPT7": true,
	"LPT8": true, "LPT9": true,
}

func matchAny(patterns []pathPattern, p string) bool {
	for _, pat := range patterns {
		if pat.match(p) {
			return true
		}
	}
	return false
}

// escapeGlob escapes the glob characters of a file name, so that a pattern matches only that name.
func escapeGlob(name string) string {
	var b strings.Builder
	for _, r := range name {
		if strings.ContainsRune(`*?[]{}\`, r) {
			b.WriteRune('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}
