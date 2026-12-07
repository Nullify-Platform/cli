package permissions

import (
	"bufio"
	"os"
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

// protectedAnyDepth are path elements that make a write ask at any depth below the trusted root.
var protectedAnyDepth = []string{".git", ".nullify", ".gitattributes"}

// protectedAtRoot are paths relative to the trusted root that make a write ask.
var protectedAtRoot = []string{
	".gitmodules",
	".husky",
	".pre-commit-config.yaml",
	"lefthook*.yml",
	".lefthook",
	"mise.toml",
	".mise.toml",
	".tool-versions",
	".envrc",
	".devcontainer",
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
	"AGENTS.md",
	"CLAUDE.md",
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

// guards holds the built-in path checks, compiled for one root and home folder.
type guards struct {
	fold        bool
	goos        string
	home        []string // spellings of the home folder
	root        []string // spellings of the trusted root
	hardDeny    []pathPattern
	hardDenyFS  []pathPattern // file tools only
	settings    []pathPattern // <root>/.nullify/settings.json, hard-denied to writes
	protected   []pathPattern
	sensitive   []string
	sensitiveOK []string
}

func newGuards(root, home, goos string) guards {
	fold := foldCase(goos)
	g := guards{
		fold:        fold,
		goos:        goos,
		home:        anchorSpellings(home, fold),
		root:        anchorSpellings(root, fold),
		sensitive:   foldAll(sensitiveNames, fold),
		sensitiveOK: foldAll(sensitiveExceptions, fold),
	}
	for _, p := range homeCredentialStores {
		g.hardDeny = append(g.hardDeny, fixedPattern(home, p, fold))
	}
	for _, p := range systemTrees {
		g.hardDenyFS = append(g.hardDenyFS, fixedPattern(p, "**", fold))
	}
	g.settings = append(g.settings, fixedPattern(root, ".nullify/settings.json", fold))
	for _, p := range protectedAnyDepth {
		g.protected = append(g.protected, pathPattern{anchors: g.root, pattern: foldString(p, fold), anyDepth: true})
	}
	for _, p := range protectedAtRoot {
		g.protected = append(g.protected, fixedPattern(root, p, fold))
	}
	for _, p := range shellStartupFiles {
		g.protected = append(g.protected, fixedPattern(home, p, fold))
	}
	if hooks := gitHooksPath(root, home); hooks != "" {
		g.protected = append(g.protected, fixedPattern(hooks, "**", fold))
	}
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

// hardDenied reports whether p (slash form, folded) is a credential store or Nullify's own folder.
func (g guards) hardDenied(p string, fileTool bool) bool {
	if matchAny(g.hardDeny, p) {
		return true
	}
	return fileTool && matchAny(g.hardDenyFS, p)
}

// isSettingsFile reports whether p is the project's settings file, which no tool may write.
func (g guards) isSettingsFile(p string) bool {
	return matchAny(g.settings, p)
}

// isProtected reports whether a write to p always asks.
func (g guards) isProtected(p string) bool {
	return !g.insideRoot(p) || matchAny(g.protected, p)
}

// insideRoot reports whether p is the trusted root or below it.
func (g guards) insideRoot(p string) bool {
	for _, r := range g.root {
		if _, ok := relWithin(r, p); ok {
			return true
		}
	}
	return false
}

// IsSensitive reports whether the file at path p (any form) likely holds secrets, such as .env or a private key.
// Reading such a file asks the user unless a rule names it.
func IsSensitive(p, goos string) bool {
	fold := foldCase(goos)
	return sensitiveName(foldString(slashClean(p), fold), foldAll(sensitiveNames, fold), foldAll(sensitiveExceptions, fold))
}

// isSensitive reports whether reading p sends a likely secret to Nullify.
func (g guards) isSensitive(p string) bool {
	return sensitiveName(p, g.sensitive, g.sensitiveOK)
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

// gitHooksPath returns the core.hooksPath folder of the repository at root, read from the git config files of the
// repository and then of the user without running git, or "". A relative folder is relative to root.
func gitHooksPath(root, home string) string {
	files := append(gitConfigFiles(root), filepath.Join(home, ".gitconfig"), filepath.Join(home, ".config", "git", "config"))
	for _, cfg := range files {
		v := readHooksPath(cfg)
		if v == "" {
			continue
		}
		switch {
		case strings.HasPrefix(v, "~/"):
			return filepath.Join(home, v[2:])
		case filepath.IsAbs(v):
			return filepath.Clean(v)
		default:
			return filepath.Join(root, v)
		}
	}
	return ""
}

// gitConfigFiles returns the config files of the repository at root. A worktree has a .git file that names its
// git folder, and that folder may name a common folder.
func gitConfigFiles(root string) []string {
	dotGit := filepath.Join(root, ".git")
	info, err := os.Stat(dotGit)
	if err != nil {
		return nil
	}
	if info.IsDir() {
		return []string{filepath.Join(dotGit, "config")}
	}
	data, err := os.ReadFile(dotGit)
	if err != nil {
		return nil
	}
	gitDir, ok := strings.CutPrefix(strings.TrimSpace(string(data)), "gitdir:")
	if !ok {
		return nil
	}
	gitDir = strings.TrimSpace(gitDir)
	if !filepath.IsAbs(gitDir) {
		gitDir = filepath.Join(root, gitDir)
	}
	files := []string{filepath.Join(gitDir, "config")}
	if common, err := os.ReadFile(filepath.Join(gitDir, "commondir")); err == nil {
		c := strings.TrimSpace(string(common))
		if !filepath.IsAbs(c) {
			c = filepath.Join(gitDir, c)
		}
		files = append(files, filepath.Join(c, "config"))
	}
	return files
}

// readHooksPath reads core.hooksPath from a git config file.
func readHooksPath(file string) string {
	f, err := os.Open(file)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()

	section := ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "[") {
			name := strings.Trim(line, "[] \t")
			section = strings.ToLower(strings.Fields(name + " ")[0])
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || section != "core" || !strings.EqualFold(strings.TrimSpace(key), "hooksPath") {
			continue
		}
		return strings.Trim(strings.TrimSpace(value), `"`)
	}
	return ""
}
