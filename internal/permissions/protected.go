package permissions

import (
	"path"
	"path/filepath"
	"strings"

	"github.com/nullify-platform/cli/internal/lib"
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

// guards holds the built-in path checks, compiled for one root and home folder. The credential stores, the settings
// file, the protected paths and the sensitive names always match without regard to case, on every system. A folder
// on Linux can ignore case too, such as a WSL mount of a Windows drive or an ext4 folder with casefold set, and a
// check that matches more names only asks or refuses more often.
type guards struct {
	root        []string // spellings of the trusted root, folded when the file system ignores case
	hardDeny    []pathPattern
	hardDenyFS  []pathPattern // file tools only
	settings    []pathPattern // <root>/.nullify/settings.json, hard-denied to writes
	protected   []pathPattern
	sensitive   []string
	sensitiveOK []string
	gitRunsCode bool // the git config of the repository or of the user names a program that git can run (see gitKeyRunsCode)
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
	g.settings = append(g.settings, fixedPattern(root, ".nullify/settings.json", true))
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

// isSettingsFile reports whether p is the project's settings file, which no tool may write.
func (g guards) isSettingsFile(p string) bool {
	return matchAny(g.settings, foldString(p, true))
}

// isProtected reports whether a write to p always asks.
func (g guards) isProtected(p string) bool {
	return !g.insideRoot(p) || matchAny(g.protected, foldString(p, true))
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

// maxGitIncludeDepth is the deepest chain of git config includes that is read, the same limit as git.
const maxGitIncludeDepth = 10

// gitConfigs is what the guards need from the git config files of the repository and of the user.
type gitConfigs struct {
	hooksPaths []string // every core.hooksPath folder
	includes   []string // every file that include.path or includeIf.<condition>.path names, as named and with links resolved
	runsCode   bool     // a key names a program that git can run for status, diff, log and similar commands
}

// readGitConfigs reads the git config files of the repository at root and of the user, and the files that they
// include, without running git. It follows symbolic links, as git does. A hooks folder or an included file can make
// git run code, so a write to it always asks. Every value counts, whatever file sets it and whatever the condition
// of an includeIf, so the result can hold more folders and files than git uses. A relative hooks folder is relative
// to root. A relative include is relative to the folder of the file that includes it, both as named and with links
// resolved.
func readGitConfigs(root, home string) gitConfigs {
	files := gitConfigFiles(root)
	files = append(files, filepath.Join(home, ".gitconfig"), filepath.Join(home, ".config", "git", "config"))

	var out gitConfigs
	seen := map[string]bool{}
	var read func(file string, depth int)
	read = func(file string, depth int) {
		if seen[file] || depth > maxGitIncludeDepth {
			return
		}
		seen[file] = true
		dirs := []string{filepath.Dir(file)}
		if resolved, err := ResolvePath(file); err == nil && resolved != file {
			out.includes = append(out.includes, resolved)
			if d := filepath.Dir(resolved); d != dirs[0] {
				dirs = append(dirs, d)
			}
		}
		for _, kv := range gitConfigEntries(file) {
			switch {
			case kv.section == "core" && kv.key == "hookspath" && kv.value != "":
				out.hooksPaths = append(out.hooksPaths, gitConfigPath(kv.value, root, home))
			case (kv.section == "include" || kv.section == "includeif") && kv.key == "path" && kv.value != "":
				for _, dir := range dirs {
					target := gitConfigPath(kv.value, dir, home)
					out.includes = append(out.includes, target)
					read(target, depth+1)
				}
			case gitKeyRunsCode(kv):
				out.runsCode = true
			}
		}
	}
	for _, f := range files {
		read(f, 0)
	}
	return out
}

// gitLFSFilter holds the values that git lfs install writes for the lfs filter. git-lfs reads no code from the
// folder, so these values do not count as code that an edit can change.
var gitLFSFilter = map[string]string{
	"clean":   "git-lfs clean -- %f",
	"smudge":  "git-lfs smudge -- %f",
	"process": "git-lfs filter-process",
}

// gitKeyRunsCode reports whether a git config key names a program that git status, diff, log, show, branch, blame,
// rev-parse or ls-files can run: a filter driver, a diff driver or an external diff, an fsmonitor hook, a pager, an
// SSH command or a signature program. Such a program, or a file that it loads from the folder, can be a file that an
// edit wrote.
func gitKeyRunsCode(kv gitConfigEntry) bool {
	switch kv.section {
	case "filter":
		if kv.subsection == "lfs" && gitLFSFilter[kv.key] == kv.value {
			return false
		}
		return kv.key == "clean" || kv.key == "smudge" || kv.key == "process"
	case "diff":
		return kv.key == "textconv" || kv.key == "command" || (kv.subsection == "" && kv.key == "external")
	case "core":
		switch kv.key {
		case "pager", "sshcommand":
			return kv.value != ""
		case "fsmonitor":
			return !gitBool(kv.value)
		}
	case "pager":
		return !gitBool(kv.value)
	case "gpg":
		return kv.key == "program"
	}
	return false
}

// gitBool reports whether a git config value is a boolean, which names no program.
func gitBool(v string) bool {
	switch strings.ToLower(v) {
	case "", "true", "false", "yes", "no", "on", "off", "1", "0":
		return true
	}
	return false
}

// gitConfigPath returns the path that a git config value names: ~/ is the home folder, and a relative path is
// relative to dir.
func gitConfigPath(v, dir, home string) string {
	switch {
	case strings.HasPrefix(v, "~/"):
		return filepath.Join(home, v[2:])
	case filepath.IsAbs(v):
		return filepath.Clean(v)
	default:
		return filepath.Join(dir, v)
	}
}

// gitConfigFiles returns the config files of the repository at root: the config of its git folder and, for a
// worktree, the config of its common folder.
func gitConfigFiles(root string) []string {
	gitDir, commonDir, ok := lib.GitDirs(filepath.Join(root, ".git"))
	if !ok {
		return nil
	}
	files := []string{filepath.Join(gitDir, "config")}
	if commonDir != gitDir {
		files = append(files, filepath.Join(commonDir, "config"))
	}
	return files
}

// gitConfigEntry is one key of a git config file. The section and the key are in lower case. The subsection keeps
// its case, as git does.
type gitConfigEntry struct {
	section, subsection, key, value string
}

// gitConfigEntries reads the keys of a git config file with lib.ReadLinkedGitFile, which follows links and refuses
// special files and large files. It reads "[section]", "[section "subsection"]" and "[section.subsection]" headers,
// a key on the same line as its header, "key = value" and "key" lines, quotes, escapes, comments and lines that
// continue with a backslash.
func gitConfigEntries(file string) []gitConfigEntry {
	data, err := lib.ReadLinkedGitFile(file)
	if err != nil {
		return nil
	}

	var out []gitConfigEntry
	section, subsection := "", ""
	text := strings.ReplaceAll(strings.ReplaceAll(string(data), "\r\n", "\n"), "\\\n", "")
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			header, rest, ok := cutGitHeader(line[1:])
			if !ok {
				continue
			}
			section, subsection = parseGitHeader(header)
			line = strings.TrimSpace(rest)
		}
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		key, value, _ := strings.Cut(line, "=")
		out = append(out, gitConfigEntry{
			section:    section,
			subsection: subsection,
			key:        strings.ToLower(strings.TrimSpace(key)),
			value:      gitConfigValue(value),
		})
	}
	return out
}

// cutGitHeader splits the text after the "[" of a section header at its "]", which can follow a quoted subsection
// that holds "]".
func cutGitHeader(s string) (header, rest string, ok bool) {
	quoted, escaped := false, false
	for i, r := range s {
		switch {
		case escaped:
			escaped = false
		case r == '\\':
			escaped = true
		case r == '"':
			quoted = !quoted
		case r == ']' && !quoted:
			return s[:i], s[i+1:], true
		}
	}
	return "", "", false
}

// parseGitHeader returns the section in lower case and the subsection of a header.
func parseGitHeader(header string) (section, subsection string) {
	header = strings.TrimSpace(header)
	if name, sub, ok := strings.Cut(header, " "); ok {
		return strings.ToLower(name), gitConfigValue(sub)
	}
	if name, sub, ok := strings.Cut(header, "."); ok {
		return strings.ToLower(name), sub
	}
	return strings.ToLower(header), ""
}

// gitConfigValue returns a config value as git reads it: quotes removed, escapes applied, and a comment after "#" or
// ";" outside quotes removed.
func gitConfigValue(v string) string {
	var b strings.Builder
	quoted, escaped := false, false
	for _, r := range strings.TrimSpace(v) {
		switch {
		case escaped:
			switch r {
			case 'n':
				b.WriteRune('\n')
			case 't':
				b.WriteRune('\t')
			default:
				b.WriteRune(r)
			}
			escaped = false
		case r == '\\':
			escaped = true
		case r == '"':
			quoted = !quoted
		case (r == '#' || r == ';') && !quoted:
			return strings.TrimSpace(b.String())
		default:
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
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
