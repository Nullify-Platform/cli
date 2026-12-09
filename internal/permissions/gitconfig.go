package permissions

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"github.com/nullify-platform/cli/internal/lib"
)

const (
	// maxGitIncludeDepth is the deepest chain of git config includes that is read, the same limit as git.
	maxGitIncludeDepth = 10
	// maxSubmoduleDepth is the deepest chain of submodules whose config is read.
	maxSubmoduleDepth = 8
	// maxSubmoduleRepos is the most submodule repositories whose config is read.
	maxSubmoduleRepos = 256
	// maxSubmoduleVisits is the most folders that the search for submodule git folders reads.
	maxSubmoduleVisits = 4096
)

// gitConfigs is what the guards need from the git config files that git reads for the project.
type gitConfigs struct {
	hooksPaths []string // every core.hooksPath folder, relative ones under each work tree
	includes   []string // every file that include.path or includeIf.<condition>.path names, as named and with links resolved
	excludes   []string // every core.excludesFile and the default global ignore file
	runsCode   bool     // a key names a program that a curated git subcommand can run (see gitKeyRunsCode)
}

// gitConfigReader collects gitConfigs from config files and their includes.
type gitConfigReader struct {
	root, home string
	trees      []string // the work trees of the repository and of its submodules
	out        gitConfigs
	seen       map[string]bool
	hooks      []string // core.hooksPath values, made absolute for each work tree at the end
	promisor   bool     // a remote is a promisor remote, so git can fetch missing objects for log, show, diff and blame
	fetchTool  bool     // a key names a program that a fetch runs (see gitFetchKey)
}

// readGitConfigs reads the git config files that git reads for the repository at root, without running git: the
// system file (GIT_CONFIG_SYSTEM, or the files at the usual places), the user files (GIT_CONFIG_GLOBAL, ~/.gitconfig
// and $XDG_CONFIG_HOME/git/config), the files of the repository (config and config.worktree of its git folder and
// common folder), the files of its submodules, the keys in GIT_CONFIG_COUNT, and the files that they include. It
// follows symbolic links, as git does. A hooks folder or an included file can make git run code, so a write to it
// always asks. Every value counts, whatever file sets it and whatever the condition of an includeIf, so the result
// can hold more folders and files than git uses. A relative hooks folder counts under each work tree. A relative
// include is relative to the folder of the file that includes it, both as named and with links resolved.
func readGitConfigs(root, home string) gitConfigs {
	r := &gitConfigReader{root: root, home: home, trees: []string{root}, seen: map[string]bool{}}

	repoFiles := gitRepoConfigFiles(filepath.Join(root, ".git"))
	repoFiles = append(repoFiles, r.submoduleConfigFiles(root)...)
	for _, f := range systemGitConfigFiles() {
		r.readFile(f, 0)
	}
	for _, f := range globalGitConfigFiles(home) {
		r.readFile(f, 0)
	}
	for _, f := range repoFiles {
		r.readFile(f, 0)
	}
	r.addEntries(envGitConfigEntries(), nil, 0)
	r.addEntries(envGitConfigParameters(), nil, 0)
	for _, name := range gitFetchEnv {
		r.fetchTool = r.fetchTool || programInProject(os.Getenv(name), root, home)
	}

	r.out.excludes = append(r.out.excludes, globalGitIgnoreFile(home))
	for _, h := range r.hooks {
		if filepath.IsAbs(h) {
			r.out.hooksPaths = append(r.out.hooksPaths, h)
			continue
		}
		for _, tree := range r.trees {
			r.out.hooksPaths = append(r.out.hooksPaths, filepath.Join(tree, h))
		}
	}
	r.out.runsCode = r.out.runsCode || (r.promisor && r.fetchTool)
	return r.out
}

// readFile reads one config file and the files that it includes.
func (r *gitConfigReader) readFile(file string, depth int) {
	if r.seen[file] || depth > maxGitIncludeDepth {
		return
	}
	r.seen[file] = true
	dirs := []string{filepath.Dir(file)}
	if resolved, err := ResolvePath(file); err == nil && resolved != file {
		r.out.includes = append(r.out.includes, resolved)
		if d := filepath.Dir(resolved); d != dirs[0] {
			dirs = append(dirs, d)
		}
	}
	r.addEntries(r.fileEntries(file), dirs, depth)
}

// fileEntries reads the keys of a config file. A file that exists but cannot be read, or that is larger than 1 MiB,
// can hold any key, so it counts as one that makes git run code, and a write to it always asks.
func (r *gitConfigReader) fileEntries(file string) []gitConfigEntry {
	data, err := lib.ReadLinkedGitFile(file)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return nil
	}
	if err != nil {
		r.out.runsCode = true
		r.out.includes = append(r.out.includes, file)
		return nil
	}
	return parseGitConfig(data)
}

// addEntries applies the keys of one config file. dirs holds the folders that a relative include is relative to; it
// is empty for keys from the environment, for which git refuses a relative include.
func (r *gitConfigReader) addEntries(entries []gitConfigEntry, dirs []string, depth int) {
	for _, kv := range entries {
		switch {
		case kv.section == "core" && kv.key == "hookspath" && kv.value != "":
			r.hooks = append(r.hooks, gitConfigPath(kv.value, "", r.home))
		case kv.section == "core" && kv.key == "excludesfile" && kv.value != "":
			r.out.excludes = append(r.out.excludes, gitConfigPath(kv.value, r.root, r.home))
		case (kv.section == "include" || kv.section == "includeif") && kv.key == "path" && kv.value != "":
			includeDirs := dirs
			if len(includeDirs) == 0 {
				includeDirs = []string{""}
			}
			for _, dir := range includeDirs {
				target := gitConfigPath(kv.value, dir, r.home)
				if !filepath.IsAbs(target) {
					continue
				}
				r.out.includes = append(r.out.includes, target)
				r.readFile(target, depth+1)
			}
		case kv.section == "remote" && kv.key == "promisor" && gitTrue(kv.value),
			kv.section == "extensions" && kv.key == "partialclone" && kv.value != "":
			r.promisor = true
		case gitFetchKey(kv):
			r.fetchTool = true
		case gitKeyRunsCode(kv, r.root, r.home):
			r.out.runsCode = true
		}
	}
}

// gitRepoConfigFiles returns the config files of the repository whose .git is at dotGit: the config and
// config.worktree of its git folder and, for a linked worktree, of its common folder.
func gitRepoConfigFiles(dotGit string) []string {
	gitDir, commonDir, ok := lib.GitDirs(dotGit)
	if !ok {
		return nil
	}
	files := []string{filepath.Join(gitDir, "config"), filepath.Join(gitDir, "config.worktree")}
	if commonDir != gitDir {
		files = append(files, filepath.Join(commonDir, "config"), filepath.Join(commonDir, "config.worktree"))
	}
	return files
}

// submoduleConfigFiles returns the config files of the submodules of the repository at tree, at every depth: the
// repositories in the modules folder of its common folder, where git keeps the git folders of submodules, and the
// .git of each path that .gitmodules names. git status, diff and ls-files can run git in a submodule with its own
// config. It adds the work tree of each submodule to r.trees.
func (r *gitConfigReader) submoduleConfigFiles(tree string) []string {
	var files []string
	repos, visits := 0, 0
	var visitTree func(tree string, depth int)
	var visitModules func(dir string, depth int)
	visitModules = func(dir string, depth int) {
		if visits++; depth > maxSubmoduleDepth || visits > maxSubmoduleVisits {
			return
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range entries {
			if !e.IsDir() || repos >= maxSubmoduleRepos {
				continue
			}
			sub := filepath.Join(dir, e.Name())
			if info, err := os.Stat(filepath.Join(sub, "config")); err != nil || !info.Mode().IsRegular() {
				visitModules(sub, depth+1)
				continue
			}
			repos++
			files = append(files, filepath.Join(sub, "config"), filepath.Join(sub, "config.worktree"))
			for _, kv := range r.fileEntries(filepath.Join(sub, "config")) {
				if kv.section == "core" && kv.key == "worktree" && kv.value != "" {
					r.trees = append(r.trees, gitConfigPath(kv.value, sub, r.home))
				}
			}
			visitModules(filepath.Join(sub, "modules"), depth+1)
		}
	}
	visitTree = func(tree string, depth int) {
		if depth > maxSubmoduleDepth {
			return
		}
		if gitDir, commonDir, ok := lib.GitDirs(filepath.Join(tree, ".git")); ok {
			visitModules(filepath.Join(gitDir, "modules"), depth)
			if commonDir != gitDir {
				visitModules(filepath.Join(commonDir, "modules"), depth)
			}
		}
		for _, kv := range r.fileEntries(filepath.Join(tree, ".gitmodules")) {
			if kv.section != "submodule" || kv.key != "path" || kv.value == "" || repos >= maxSubmoduleRepos {
				continue
			}
			sub := filepath.Join(tree, kv.value)
			if subFiles := gitRepoConfigFiles(filepath.Join(sub, ".git")); len(subFiles) > 0 {
				repos++
				files = append(files, subFiles...)
				r.trees = append(r.trees, sub)
				visitTree(sub, depth+1)
			}
		}
	}
	visitTree(tree, 0)
	return files
}

// systemGitConfigFiles returns the system config files that git can read: GIT_CONFIG_SYSTEM when it is set, or
// none when GIT_CONFIG_NOSYSTEM is true. Otherwise the place of the file depends on how git was built, so every usual
// place counts: /etc/gitconfig, the etc and share/git-core folders next to each git on PATH, the files of the Apple
// command line tools and of Git for Windows.
func systemGitConfigFiles() []string {
	if gitTrue(os.Getenv("GIT_CONFIG_NOSYSTEM")) {
		return nil
	}
	if f := os.Getenv("GIT_CONFIG_SYSTEM"); f != "" {
		return []string{f}
	}
	files := []string{"/etc/gitconfig"}
	if git, err := exec.LookPath("git"); err == nil {
		bins := []string{filepath.Dir(git)}
		if resolved, err := filepath.EvalSymlinks(git); err == nil {
			bins = append(bins, filepath.Dir(resolved))
		}
		for _, bin := range bins {
			prefix := filepath.Dir(bin)
			files = append(files, filepath.Join(prefix, "etc", "gitconfig"),
				filepath.Join(prefix, "share", "git-core", "gitconfig"),
				filepath.Join(prefix, "mingw64", "etc", "gitconfig"))
		}
	}
	switch runtime.GOOS {
	case "darwin":
		files = append(files, "/Library/Developer/CommandLineTools/usr/share/git-core/gitconfig",
			"/Applications/Xcode.app/Contents/Developer/usr/share/git-core/gitconfig")
	case "windows":
		if dir := os.Getenv("PROGRAMDATA"); dir != "" {
			files = append(files, filepath.Join(dir, "Git", "config"))
		}
	}
	return files
}

// globalGitConfigFiles returns the user config files that git can read: GIT_CONFIG_GLOBAL when it is set, and
// ~/.gitconfig and $XDG_CONFIG_HOME/git/config (~/.config/git/config when XDG_CONFIG_HOME is not set).
func globalGitConfigFiles(home string) []string {
	files := []string{filepath.Join(home, ".gitconfig"), filepath.Join(xdgConfigHome(home), "git", "config")}
	if f := os.Getenv("GIT_CONFIG_GLOBAL"); f != "" {
		files = append(files, gitConfigPath(f, "", home))
	}
	return files
}

// globalGitIgnoreFile returns the default global ignore file of git, which rg also reads.
func globalGitIgnoreFile(home string) string {
	return filepath.Join(xdgConfigHome(home), "git", "ignore")
}

func xdgConfigHome(home string) string {
	if dir := os.Getenv("XDG_CONFIG_HOME"); dir != "" {
		return dir
	}
	return filepath.Join(home, ".config")
}

// envGitConfigEntries returns the keys that GIT_CONFIG_COUNT, GIT_CONFIG_KEY_<n> and GIT_CONFIG_VALUE_<n> give.
func envGitConfigEntries() []gitConfigEntry {
	n, err := strconv.Atoi(os.Getenv("GIT_CONFIG_COUNT"))
	if err != nil {
		return nil
	}
	var out []gitConfigEntry
	for i := range min(n, 1000) {
		key := os.Getenv("GIT_CONFIG_KEY_" + strconv.Itoa(i))
		out = append(out, newGitConfigEntry(strings.ToLower(key), os.Getenv("GIT_CONFIG_VALUE_"+strconv.Itoa(i))))
	}
	return out
}

// envGitConfigParameters returns the keys that GIT_CONFIG_PARAMETERS gives, the variable that git -c sets for the
// programs that git runs: words in single quotes (see singleQuotedWord) of the form 'key=value' or 'key'='value',
// split by white space. git refuses a variable that does not parse, so it then gives no keys.
func envGitConfigParameters() []gitConfigEntry {
	s := os.Getenv("GIT_CONFIG_PARAMETERS")
	var out []gitConfigEntry
	for {
		s = strings.TrimLeft(s, " \t\n\v\f\r")
		if s == "" {
			return out
		}
		key, rest, ok := singleQuotedWord(s)
		if !ok {
			return nil
		}
		value := ""
		if strings.HasPrefix(rest, "=") {
			if value, rest, ok = singleQuotedWord(rest[1:]); !ok {
				return nil
			}
		} else {
			key, value, _ = strings.Cut(key, "=")
		}
		out = append(out, newGitConfigEntry(strings.ToLower(key), value))
		s = rest
	}
}

// singleQuotedWord reads a word in single quotes as git does (sq_dequote_step): after a closing quote, a backslash
// and a quote or "!" and then an opening quote add that character and continue the word. It returns the word and
// the text after it.
func singleQuotedWord(s string) (word, rest string, ok bool) {
	if !strings.HasPrefix(s, "'") {
		return "", "", false
	}
	var b strings.Builder
	s = s[1:]
	for {
		end := strings.IndexByte(s, '\'')
		if end < 0 {
			return "", "", false
		}
		b.WriteString(s[:end])
		s = s[end+1:]
		if len(s) < 3 || s[0] != '\\' || (s[1] != '\'' && s[1] != '!') || s[2] != '\'' {
			return b.String(), s, true
		}
		b.WriteByte(s[1])
		s = s[3:]
	}
}

// gitFetchEnv are the environment variables that name a program that git runs when it fetches.
var gitFetchEnv = []string{"GIT_ASKPASS", "SSH_ASKPASS", "GIT_SSH", "GIT_SSH_COMMAND"}

// gitLFSFilter holds the values that git lfs install writes for the lfs filter. git-lfs reads no code from the
// folder, so these values do not count as code that an edit can change.
var gitLFSFilter = map[string]string{
	"clean":   "git-lfs clean -- %f",
	"smudge":  "git-lfs smudge -- %f",
	"process": "git-lfs filter-process",
}

// gitFetchKey reports whether a git config key names a program that git runs when it fetches: core.sshCommand,
// core.gitProxy, core.askPass, a credential helper, or the upload-pack program of a remote.
func gitFetchKey(kv gitConfigEntry) bool {
	if kv.value == "" {
		return false
	}
	switch kv.section {
	case "core":
		return kv.key == "sshcommand" || kv.key == "gitproxy" || kv.key == "askpass"
	case "credential":
		return kv.key == "helper"
	case "remote":
		return kv.key == "uploadpack"
	}
	return false
}

// gitKeyRunsCode reports whether a git config key names a program that git status, diff, log, show, branch, blame,
// rev-parse or ls-files can run, and that can be, or can load, a file that an automatic edit wrote: a filter driver,
// a diff driver or an external diff, an fsmonitor hook, or a signature program (log --show-signature) that is
// relative or inside the project. A pager never runs, because the shell sets GIT_PAGER=cat and gives git no
// terminal. The programs that a fetch runs count only in a partial clone (see gitFetchKey and readGitConfigs), where
// git can fetch missing objects.
func gitKeyRunsCode(kv gitConfigEntry, root, home string) bool {
	switch kv.section {
	case "filter":
		if kv.subsection == "lfs" && gitLFSFilter[kv.key] == kv.value {
			return false
		}
		return kv.key == "clean" || kv.key == "smudge" || kv.key == "process"
	case "diff":
		return kv.key == "textconv" || kv.key == "command" || (kv.subsection == "" && kv.key == "external")
	case "core":
		return kv.key == "fsmonitor" && !gitBool(kv.value)
	case "gpg":
		return kv.key == "program" && programInProject(kv.value, root, home)
	}
	return false
}

// programInProject reports whether a program that git runs with no shell can be a file in the project: a relative
// path with a folder, or an absolute path inside the project, as named or with links resolved. A name with no
// folder is found in PATH, and a PATH folder in the project suspends the rules on its own (see pathReachesProject).
func programInProject(v, root, home string) bool {
	if v == "" || (!strings.ContainsAny(v, `/\`) && !strings.HasPrefix(v, "~")) {
		return false
	}
	p := gitConfigPath(v, "", home)
	if !filepath.IsAbs(p) {
		return true
	}
	paths := []string{p}
	if resolved, err := ResolvePath(p); err == nil {
		paths = append(paths, resolved)
	}
	for _, anchor := range anchorSpellings(root, true) {
		for _, c := range paths {
			if _, ok := relWithin(anchor, foldString(slashClean(c), true)); ok {
				return true
			}
		}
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

// gitTrue reports whether a git config value or environment variable is a true boolean.
func gitTrue(v string) bool {
	switch strings.ToLower(v) {
	case "true", "yes", "on", "1":
		return true
	}
	return false
}

// gitConfigPath returns the path that a git config value names: ~/ is the home folder, and a relative path is
// relative to dir. With no dir, a relative path stays relative.
func gitConfigPath(v, dir, home string) string {
	switch {
	case strings.HasPrefix(v, "~/"):
		return filepath.Join(home, v[2:])
	case filepath.IsAbs(v):
		return filepath.Clean(v)
	case dir == "":
		return filepath.Clean(v)
	default:
		return filepath.Join(dir, v)
	}
}

// gitConfigEntry is one key of a git config file. The section and the key are in lower case. The subsection keeps
// its case when the header quotes it, as git does.
type gitConfigEntry struct {
	section, subsection, key, value string
}

// newGitConfigEntry splits a full key name such as filter.nb.clean into its section, subsection and key.
func newGitConfigEntry(name, value string) gitConfigEntry {
	first, last := strings.IndexByte(name, '.'), strings.LastIndexByte(name, '.')
	if first < 0 {
		return gitConfigEntry{section: name, value: value}
	}
	kv := gitConfigEntry{section: name[:first], key: name[last+1:], value: value}
	if last > first {
		kv.subsection = name[first+1 : last]
	}
	return kv
}

// parseGitConfig reads the keys of a git config file as the parser of git (config.c) does: a UTF-8 byte order mark
// at the start, "[section]", "[section.subsection]" and "[section "subsection"]" headers with any white space before
// the quote, a key on the same line as its header, "key = value" and "key" lines, quotes, escapes, comments to the
// end of the line, and a backslash at the end of a line, which continues a value but not a comment. git refuses a
// file with an error, so the keys after an error do not count.
func parseGitConfig(data []byte) []gitConfigEntry {
	p := gitConfigParser{data: data}
	if len(p.data) >= 3 && string(p.data[:3]) == "\xef\xbb\xbf" {
		p.pos = 3
	}

	var out []gitConfigEntry
	base := ""
	comment := false
	for {
		c := p.next()
		switch {
		case c == '\n' && p.eof:
			return out
		case c == '\n':
			comment = false
		case comment || gitSpace(c):
		case c == '#' || c == ';':
			comment = true
		case c == '[':
			name, ok := p.header()
			if !ok || name == "" {
				return out
			}
			base = name
		case isASCIILetter(c):
			key, value, ok := p.keyValue(c)
			if !ok {
				return out
			}
			out = append(out, newGitConfigEntry(base+"."+key, value))
		default:
			return out
		}
	}
}

// gitConfigParser reads a git config file one byte at a time.
type gitConfigParser struct {
	data []byte
	pos  int
	eof  bool
}

// next returns the next byte. It reads "\r\n" as "\n", and returns "\n" at the end of the data.
func (p *gitConfigParser) next() byte {
	if p.pos >= len(p.data) {
		p.eof = true
		return '\n'
	}
	c := p.data[p.pos]
	p.pos++
	if c == '\r' && p.pos < len(p.data) && p.data[p.pos] == '\n' {
		p.pos++
		return '\n'
	}
	return c
}

// header reads a section header after its "[", and returns the section and the subsection joined by ".".
func (p *gitConfigParser) header() (string, bool) {
	var b strings.Builder
	for {
		c := p.next()
		switch {
		case p.eof:
			return "", false
		case c == ']':
			return b.String(), true
		case gitSpace(c):
			return p.quotedSubsection(&b, c)
		case !isGitKeyChar(c) && c != '.':
			return "", false
		}
		b.WriteByte(lowerASCII(c))
	}
}

// quotedSubsection reads the white space and the quoted subsection of a header, and its "]".
func (p *gitConfigParser) quotedSubsection(b *strings.Builder, c byte) (string, bool) {
	for {
		if c == '\n' {
			return "", false
		}
		if c = p.next(); !gitSpace(c) {
			break
		}
	}
	if c != '"' {
		return "", false
	}
	b.WriteByte('.')
	for {
		c = p.next()
		if c == '\n' {
			return "", false
		}
		if c == '"' {
			break
		}
		if c == '\\' {
			if c = p.next(); c == '\n' {
				return "", false
			}
		}
		b.WriteByte(c)
	}
	if p.next() != ']' {
		return "", false
	}
	return b.String(), true
}

// keyValue reads a key that starts with first, and its value after "=".
func (p *gitConfigParser) keyValue(first byte) (key, value string, ok bool) {
	var b strings.Builder
	b.WriteByte(lowerASCII(first))
	c := p.next()
	for !p.eof && isGitKeyChar(c) {
		b.WriteByte(lowerASCII(c))
		c = p.next()
	}
	for c == ' ' || c == '\t' {
		c = p.next()
	}
	if c == '\n' {
		return b.String(), "", true
	}
	if c != '=' {
		return "", "", false
	}
	value, ok = p.value()
	return b.String(), value, ok
}

// value reads a value after "=": white space at the start and at the end outside quotes is removed, quotes are
// removed, the escapes \n, \t, \b, \\ and \" are applied, a backslash at the end of a line continues the value, and
// "#" or ";" outside quotes starts a comment to the end of the line. git reads a value as a C string, so the value
// ends at the first NUL byte.
func (p *gitConfigParser) value() (string, bool) {
	var b []byte
	quoted, comment := false, false
	trim := 0
	for {
		c := p.next()
		switch {
		case c == '\n':
			if quoted {
				return "", false
			}
			if trim > 0 {
				b = b[:trim]
			}
			if i := bytes.IndexByte(b, 0); i >= 0 {
				b = b[:i]
			}
			return string(b), true
		case comment:
			continue
		case gitSpace(c) && !quoted:
			if trim == 0 {
				trim = len(b)
			}
			if len(b) > 0 {
				b = append(b, c)
			}
			continue
		case !quoted && (c == ';' || c == '#'):
			comment = true
			continue
		}
		trim = 0
		switch c {
		case '\\':
			switch c = p.next(); c {
			case '\n':
				continue
			case 't':
				c = '\t'
			case 'b':
				c = '\b'
			case 'n':
				c = '\n'
			case '\\', '"':
			default:
				return "", false
			}
			b = append(b, c)
		case '"':
			quoted = !quoted
		default:
			b = append(b, c)
		}
	}
}

func gitSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}

func isASCIILetter(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isGitKeyChar(c byte) bool {
	return isASCIILetter(c) || (c >= '0' && c <= '9') || c == '-'
}

func lowerASCII(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}
