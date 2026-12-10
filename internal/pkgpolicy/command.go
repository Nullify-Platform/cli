package pkgpolicy

import (
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// dynamicWord stands for a shell word whose value is known only when the shell runs, such as $PKG.
const dynamicWord = "\x00"

// maxScriptDepth bounds how deep sh -c and eval scripts are read.
const maxScriptDepth = 3

const (
	problemDynamic         = "its name is made when the command runs"
	problemNotRegistry     = "it does not come from the public registry (a git host, URL or archive)"
	problemOtherSource     = "it comes from a registry, index or channel that is not the public one"
	problemLocal           = "it is a local file or folder, which the policy cannot verify"
	problemManifestChanged = "the command changes the manifest or lock file that it installs from"
	problemUnparsed        = "the command could not be read"
)

// Names of packages that a command does not name.
const (
	dynamicName  = "(a name made when the command runs)"
	manifestName = "(the packages of the manifest)"
)

// unverifiable reports whether a problem means that the package comes from a source that the policy cannot verify.
func unverifiable(problem string) bool {
	switch problem {
	case problemNotRegistry, problemOtherSource, problemLocal, problemManifestChanged:
		return true
	}
	return false
}

// ParseCommand returns the packages that a shell command installs. ok is false when the command installs no
// package that the check can name, for example npm ci or pip install -r requirements.txt, whose packages come from
// a manifest that a change to a manifest checks. A package that cannot be checked has its Problem set. These
// installs are not checked against the public registry: a package from a git host, URL, archive or local path, a
// package from another registry, index or channel (a flag, an environment variable or a configuration change in the
// command), and an install from a manifest or lock file that the same command changes.
func ParseCommand(command string) (pkgs []Package, ok bool) {
	var s scan
	s.shell(command, 0)
	return s.result(command)
}

// scan collects what the commands of one script install and change.
type scan struct {
	pkgs []Package
	// fromManifest holds the installs that read their packages from a manifest or a lock file.
	fromManifest []install
	// changesManifest is set when a command writes a manifest or a lock file.
	changesManifest bool
	// changesSource is set when a command points a package manager at another registry, index or channel.
	changesSource bool
}

func (s *scan) shell(script string, depth int) {
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(script), "")
	if err != nil {
		if looksLikeInstall(script) {
			s.pkgs = append(s.pkgs, Package{Name: strings.TrimSpace(script), Problem: problemUnparsed})
		}
		return
	}
	syntax.Walk(f, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.Stmt:
			s.redirects(n)
		case *syntax.CallExpr:
			if len(n.Args) == 0 {
				return true
			}
			words := make([]string, len(n.Args))
			for i, w := range n.Args {
				words[i] = wordValue(w)
			}
			if inner, ok := innerScript(words); ok && depth < maxScriptDepth {
				s.shell(inner, depth+1)
			}
			s.command(words)
		}
		return true
	})
}

// redirects notes a statement that writes a manifest, a lock file or a package manager configuration, with a
// redirection or a here-document that a command other than a reader gets.
func (s *scan) redirects(stmt *syntax.Stmt) {
	call, _ := stmt.Cmd.(*syntax.CallExpr)
	reader := call != nil && len(call.Args) > 0 && reads(callWords(call))
	for _, r := range stmt.Redirs {
		switch r.Op {
		case syntax.RdrOut, syntax.AppOut, syntax.RdrInOut, syntax.DplOut, syntax.RdrClob, syntax.AppClob,
			syntax.RdrAll, syntax.RdrAllClob, syntax.AppAll, syntax.AppAllClob:
			if r.Word != nil {
				s.wrote(wordValue(r.Word))
			}
		}
		if r.Hdoc != nil && !reader {
			s.wrote(wordValue(r.Hdoc))
		}
	}
}

func callWords(call *syntax.CallExpr) []string {
	words := make([]string, len(call.Args))
	for i, w := range call.Args {
		words[i] = wordValue(w)
	}
	return words
}

// command reads one simple command.
func (s *scan) command(words []string) {
	if ins := findInstalls(words); len(ins) > 0 {
		for _, in := range ins {
			s.pkgs = append(s.pkgs, in.pkgs...)
			if in.fromManifest {
				s.fromManifest = append(s.fromManifest, in)
			}
		}
		return
	}
	s.changesSource = s.changesSource || setsSource(words)
	s.changesManifest = s.changesManifest || editsManifest(words)
	if !reads(words) {
		for _, w := range words[1:] {
			s.wrote(w)
		}
	}
}

// wrote notes text that a command writes to, or names as an argument.
func (s *scan) wrote(text string) {
	s.changesManifest = s.changesManifest || manifestFile.MatchString(text)
	s.changesSource = s.changesSource || sourceFile.MatchString(text)
}

// result returns the packages of the script. A package that the command names gets problemOtherSource when the
// script points a package manager at another source. An install from a manifest gets a package that cannot be
// verified when it reads another source, or when the script also changes a manifest or a lock file.
func (s *scan) result(script string) ([]Package, bool) {
	s.changesSource = s.changesSource || sourceEnv.MatchString(script)
	pkgs := s.pkgs
	if s.changesSource {
		for i := range pkgs {
			if pkgs[i].Problem == "" && pkgs[i].Ecosystem != EcosystemGo {
				pkgs[i].Problem = problemOtherSource
			}
		}
	}
	for _, in := range s.fromManifest {
		switch {
		case in.otherSource || s.changesSource:
			pkgs = append(pkgs, Package{Ecosystem: in.eco, Name: manifestName, Problem: problemOtherSource})
		case s.changesManifest:
			pkgs = append(pkgs, Package{Ecosystem: in.eco, Name: manifestName, Problem: problemManifestChanged})
		}
	}
	return pkgs, len(pkgs) > 0
}

// wordValue returns the value of a word made of literal and quoted parts, or dynamicWord. It removes the
// backslashes of escaped characters, so \npm is npm.
func wordValue(w *syntax.Word) string {
	var b strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			b.WriteString(unescape(p.Value, ""))
		case *syntax.SglQuoted:
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			for _, inner := range p.Parts {
				lit, ok := inner.(*syntax.Lit)
				if !ok {
					return dynamicWord
				}
				b.WriteString(unescape(lit.Value, "$`\"\\\n"))
			}
		default:
			return dynamicWord
		}
	}
	return b.String()
}

// unescape removes the backslash before a character. Empty special removes it before every character, as outside
// quotes; else only before the characters of special, as in double quotes.
func unescape(s, special string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && (special == "" || strings.IndexByte(special, s[i+1]) >= 0) {
			i++
			if s[i] == '\n' {
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// innerScript returns the script that a command runs: the script of sh -c, bash -c, zsh -c, dash -c, npx -c or npm
// exec -c, or the words after eval, also after a prefix such as timeout 60 or ssh host.
func innerScript(words []string) (string, bool) {
	words = stripWrappers(words)
	if len(words) == 0 || quiet[toolName(words[0])] {
		return "", false
	}
	for i, w := range words {
		switch toolName(w) {
		case "eval":
			script := strings.Join(words[i+1:], " ")
			return script, script != "" && !strings.Contains(script, dynamicWord)
		case "npx", "pnpx":
			if script, ok := flagValue(words[i+1:], "-c", "--call"); ok {
				return script, script != dynamicWord
			}
		case "npm":
			if verb := firstArg(words[i+1:], npxValued); verb == "exec" || verb == "x" {
				if script, ok := flagValue(words[i+1:], "-c", "--call"); ok {
					return script, script != dynamicWord
				}
			}
		case "sh", "bash", "zsh", "dash", "ksh":
			for j := i + 1; j+1 < len(words); j++ {
				if words[j] == "-c" || (strings.HasPrefix(words[j], "-") && strings.HasSuffix(words[j], "c") && !strings.HasPrefix(words[j], "--")) {
					return words[j+1], words[j+1] != dynamicWord
				}
			}
		}
	}
	return "", false
}

// flagValue returns the value of the first of the flags in words, given as --flag value or --flag=value.
func flagValue(words []string, flags ...string) (string, bool) {
	for i, w := range words {
		name, value, hasValue := strings.Cut(w, "=")
		if !contains(flags, name) {
			continue
		}
		if hasValue {
			return value, true
		}
		if i+1 < len(words) {
			return words[i+1], true
		}
	}
	return "", false
}

// stripWrappers removes commands that run the next word as a command: sudo, doas, env, command, time, nice, exec and
// corepack. findInstall also finds an install after any other prefix.
func stripWrappers(words []string) []string {
	for len(words) > 0 {
		switch toolName(words[0]) {
		case "sudo":
			words = skipFlags(words[1:], map[string]bool{"-u": true, "-g": true, "-C": true, "-h": true, "-p": true, "-U": true,
				"-T": true, "-r": true, "-t": true, "-D": true, "-R": true})
		case "doas":
			words = skipFlags(words[1:], map[string]bool{"-u": true, "-C": true})
		case "env":
			rest := skipFlags(words[1:], map[string]bool{"-u": true, "--unset": true, "-C": true, "--chdir": true, "-S": true, "--split-string": true})
			split, hasSplit := flagValue(words[1:len(words)-len(rest)], "-S", "--split-string")
			words = rest
			if hasSplit {
				words = append(strings.Fields(split), words...)
			}
			for len(words) > 0 && strings.Contains(words[0], "=") {
				words = words[1:]
			}
		case "command", "exec", "time", "nohup", "corepack":
			words = skipFlags(words[1:], nil)
		case "nice":
			words = skipFlags(words[1:], map[string]bool{"-n": true})
		default:
			return words
		}
	}
	return words
}

func skipFlags(words []string, valued map[string]bool) []string {
	for len(words) > 0 && strings.HasPrefix(words[0], "-") {
		if valued[words[0]] && len(words) > 1 {
			words = words[1:]
		}
		words = words[1:]
	}
	return words
}

// quiet holds commands that print, search or explain their arguments and never run them, such as echo npm install.
var quiet = map[string]bool{"echo": true, "printf": true, "print": true, "grep": true, "egrep": true, "fgrep": true,
	"rg": true, "ag": true, "ack": true, "man": true, "which": true, "whereis": true, "type": true, "help": true,
	"info": true, "tldr": true, "apropos": true, "whatis": true, "alias": true, "history": true, ":": true,
	"write-host": true, "write-output": true, "select-string": true, "get-help": true, "get-command": true}

// readers holds commands that read the files that they name and change none.
var readers = map[string]bool{"cat": true, "less": true, "more": true, "head": true, "tail": true, "wc": true,
	"diff": true, "cmp": true, "stat": true, "ls": true, "file": true, "jq": true, "bat": true, "nl": true, "od": true,
	"xxd": true, "get-content": true, "gc": true, "test": true, "[": true}

// gitReaders holds the git commands that change no file in the working tree.
var gitReaders = map[string]bool{"diff": true, "show": true, "log": true, "status": true, "blame": true,
	"ls-files": true, "grep": true, "add": true, "commit": true}

// reads reports whether a command only prints, searches or reads files.
func reads(words []string) bool {
	words = stripWrappers(words)
	if len(words) == 0 {
		return true
	}
	tool := toolName(words[0])
	if tool == "git" {
		return gitReaders[firstArg(words[1:], []string{"-C", "-c"})]
	}
	return quiet[tool] || readers[tool]
}

// toolName returns the command name of a word: the last part of a path, in lower case, without the .exe, .cmd,
// .bat or .ps1 extension.
func toolName(word string) string {
	if i := strings.LastIndexAny(word, `/\`); i >= 0 {
		word = word[i+1:]
	}
	word = strings.ToLower(word)
	for _, ext := range []string{".exe", ".cmd", ".bat", ".ps1"} {
		word = strings.TrimSuffix(word, ext)
	}
	return word
}

var (
	// manifestFile matches a manifest or lock file in a word.
	manifestFile = regexp.MustCompile(`(?i)(^|[^\w.-])(package(-lock)?\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|` +
		`requirements[\w.-]*\.txt|pyproject\.toml|poetry\.lock|uv\.lock|pdm\.lock|pipfile(\.lock)?|environment\.ya?ml|` +
		`gemfile(\.lock)?|cargo\.(toml|lock)|go\.(mod|sum))($|[^\w.-])`)
	// sourceFile matches a package manager configuration file that can name a registry, index or channel.
	sourceFile = regexp.MustCompile(`(?i)(^|[^\w.-])(\.npmrc|\.yarnrc(\.ya?ml)?|\.pnpmrc|bunfig\.toml|pip\.conf|pip\.ini|uv\.toml|` +
		`\.condarc|condarc|poetry\.toml|\.gemrc|\.cargo[/\\]config(\.toml)?|\.bundle[/\\]config)($|[^\w.-])`)
	// sourceEnv matches the assignment of an environment variable that points a package manager at a registry,
	// index or channel.
	sourceEnv = regexp.MustCompile(`(?i)\b(npm_config_(@[^\s=:]+:)?registry|yarn_registry|yarn_npm_registry_server|` +
		`pip_index_url|pip_extra_index_url|pip_find_links|uv_index_url|uv_extra_index_url|uv_index|uv_default_index|` +
		`uv_find_links|poetry_repositories_\w+|pipenv_pypi_mirror|conda_channels|bundle_mirror__\w+|` +
		`cargo_registries_\w+|cargo_registry_\w+|gem_source)\s*=`)
)

// sourceWords are the words of a configuration command that names a registry, index or channel.
var sourceWords = []string{"registry", "index", "find-links", "channel", "mirror", "source"}

// setsSource reports whether a command changes the registry, index or channel of a package manager, such as npm
// config set registry or pip config set global.index-url.
func setsSource(words []string) bool {
	words = stripWrappers(words)
	if len(words) > 2 && isPython(toolName(words[0])) && words[1] == "-m" {
		words = words[2:]
	}
	if len(words) < 2 {
		return false
	}
	switch tool := toolName(words[0]); {
	case tool == "npm" || tool == "pnpm" || tool == "yarn" || tool == "bun" || isPip(tool) || tool == "uv" || tool == "poetry" ||
		tool == "pipenv" || tool == "conda" || tool == "mamba" || tool == "micromamba" || tool == "gem" || tool == "bundle" || tool == "cargo":
	default:
		return false
	}
	configures := false
	for _, w := range words[1:] {
		switch w {
		case "config", "set", "source", "sources":
			configures = true
		}
	}
	if !configures {
		return false
	}
	for _, w := range words[1:] {
		lower := strings.ToLower(w)
		for _, s := range sourceWords {
			if strings.Contains(lower, s) {
				return true
			}
		}
	}
	return false
}

// editsManifest reports whether a package manager command changes a manifest without naming it, such as npm pkg set.
func editsManifest(words []string) bool {
	words = stripWrappers(words)
	if len(words) < 3 {
		return false
	}
	switch toolName(words[0]) {
	case "npm", "pnpm", "yarn", "bun":
		return words[1] == "pkg" && (words[2] == "set" || words[2] == "delete" || words[2] == "fix")
	}
	return false
}

// install is one install command.
type install struct {
	eco  Ecosystem
	pkgs []Package
	// fromManifest is set when the command installs the packages of a manifest or a lock file, as npm ci does.
	fromManifest bool
	// otherSource is set when a flag points the command at a registry, index or channel that is not the public one.
	otherSource bool
	// runs is set when the command runs a command after its package, as npx and uv run do.
	runs bool
}

// findInstalls finds the installs of a simple command. It also finds an install after a prefix that it does not
// know, such as timeout 60 npm install, and the install of a command that an install runs, such as uv run npm
// install, but not after a command that only prints or searches,
// such as echo npm install. An install after xargs or parallel also installs names made when the command runs.
func findInstalls(words []string) []install {
	words = stripWrappers(words)
	if len(words) == 0 || quiet[toolName(words[0])] {
		return nil
	}
	var out []install
	fromInput := false
	for i, w := range words {
		tool := toolName(w)
		if tool == "eval" {
			break
		}
		if tool == "xargs" || tool == "parallel" {
			fromInput = true
		}
		if !installTools[tool] && !isPip(tool) && !isPython(tool) {
			continue
		}
		in, ok := parseInstall(words[i:])
		if !ok {
			continue
		}
		if fromInput {
			in.pkgs = append(in.pkgs, Package{Ecosystem: in.eco, Name: dynamicName, Problem: problemDynamic})
		}
		out = append(out, in)
		if !in.runs {
			break
		}
	}
	return out
}

// installTools are the commands that parseInstall reads, besides pip and python.
var installTools = map[string]bool{"npm": true, "npx": true, "pnpm": true, "pnpx": true, "yarn": true, "bun": true,
	"bunx": true, "uv": true, "uvx": true, "poetry": true, "pipenv": true, "pipx": true, "conda": true, "mamba": true,
	"micromamba": true, "go": true, "cargo": true, "gem": true, "bundle": true, "deno": true}

// installer describes one install command.
type installer struct {
	eco Ecosystem
	// valued are the flags that take a value.
	valued []string
	// sources are the flags whose value is a registry, index, channel, git source or path.
	sources []string
	// pkgFlags are the flags whose value is a package, such as npx --package.
	pkgFlags []string
	parse    func(arg string) Package
	// noVerb is set for a tool that takes packages with no verb, such as npx.
	noVerb bool
	// runner is set for a tool that installs a package and runs it: only its first argument is a package.
	runner bool
	// noArgs is set when no argument is a package, as for uv run, whose packages come from --with.
	noArgs bool
	// manifest is set for a command that installs only the packages of a manifest or a lock file, such as npm ci.
	manifest bool
}

var (
	npmValued    = []string{"--registry", "--prefix", "-w", "--workspace", "--tag", "--cache", "--userconfig", "--globalconfig", "--omit", "--include", "--install-strategy", "--filter", "-F", "--dir", "-C", "--store-dir", "--cwd", "--save-prefix"}
	npxValued    = append(append([]string{}, npmValued...), "-p", "--package", "-c", "--call")
	pipValued    = []string{"-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-i", "--index-url", "--extra-index-url", "-t", "--target", "--prefix", "--root", "-f", "--find-links", "--trusted-host", "--platform", "--python-version", "--implementation", "--abi", "--src", "--upgrade-strategy", "--progress-bar", "--log", "--cache-dir", "--report", "-C", "--config-settings", "--group", "--optional", "--extra", "--index", "--default-index", "--package", "--directory", "--project", "-p", "--python", "-G", "--source", "-E", "--extras", "--only-binary", "--no-binary", "--retries", "--timeout", "--proxy", "--cert", "--client-cert", "--exists-action", "--keyring-provider", "--categories", "--dev-group", "--from", "--with", "--with-requirements", "--with-editable", "--spec", "--suffix", "--pip-args", "--pypi-mirror", "--global-option"}
	condaValued  = []string{"-c", "--channel", "-n", "--name", "-p", "--prefix", "--file", "-f", "--repodata-fn", "--solver"}
	cargoValued  = []string{"--vers", "--version", "--git", "--branch", "--tag", "--rev", "--path", "--registry", "-p", "--package", "-F", "--features", "--rename", "--target", "--root", "--index", "-j", "--jobs", "--profile", "--manifest-path"}
	gemValued    = []string{"-v", "--version", "-i", "--install-dir", "-n", "--bindir", "--source", "-s", "--platform", "--group", "--git", "--github", "--branch", "--path"}
	denoValued   = []string{"-c", "--config", "--root", "-n", "--name", "--import-map", "--lock", "--cert", "--location", "--seed", "--v8-flags", "--env-file"}
	npmSources   = []string{"--registry"}
	pipSources   = []string{"-i", "--index-url", "--extra-index-url", "-f", "--find-links", "--index", "--default-index", "--source", "--pypi-mirror"}
	condaSources = []string{"-c", "--channel"}
	cargoSources = []string{"--git", "--registry", "--index", "--path"}
	gemSources   = []string{"--source", "-s", "--git", "--github", "--path"}
	installVerbs = map[string]bool{"install": true, "i": true, "in": true, "ins": true, "inst": true, "insta": true, "instal": true,
		"isnt": true, "isnta": true, "isntal": true, "isntall": true, "add": true, "it": true, "install-test": true}
	npmCIVerbs = map[string]bool{"ci": true, "clean-install": true, "ic": true, "install-clean": true, "isntall-clean": true,
		"cit": true, "install-ci-test": true}
)

var (
	installWord = regexp.MustCompile(`\b(install|add|get|i|it|ci|dlx|exec|create|sync|run)\b`)
	installTool = regexp.MustCompile(`\b(npm|pnpm|yarn|bun|pip3?|uv|poetry|pipenv|pipx|conda|mamba|micromamba|go|cargo|gem|bundle|deno)\b`)
	runnerTool  = regexp.MustCompile(`\b(npx|pnpx|bunx|uvx)\b`)
	pipTool     = regexp.MustCompile(`^pip(3(\.\d+)?)?$`)
	pythonTool  = regexp.MustCompile(`^(python(3(\.\d+)?)?|py)$`)
)

func looksLikeInstall(script string) bool {
	return runnerTool.MatchString(script) || (installWord.MatchString(script) && installTool.MatchString(script))
}

// selectInstaller returns the installer of a command and the arguments that it reads, from the verb on. ok is false
// when the command is not an install.
func selectInstaller(tool string, args []string) (installer, []string, bool) {
	npm := installer{eco: EcosystemNPM, valued: npmValued, sources: npmSources, parse: parseNPMArg}
	npx := installer{eco: EcosystemNPM, valued: npxValued, sources: npmSources, pkgFlags: []string{"-p", "--package"}, parse: parseNPMArg, runner: true}
	create := installer{eco: EcosystemNPM, valued: npmValued, sources: npmSources, parse: parseCreateArg, runner: true}
	pip := installer{eco: EcosystemPyPI, valued: pipValued, sources: pipSources, pkgFlags: []string{"-e", "--editable"}, parse: parsePEP508Arg}
	uvx := installer{eco: EcosystemPyPI, valued: pipValued, sources: pipSources, pkgFlags: []string{"--from", "--with", "--with-editable"}, parse: parsePEP508Arg, runner: true}

	verb := firstArg(args, npmValued)
	switch {
	case tool == "npm" && installVerbs[firstArg(args, npmValued)]:
		return npm, args, true
	case tool == "npm" && npmCIVerbs[verb]:
		npm.manifest = true
		return npm, args, true
	case tool == "npm" && (verb == "exec" || verb == "x"):
		return npx, args, true
	case (tool == "npm" && verb == "init") || ((tool == "npm" || tool == "pnpm" || tool == "yarn" || tool == "bun") && verb == "create"):
		return create, args, true
	case tool == "npx" || tool == "pnpx" || tool == "bunx":
		npx.noVerb = true
		return npx, args, true
	case tool == "pnpm" && (verb == "add" || verb == "install" || verb == "i"):
		return npm, args, true
	case (tool == "pnpm" || tool == "yarn") && verb == "dlx", tool == "bun" && verb == "x":
		return npx, args, true
	case tool == "yarn" && verb == "workspace":
		return selectInstaller(tool, dropWorkspace(args))
	case tool == "yarn" && (verb == "add" || verb == "global"):
		return npm, dropWord(args, "global"), true
	case tool == "yarn" && (verb == "" || verb == "install"):
		npm.manifest = true
		return npm, args, true
	case tool == "bun" && (verb == "add" || verb == "install" || verb == "i"):
		return npm, args, true
	}

	verb = firstArg(args, pipValued)
	switch {
	case isPip(tool) && verb == "install":
		return pip, args, true
	case isPython(tool) && len(args) >= 3 && args[0] == "-m" && isPip(args[1]) && args[2] == "install":
		return pip, args[2:], true
	case tool == "uv" && verb == "pip" && firstArg(dropWord(args, "pip"), pipValued) == "install":
		return pip, dropWord(args, "pip"), true
	case tool == "uv" && verb == "pip" && firstArg(dropWord(args, "pip"), pipValued) == "sync":
		pip.manifest = true
		return pip, dropWord(args, "pip"), true
	case tool == "uv" && verb == "add":
		return pip, args, true
	case tool == "uv" && verb == "sync":
		pip.manifest = true
		return pip, args, true
	case tool == "uv" && verb == "run":
		uvx.noArgs, uvx.manifest = true, true
		return uvx, args, true
	case tool == "uv" && verb == "tool" && firstArg(dropWord(args, "tool"), pipValued) == "install":
		uvx.runner = false
		return uvx, dropWord(args, "tool"), true
	case tool == "uv" && verb == "tool" && firstArg(dropWord(args, "tool"), pipValued) == "run":
		return uvx, dropWord(args, "tool"), true
	case tool == "uvx":
		uvx.noVerb = true
		return uvx, args, true
	case tool == "pipx" && verb == "install":
		return pip, args, true
	case tool == "pipx" && verb == "run":
		uvx.pkgFlags = []string{"--spec"}
		return uvx, args, true
	case tool == "poetry" && verb == "add":
		return installer{eco: EcosystemPyPI, valued: pipValued, sources: pipSources, parse: parsePoetryArg}, args, true
	case tool == "poetry" && (verb == "install" || verb == "sync"):
		pip.manifest = true
		return pip, args, true
	case tool == "pipenv" && verb == "install":
		return pip, args, true
	case tool == "pipenv" && verb == "sync":
		pip.manifest = true
		return pip, args, true
	}

	conda := installer{eco: EcosystemConda, valued: condaValued, sources: condaSources, parse: parseCondaArg}
	verb = firstArg(args, condaValued)
	switch {
	case (tool == "conda" || tool == "mamba" || tool == "micromamba") && (verb == "install" || verb == "create"):
		return conda, args, true
	case (tool == "conda" || tool == "mamba" || tool == "micromamba") && verb == "env":
		sub := firstArg(dropWord(args, "env"), condaValued)
		conda.manifest = true
		return conda, dropWord(args, "env"), sub == "create" || sub == "update"
	case tool == "go" && (firstArg(args, nil) == "get" || firstArg(args, nil) == "install"):
		return installer{eco: EcosystemGo, parse: parseGoArg}, args, true
	case tool == "cargo" && (firstArg(args, cargoValued) == "add" || firstArg(args, cargoValued) == "install"):
		return installer{eco: EcosystemCargo, valued: cargoValued, sources: cargoSources, parse: parseAtArg(EcosystemCargo)}, args, true
	case tool == "gem" && firstArg(args, gemValued) == "install":
		return installer{eco: EcosystemGem, valued: gemValued, sources: gemSources, parse: parseAtArg(EcosystemGem)}, args, true
	case tool == "bundle" && firstArg(args, gemValued) == "add":
		return installer{eco: EcosystemGem, valued: gemValued, sources: gemSources, parse: parseAtArg(EcosystemGem)}, args, true
	case tool == "bundle" && firstArg(args, gemValued) == "install":
		return installer{eco: EcosystemGem, valued: gemValued, sources: gemSources, parse: parseAtArg(EcosystemGem), manifest: true}, args, true
	case tool == "deno" && (firstArg(args, denoValued) == "add" || firstArg(args, denoValued) == "install" || firstArg(args, denoValued) == "i"):
		return installer{eco: EcosystemNPM, valued: denoValued, parse: parseDenoArg}, args, true
	}
	return installer{}, nil, false
}

// parseInstall reads one simple command. ok is true when it is an install command.
func parseInstall(words []string) (install, bool) {
	if len(words) < 2 {
		return install{}, false
	}
	in, args, ok := selectInstaller(toolName(words[0]), words[1:])
	if !ok {
		return install{}, false
	}

	out := install{eco: in.eco, runs: in.runner || in.noArgs}
	verbSeen, endFlags, pkgFlagSeen, pytorchIndex := in.noVerb, false, false, false
	versionFlag := ""
	add := func(a string) {
		switch {
		case a == dynamicWord:
			out.pkgs = append(out.pkgs, Package{Ecosystem: in.eco, Name: dynamicName, Problem: problemDynamic})
		case in.eco == EcosystemGo:
			if !localPath(a) && (strings.Contains(a, "@") || strings.Contains(a, ".")) {
				out.pkgs = append(out.pkgs, in.parse(a))
			}
		case projectPath(a):
			out.fromManifest = true
		case localPath(a):
			out.pkgs = append(out.pkgs, Package{Ecosystem: in.eco, Name: a, Problem: problemLocal})
		default:
			out.pkgs = append(out.pkgs, in.parse(a))
		}
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" && !endFlags {
			endFlags = true
			continue
		}
		if !endFlags && strings.HasPrefix(a, "-") && a != "-" {
			name, value, hasValue := strings.Cut(a, "=")
			if !hasValue && len(name) > 2 && name[1] != '-' && contains(in.sources, name[:2]) {
				name, value, hasValue = name[:2], name[2:], true
			}
			if !hasValue && contains(in.valued, name) && i+1 < len(args) {
				value, hasValue = args[i+1], true
				i++
			}
			switch {
			case contains(in.pkgFlags, name) && hasValue:
				pkgFlagSeen = true
				add(value)
			case contains(in.sources, name) && hasValue, strings.HasPrefix(name, "--@") && strings.HasSuffix(name, ":registry"):
				switch {
				case in.eco == EcosystemPyPI && strings.Contains(value, "download.pytorch.org"):
					pytorchIndex = true
				case name == "--path":
					out.pkgs = append(out.pkgs, Package{Ecosystem: in.eco, Name: value, Problem: problemLocal})
				case name == "--git" || name == "--github":
					out.pkgs = append(out.pkgs, Package{Ecosystem: in.eco, Name: value, Problem: problemNotRegistry})
					out.otherSource = true
				case !defaultSource(in.eco, value):
					out.otherSource = true
				}
			case name == "--pip-args" && hasValue && pipArgsSource(value):
				out.otherSource = true
			case in.eco == EcosystemGem && (name == "-g" || name == "--file"):
				out.fromManifest = true
			}
			if name == "-v" || name == "--version" || name == "--vers" {
				versionFlag = value
			}
			continue
		}
		if !verbSeen {
			verbSeen = true
			continue
		}
		if in.noArgs || (in.runner && pkgFlagSeen) {
			break
		}
		add(a)
		if in.runner {
			break
		}
	}

	for i := range out.pkgs {
		p := &out.pkgs[i]
		if pytorchIndex && p.Ecosystem == EcosystemPyPI {
			p.Ecosystem = EcosystemPyTorch
		}
		if out.otherSource && p.Problem == "" {
			p.Problem = problemOtherSource
		}
		if versionFlag != "" && p.Spec == "" && (in.eco == EcosystemGem || in.eco == EcosystemCargo) {
			p.Spec = versionFlag
			p.Version, _ = exactVersion(in.eco, versionFlag)
		}
	}
	if in.manifest || (len(out.pkgs) == 0 && !in.runner && in.eco != EcosystemGo) {
		out.fromManifest = true
	}
	return out, len(out.pkgs) > 0 || out.fromManifest
}

// pipArgsSource reports whether the pip arguments that pipx passes on name an index or a find-links source.
func pipArgsSource(args string) bool {
	for _, f := range strings.Fields(args) {
		name, _, _ := strings.Cut(f, "=")
		if contains(pipSources, name) || (len(name) > 2 && name[1] != '-' && contains(pipSources, name[:2])) {
			return true
		}
	}
	return false
}

// defaultSource reports whether a registry, index or channel is the public one of the ecosystem.
func defaultSource(e Ecosystem, value string) bool {
	v := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), "/")
	switch e {
	case EcosystemNPM:
		return v == "https://registry.npmjs.org" || v == "https://registry.npmjs.com" || v == "https://registry.yarnpkg.com"
	case EcosystemPyPI:
		return v == "https://pypi.org/simple" || v == "https://pypi.python.org/simple" || v == "pypi"
	case EcosystemConda:
		switch v {
		case "conda-forge", "defaults", "main", "anaconda", "r", "msys2":
			return true
		}
	case EcosystemCargo:
		return v == "crates-io"
	case EcosystemGem:
		return v == "https://rubygems.org"
	}
	return false
}

// dropWorkspace removes "workspace <name>" from yarn workspace <name> add <package>.
func dropWorkspace(args []string) []string {
	for i, a := range args {
		if a == "workspace" && i+1 < len(args) {
			return append(append([]string{}, args[:i]...), args[i+2:]...)
		}
	}
	return args
}

// firstArg returns the first word that is not a flag or a flag value.
func firstArg(args []string, valued []string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			return a
		}
		if !strings.Contains(a, "=") && contains(valued, a) {
			i++
		}
	}
	return ""
}

func dropWord(args []string, word string) []string {
	for i, a := range args {
		if a == word {
			return append(append([]string{}, args[:i]...), args[i+1:]...)
		}
	}
	return args
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func isPip(tool string) bool {
	return pipTool.MatchString(tool)
}

func isPython(tool string) bool {
	return pythonTool.MatchString(tool)
}

// localPath reports whether an argument names a local folder or file, such as ./vendor/app or ./dist/app.whl.
func localPath(arg string) bool {
	return arg == "." || arg == ".." || strings.HasPrefix(arg, "./") || strings.HasPrefix(arg, "../") ||
		strings.HasPrefix(arg, "/") || strings.HasPrefix(arg, "~/") || strings.HasPrefix(arg, `.\`) ||
		strings.HasPrefix(arg, `..\`) || (len(arg) > 2 && arg[1] == ':' && (arg[2] == '\\' || arg[2] == '/'))
}

// projectPath reports whether an argument is the folder of the project or its parent, with or without extras, such
// as . or .[dev]. Its packages come from its manifest.
func projectPath(arg string) bool {
	if i := strings.IndexByte(arg, '['); i > 0 && strings.HasSuffix(arg, "]") {
		arg = arg[:i]
	}
	return arg == "." || arg == ".." || arg == "./" || arg == "../"
}

// notRegistry reports whether an argument names a path, a URL, an archive or a git source.
func notRegistry(arg string) bool {
	lower := strings.ToLower(arg)
	for _, p := range []string{".", "/", "~", "file:", "git+", "git:", "github:", "gitlab:", "bitbucket:", "http:", "https:", "link:", "workspace:"} {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}
	for _, s := range []string{".tgz", ".tar.gz", ".whl", ".zip", ".tar.bz2", ".conda", ".gem", ".crate"} {
		if strings.HasSuffix(lower, s) {
			return true
		}
	}
	return strings.Contains(lower, "://")
}

func parseNPMArg(arg string) Package {
	if notRegistry(arg) {
		return Package{Ecosystem: EcosystemNPM, Name: arg, Problem: problemNotRegistry}
	}
	if i := strings.Index(arg, "@npm:"); i > 0 {
		arg = arg[i+len("@npm:"):]
	}
	name, spec := splitAt(arg)
	if notRegistry(spec) || (strings.Contains(name, "/") && !strings.HasPrefix(name, "@")) {
		return Package{Ecosystem: EcosystemNPM, Name: arg, Problem: problemNotRegistry}
	}
	p := Package{Ecosystem: EcosystemNPM, Name: name, Spec: spec}
	p.Version, _ = exactVersion(EcosystemNPM, spec)
	return p
}

// parseCreateArg reads the starter of npm init <starter> and <manager> create <starter>: the package
// create-<starter>, or @scope/create for @scope.
func parseCreateArg(arg string) Package {
	if notRegistry(arg) {
		return parseNPMArg(arg)
	}
	name, spec := splitAt(arg)
	switch scope, rest, scoped := strings.Cut(name, "/"); {
	case scoped && strings.HasPrefix(scope, "@"):
		name = scope + "/create-" + rest
	case strings.HasPrefix(name, "@"):
		name += "/create"
	default:
		name = "create-" + name
	}
	if spec != "" {
		name += "@" + spec
	}
	return parseNPMArg(name)
}

// parseDenoArg reads deno add and deno install arguments: npm:<name> is an npm package; jsr: and bare names are JSR
// packages, which the policy does not cover; a URL or path cannot be verified.
func parseDenoArg(arg string) Package {
	if rest, ok := strings.CutPrefix(arg, "npm:"); ok {
		return parseNPMArg(rest)
	}
	if notRegistry(arg) {
		return Package{Ecosystem: EcosystemNPM, Name: arg, Problem: problemNotRegistry}
	}
	name, spec := splitAt(strings.TrimPrefix(arg, "jsr:"))
	return Package{Ecosystem: EcosystemJSR, Name: name, Spec: spec}
}

// pep508Name matches the name, extras and specifier of a PEP 508 requirement.
var pep508Name = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$`)

func parsePEP508Arg(arg string) Package {
	req, _, _ := strings.Cut(arg, ";")
	req = strings.TrimSpace(req)
	if notRegistry(req) || strings.Contains(req, " @ ") {
		return Package{Ecosystem: EcosystemPyPI, Name: arg, Problem: problemNotRegistry}
	}
	m := pep508Name.FindStringSubmatch(req)
	if m == nil {
		return Package{Ecosystem: EcosystemPyPI, Name: arg, Problem: problemNotRegistry}
	}
	spec := strings.Trim(strings.TrimSpace(m[3]), "()")
	p := Package{Ecosystem: EcosystemPyPI, Name: m[1], Spec: spec}
	p.Version, _ = exactVersion(EcosystemPyPI, spec)
	return p
}

// parsePoetryArg reads poetry add arguments: name, name@^1.2, name@latest, name==1.2 or "name>=1".
func parsePoetryArg(arg string) Package {
	if name, spec, ok := strings.Cut(arg, "@"); ok && !notRegistry(arg) {
		if spec == "latest" {
			spec = ""
		}
		p := Package{Ecosystem: EcosystemPyPI, Name: name, Spec: spec}
		if v, ok := exactVersion(EcosystemPyPI, "=="+strings.TrimPrefix(spec, "==")); ok && spec != "" && !strings.ContainsAny(spec, "^~<>!*") {
			p.Version = v
		}
		return p
	}
	return parsePEP508Arg(arg)
}

func parseCondaArg(arg string) Package {
	if notRegistry(arg) {
		return Package{Ecosystem: EcosystemConda, Name: arg, Problem: problemNotRegistry}
	}
	if channel, rest, ok := strings.Cut(arg, "::"); ok {
		p := parseCondaArg(rest)
		if p.Problem == "" && !defaultSource(EcosystemConda, channel) {
			p.Problem = problemOtherSource
		}
		return p
	}
	i := strings.IndexAny(arg, "=<>!~ ")
	if i < 0 {
		return Package{Ecosystem: EcosystemConda, Name: arg}
	}
	spec := strings.TrimSpace(arg[i:])
	if spec != "" && spec[0] >= '0' && spec[0] <= '9' {
		spec = "=" + spec
	}
	if parts := strings.Fields(spec); len(parts) > 1 {
		spec = parts[0]
	}
	p := Package{Ecosystem: EcosystemConda, Name: arg[:i], Spec: spec}
	p.Version, _ = exactVersion(EcosystemConda, spec)
	return p
}

func parseGoArg(arg string) Package {
	name, spec, _ := strings.Cut(arg, "@")
	p := Package{Ecosystem: EcosystemGo, Name: name, Spec: spec}
	p.Version, _ = exactVersion(EcosystemGo, spec)
	return p
}

func parseAtArg(e Ecosystem) func(string) Package {
	return func(arg string) Package {
		if notRegistry(arg) {
			return Package{Ecosystem: e, Name: arg, Problem: problemNotRegistry}
		}
		name, spec, _ := strings.Cut(arg, "@")
		if e == EcosystemGem {
			name, spec, _ = strings.Cut(arg, ":")
		}
		p := Package{Ecosystem: e, Name: name, Spec: spec}
		p.Version, _ = exactVersion(e, spec)
		return p
	}
}
