package pkgpolicy

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/expand"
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
	problemScript          = "it runs a script that is made when the command runs"
	problemSourceChanged   = "the change points a package manager at a registry, index or channel that the policy cannot verify"
)

// Names of packages that a command does not name.
const (
	dynamicName  = "(a name made when the command runs)"
	manifestName = "(the packages of the manifest)"
)

// unverifiable reports whether a problem means that the package comes from a source that the policy cannot verify.
func unverifiable(problem string) bool {
	switch problem {
	case problemNotRegistry, problemOtherSource, problemLocal, problemManifestChanged, problemScript, problemSourceChanged:
		return true
	}
	return false
}

// ParseCommand returns the packages that a shell command installs. ok is false when the command installs no
// package that the check can name, for example npm ci or pip install -r requirements.txt, whose packages come from
// a manifest that a change to a manifest checks. A package that cannot be checked has its Problem set. These
// installs are not checked against the public registry: a package from a git host, URL, archive or local path, a
// package from another registry, index or channel (a flag, an environment variable or a configuration change in the
// command), an install from a manifest or lock file that the same command changes, and a script that the command
// makes when it runs and that looks like an install. ParseCommand reads no files.
func ParseCommand(command string) (pkgs []Package, ok bool) {
	return ParseCommandIn(command, "")
}

// ParseCommandIn is ParseCommand for a command that runs in the folder dir. npx, npm exec and bunx of a command that
// the project has in node_modules/.bin run that local copy and install nothing, so they are not installs. It looks
// for node_modules/.bin only for these commands. An empty dir looks for nothing.
func ParseCommandIn(command, dir string) (pkgs []Package, ok bool) {
	s := scan{dir: dir}
	s.shell(command, 0)
	return s.result(command)
}

// scan collects what the commands of one script install and change.
type scan struct {
	readInputs bool
	root       string
	inputBytes int
	pkgs       []Package
	// fromManifest holds the installs that read their packages from a manifest or a lock file.
	fromManifest []install
	// changesManifest is set when a command writes a manifest or a lock file.
	changesManifest bool
	// changesSource is set when a command points a package manager at another registry, index or channel.
	changesSource bool
	// dir is the working folder of the next command, or empty when it is not known.
	dir string
	// targets holds the folders that flags such as --prefix name for the installs.
	targets []string
	// assigned holds the text of the variable assignments of the script, which a dynamic script can run.
	assigned []string
	// dynamicCommand is set when a command of the script has a name that is made when the command runs, as $CMD has.
	dynamicCommand bool
}

func (s *scan) shell(script string, depth int) {
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(script), "")
	if err != nil {
		if looksLikeInstall(script) {
			s.pkgs = append(s.pkgs, Package{Name: strings.TrimSpace(script), Problem: problemUnparsed})
		}
		return
	}
	var visit func(node syntax.Node) bool
	visit = func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.Subshell, *syntax.CmdSubst, *syntax.ProcSubst:
			// A subshell runs in its own folder: a cd inside it does not move the commands after it.
			dir := s.dir
			for _, st := range subshellStmts(n) {
				syntax.Walk(st, visit)
			}
			s.dir = dir
			return false
		case *syntax.Assign:
			s.assigned = append(s.assigned, nodeText(script, n))
		case *syntax.Stmt:
			s.redirects(script, n, depth)
		case *syntax.BinaryCmd:
			if n.Op == syntax.Pipe || n.Op == syntax.PipeAll {
				s.pipe(script, n, depth)
			}
		case *syntax.CallExpr:
			if len(n.Args) == 0 {
				return true
			}
			words := callWords(n)
			inner, kind := innerScript(words)
			hint := ""
			switch kind {
			case dynamicScript:
				var templates []string
				templates, hint = callTemplates(script, n)
				inner, _ = innerScript(templates)
			case noScript:
				inner, kind = procScript(n, words)
				hint = nodeText(script, n)
			}
			s.run(inner, kind, nodeText(script, n), hint, depth)
			s.command(words, spreads(n))
		}
		return true
	}
	syntax.Walk(f, visit)
}

// subshellStmts returns the statements of a subshell, a command substitution or a process substitution.
func subshellStmts(n syntax.Node) []*syntax.Stmt {
	switch n := n.(type) {
	case *syntax.Subshell:
		return n.Stmts
	case *syntax.CmdSubst:
		return n.Stmts
	case *syntax.ProcSubst:
		return n.Stmts
	}
	return nil
}

// spreads reports whether a word of a command expands to all the arguments of the script or a function, or to all the
// elements of an array, such as "$@": how many words it gives and what they are is not known.
func spreads(call *syntax.CallExpr) bool {
	found := false
	for _, w := range call.Args {
		syntax.Walk(w, func(node syntax.Node) bool {
			if p, ok := node.(*syntax.ParamExp); ok && p.Param != nil {
				found = found || p.Param.Value == "@" || p.Param.Value == "*"
				if idx, ok := p.Index.(*syntax.Word); ok {
					v := wordValue(idx)
					found = found || v == "@" || v == "*"
				}
			}
			return !found
		})
	}
	return found
}

// nodeText returns the text of a node in the script that it was parsed from.
func nodeText(script string, n syntax.Node) string {
	start, end := int(n.Pos().Offset()), int(n.End().Offset())
	if start > end || end > len(script) {
		return script
	}
	return script[start:end]
}

// scriptKind says whether a command runs a script, and whether the script is known before the command runs.
type scriptKind int

const (
	noScript scriptKind = iota
	knownScript
	dynamicScript
	// unreadableScript is a script that the command gives in a form that cannot be read, such as pwsh
	// -EncodedCommand with text that does not decode.
	unreadableScript
)

// run reads a script that a command runs. raw is the text of the command, and the name of a package that cannot be
// verified. For a script that is made when the command runs, script is its text with each part that is made when the
// command runs replaced by a variable, and hint is the text of those parts. The literal text of such a script is read as
// a known script is, with the replaced parts as words made when the command runs, as in sh -c "cd $DIR && npm run
// build". The script gives a package that cannot be verified when it has no literal text, or when it runs a command
// whose name is made when the command runs, and the hint or the variables of the script look like an install, as in
// curl https://get.example/install | sh or eval $CMD.
func (s *scan) run(script string, kind scriptKind, raw, hint string, depth int) {
	switch {
	case kind == noScript:
		return
	case kind == knownScript && depth < maxScriptDepth:
		s.inner(script, depth)
		return
	case kind == knownScript:
		if looksLikeInstall(script) {
			s.pkgs = append(s.pkgs, Package{Name: strings.TrimSpace(script), Problem: problemUnparsed})
		}
		return
	}
	if strings.TrimSpace(strings.ReplaceAll(script, dynamicPart, "")) != "" && depth < maxScriptDepth {
		outer, found := s.dynamicCommand, len(s.pkgs)
		s.dynamicCommand = false
		s.inner(script, depth)
		runsDynamic := s.dynamicCommand
		s.dynamicCommand = outer
		for i := found; i < len(s.pkgs); i++ {
			// A package named by the text of the script is named by the command that runs it, not by the placeholder.
			if strings.Contains(s.pkgs[i].Name, dynamicPart) {
				s.pkgs[i].Name = strings.TrimSpace(raw)
			}
		}
		if !runsDynamic {
			return
		}
	}
	if looksLikeInstall(hint + "\n" + strings.Join(s.assigned, "\n")) {
		s.pkgs = append(s.pkgs, Package{Name: strings.TrimSpace(raw), Problem: problemScript})
	}
}

// inner reads a script that a command runs. A cd in the script leaves the folder of the commands after it not known:
// a child shell does not move them, and eval or source does.
func (s *scan) inner(script string, depth int) {
	dir := s.dir
	s.shell(script, depth+1)
	if s.dir != dir {
		s.dir = ""
	}
}

// pipe reads a pipeline into a shell that reads its script from its input, such as echo 'npm install x' | sh.
func (s *scan) pipe(script string, b *syntax.BinaryCmd, depth int) {
	y, ok := b.Y.Cmd.(*syntax.CallExpr)
	if !ok || len(y.Args) == 0 || !readsStdin(callWords(y)) {
		return
	}
	if out, ok := echoOutput([]*syntax.Stmt{b.X}); ok {
		s.run(out, knownScript, nodeText(script, b), "", depth)
		return
	}
	s.run("", dynamicScript, nodeText(script, b), nodeText(script, b), depth)
}

// redirects notes a statement that writes a manifest, a lock file or a package manager configuration, with a
// redirection or a here-document that a command other than a reader gets. It reads the here-document or here-string
// of a shell that reads its script from its input.
func (s *scan) redirects(script string, stmt *syntax.Stmt, depth int) {
	var words []string
	if call, ok := stmt.Cmd.(*syntax.CallExpr); ok && len(call.Args) > 0 {
		words = callWords(call)
	}
	reader := words != nil && reads(words)
	stdinShell := words != nil && readsStdin(words)
	for _, r := range stmt.Redirs {
		switch r.Op {
		case syntax.RdrOut, syntax.AppOut, syntax.RdrInOut, syntax.DplOut, syntax.RdrClob, syntax.AppClob,
			syntax.RdrAll, syntax.RdrAllClob, syntax.AppAll, syntax.AppAllClob:
			if r.Word != nil {
				s.wrote(wordValue(r.Word))
			}
		}
		body := r.Hdoc
		if r.Op == syntax.WordHdoc {
			body = r.Word
		}
		switch {
		case body == nil:
		case stdinShell:
			value, kind, hint := wordValue(body), knownScript, ""
			if strings.Contains(value, dynamicWord) {
				var parts []string
				value, parts = expandWord(script, body)
				kind, hint = dynamicScript, strings.Join(parts, "\n")
			}
			s.run(value, kind, nodeText(script, stmt)+"\n"+nodeText(script, body), hint, depth)
		case r.Hdoc != nil && !reader:
			s.wrote(wordValue(r.Hdoc))
		}
	}
}

// callWords returns the values of the words of a command, with brace expansions such as {install,} expanded.
func callWords(call *syntax.CallExpr) []string {
	words := make([]string, 0, len(call.Args))
	for _, w := range call.Args {
		braced := *w
		if !syntax.SplitBraces(&braced) {
			words = append(words, plusValue(w))
			continue
		}
		n := 0
		for e, err := range expand.BracesSeq(nil, &braced) {
			n++
			if err != nil || n > maxBraceWords {
				words = append(words, dynamicWord)
				break
			}
			if v := wordValue(e); v != "" {
				words = append(words, v)
			}
		}
	}
	return words
}

// plusValue returns the value of a word, keeping the + of a word that starts with + and is made when the command runs,
// such as the toolchain of cargo +$TC build.
func plusValue(w *syntax.Word) string {
	v := wordValue(w)
	if lit, ok := w.Parts[0].(*syntax.Lit); ok && v == dynamicWord && strings.HasPrefix(lit.Value, "+") {
		return "+" + dynamicWord
	}
	return v
}

// maxBraceWords bounds the words of one brace expansion. A larger expansion is a word made when the command runs.
const maxBraceWords = 64

// echoOutput returns what statements print when each one is echo or printf of known words, or cat of a
// here-document or here-string.
func echoOutput(stmts []*syntax.Stmt) (string, bool) {
	var lines []string
	for _, st := range stmts {
		call, ok := st.Cmd.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return "", false
		}
		words := callWords(call)
		if strings.Contains(strings.Join(words, " "), dynamicWord) {
			return "", false
		}
		if len(st.Redirs) > 0 {
			body, ok := catInput(words, st.Redirs)
			if !ok {
				return "", false
			}
			lines = append(lines, body)
			continue
		}
		switch toolName(words[0]) {
		case "echo":
			args := words[1:]
			for len(args) > 0 && (args[0] == "-n" || args[0] == "-e" || args[0] == "-E") {
				args = args[1:]
			}
			lines = append(lines, strings.ReplaceAll(strings.Join(args, " "), `\n`, "\n"))
		case "printf":
			if len(words) < 2 {
				return "", false
			}
			if strings.Contains(words[1], "%") {
				lines = append(lines, strings.Join(words[2:], "\n"))
			} else {
				lines = append(lines, strings.ReplaceAll(words[1], `\n`, "\n"))
			}
		default:
			return "", false
		}
	}
	return strings.Join(lines, "\n"), true
}

// catInput returns the here-document or here-string that cat with no file prints, as in cat <<EOF | sh. ok is false
// for any other command or redirection, and for a body with words made when the command runs.
func catInput(words []string, redirs []*syntax.Redirect) (string, bool) {
	if toolName(words[0]) != "cat" || len(redirs) != 1 || (len(words) > 1 && (len(words) > 2 || words[1] != "-")) {
		return "", false
	}
	var body *syntax.Word
	switch r := redirs[0]; r.Op {
	case syntax.Hdoc, syntax.DashHdoc:
		body = r.Hdoc
	case syntax.WordHdoc:
		body = r.Word
	}
	if body == nil {
		return "", false
	}
	value := wordValue(body)
	return value, !strings.Contains(value, dynamicWord)
}

// shells are the shells that run a script given with -c, or read from their input.
var shells = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "mksh": true, "ash": true,
	"fish": true}

// readsStdin reports whether a command is a shell that reads its script from its input: a shell with no script
// file and no -c, or with -s or -.
func readsStdin(words []string) bool {
	words = stripWrappers(words)
	if len(words) == 0 || !shells[toolName(words[0])] {
		return false
	}
	for i := 1; i < len(words); i++ {
		w := words[i]
		switch {
		case w == "-" || w == "-s" || w == "/dev/stdin":
			return true
		case scriptFlag(w):
			return false
		case w == "-o" || w == "-O" || w == "+o" || w == "+O" || w == "--rcfile" || w == "--init-file":
			i++
		case !strings.HasPrefix(w, "-") && !strings.HasPrefix(w, "+"):
			return false
		}
	}
	return true
}

// scriptFlag reports whether a shell flag takes the script as its value: -c, a group of short flags that ends in c
// such as -lc, or --command.
func scriptFlag(w string) bool {
	return w == "-c" || w == "--command" || w == "--session-command" ||
		(strings.HasPrefix(w, "-") && !strings.HasPrefix(w, "--") && strings.HasSuffix(w, "c"))
}

// procScript returns the script of source, . or a shell whose script file is a process substitution, such as
// source <(echo npm install x).
func procScript(call *syntax.CallExpr, words []string) (string, scriptKind) {
	if len(words) < 2 {
		return "", noScript
	}
	switch tool := toolName(words[0]); {
	case tool == "source", tool == ".", shells[tool]:
	default:
		return "", noScript
	}
	for _, w := range call.Args[1:] {
		if len(w.Parts) != 1 {
			continue
		}
		if p, ok := w.Parts[0].(*syntax.ProcSubst); ok {
			if out, ok := echoOutput(p.Stmts); ok {
				return out, knownScript
			}
			return "", dynamicScript
		}
	}
	return "", noScript
}

// command reads one simple command. spread is set when a word of the command gives words that are not known, as
// "$@" does.
func (s *scan) command(words []string, spread bool) {
	s.chdir(words)
	if name := stripWrappers(words); len(name) > 0 && name[0] == dynamicWord {
		s.dynamicCommand = true
	}
	if ins := findInstalls(words); len(ins) > 0 {
		for _, in := range ins {
			if in.dynamicVerb && !in.namesPackage && !spread && !s.assignsVerb() {
				// A verb made when the command runs with no package after it, as in go $c ./... or yarn "$SCRIPT",
				// installs a named package only when its words come from "$@" or from a variable that holds a verb.
				continue
			}
			if in.localBin != "" && s.hasLocalBin(in.localBin) {
				in.pkgs = dropPackage(in.pkgs, in.localBin)
			}
			s.pkgs = append(s.pkgs, in.pkgs...)
			if in.target != "" {
				s.targets = append(s.targets, in.target)
			}
			if in.fromManifest {
				in.dir = s.dir
				s.fromManifest = append(s.fromManifest, in)
			}
		}
		return
	}
	s.changesSource = s.changesSource || setsSource(words)
	s.changesManifest = s.changesManifest || editsManifest(words)
	if namesWrites(words) {
		for _, w := range words[1:] {
			s.wrote(w)
		}
	}
}

// assignsVerb reports whether a variable of the script holds an install or update verb, such as the install of
// V="install evil".
func (s *scan) assignsVerb() bool {
	for _, a := range s.assigned {
		_, value, _ := strings.Cut(a, "=")
		for _, w := range strings.Fields(strings.Trim(value, `"'()`)) {
			w = strings.Trim(w, `"'`)
			if installVerbs[w] || updateVerbs[w] {
				return true
			}
		}
	}
	return false
}

// chdir follows cd, pushd and Set-Location. A folder that is not known, such as cd $DIR or cd with no folder, makes
// the working folder not known.
func (s *scan) chdir(words []string) {
	if s.dir == "" || len(words) == 0 {
		return
	}
	switch toolName(words[0]) {
	case "cd", "pushd", "chdir", "set-location", "sl":
	case "popd", "pop-location":
		s.dir = ""
		return
	default:
		return
	}
	args := skipFlags(words[1:], nil)
	switch {
	case len(args) != 1 || args[0] == dynamicWord || args[0] == "-" || strings.HasPrefix(args[0], "~"):
		s.dir = ""
	case filepath.IsAbs(args[0]):
		s.dir = filepath.Clean(args[0])
	default:
		s.dir = filepath.Join(s.dir, args[0])
	}
}

// hasLocalBin reports whether node_modules/.bin holds the command name, in the working folder or a folder above it
// up to the root of the git repository.
func (s *scan) hasLocalBin(name string) bool {
	if s.dir == "" || !filepath.IsAbs(s.dir) || strings.ContainsAny(name, `/\`) {
		return false
	}
	for dir := s.dir; ; {
		for _, bin := range []string{name, name + ".cmd"} {
			if _, err := os.Stat(filepath.Join(dir, "node_modules", ".bin", bin)); err == nil {
				return true
			}
		}
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			return false
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		dir = parent
	}
}

func dropPackage(pkgs []Package, name string) []Package {
	var out []Package
	for _, p := range pkgs {
		if p.Name != name || p.Spec != "" {
			out = append(out, p)
		}
	}
	return out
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
	s.changesSource = s.changesSource || sourceEnv.MatchString(script) || homeEnv.MatchString(script)
	pkgs := s.pkgs
	if s.changesSource {
		for i := range pkgs {
			if pkgs[i].Problem == "" {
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
		case s.readInputs:
			pkgs = append(pkgs, s.installInputs(in, script)...)
		}
	}
	return pkgs, len(pkgs) > 0
}

// wordValue returns the value of a word made of literal and quoted parts and of command substitutions that echo
// known words, or dynamicWord. It removes the backslashes of escaped characters, so \npm is npm.
func wordValue(w *syntax.Word) string {
	value, dynamic := expandWord("", w)
	if len(dynamic) > 0 {
		return dynamicWord
	}
	return value
}

// dynamicPart stands for a part of a word that is made when the command runs, in the text of a script that a command
// runs, such as the $DIR of sh -c "cd $DIR && make".
const dynamicPart = "${NULLIFY_DYNAMIC}"

// expandWord returns the value of a word as wordValue does, with each part that is made when the command runs
// replaced by dynamicPart, and the text of those parts in script, the script that the word is part of.
func expandWord(script string, w *syntax.Word) (value string, dynamic []string) {
	var b strings.Builder
	hole := func(n syntax.Node) {
		b.WriteString(dynamicPart)
		dynamic = append(dynamic, nodeText(script, n))
	}
	subst := func(c *syntax.CmdSubst) {
		if out, ok := echoOutput(c.Stmts); ok {
			b.WriteString(out)
			return
		}
		hole(c)
	}
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			b.WriteString(unescape(p.Value, ""))
		case *syntax.SglQuoted:
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			for _, inner := range p.Parts {
				switch q := inner.(type) {
				case *syntax.Lit:
					b.WriteString(unescape(q.Value, "$`\"\\\n"))
				case *syntax.CmdSubst:
					subst(q)
				default:
					hole(q)
				}
			}
		case *syntax.CmdSubst:
			subst(p)
		default:
			hole(p)
		}
	}
	return b.String(), dynamic
}

// callTemplates returns the values of the words of a command as expandWord does, and the text of their parts that
// are made when the command runs.
func callTemplates(script string, call *syntax.CallExpr) (words []string, hint string) {
	var parts []string
	for _, w := range call.Args {
		value, dynamic := expandWord(script, w)
		words = append(words, value)
		parts = append(parts, dynamic...)
	}
	return words, strings.Join(parts, "\n")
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

// innerScript returns the script that a command runs: the script of sh -c, bash -c, fish -c, su -c, script -c,
// nix-shell --run, npx -c or npm exec -c, or the words after eval, also after a prefix such as timeout 60.
func innerScript(words []string) (string, scriptKind) {
	words = stripWrappers(words)
	if len(words) == 0 || quiet[toolName(words[0])] {
		return "", noScript
	}
	for i, w := range words {
		rest := words[i+1:]
		script, found := "", false
		switch tool := toolName(w); {
		case tool == "eval":
			script, found = strings.Join(rest, " "), len(rest) > 0
		case tool == "npx" || tool == "pnpx":
			script, found = flagValue(rest, "-c", "--call")
		case tool == "npm":
			if verb := firstArg(rest, npxValued); verb == "exec" || verb == "x" {
				script, found = flagValue(rest, "-c", "--call")
			}
		case tool == "nix-shell":
			script, found = flagValue(rest, "--run", "--command")
		case shells[tool] || tool == "su" || tool == "runuser" || tool == "script":
			script, found = shellScript(rest)
		}
		switch {
		case !found:
			continue
		case strings.Contains(script, dynamicWord):
			return script, dynamicScript
		default:
			return script, knownScript
		}
	}
	return "", noScript
}

// shellScript returns the value of the -c flag of a shell, su or script.
func shellScript(args []string) (string, bool) {
	for j, a := range args {
		if v, ok := strings.CutPrefix(a, "--command="); ok {
			return v, true
		}
		if scriptFlag(a) && j+1 < len(args) {
			return args[j+1], true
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

// removers holds commands that delete the files that they name.
var removers = map[string]bool{"rm": true, "rmdir": true, "unlink": true, "trash": true, "del": true, "erase": true,
	"rd": true, "remove-item": true, "ri": true}

// reads reports whether a command only prints, searches or reads files.
func reads(words []string) bool {
	words = stripWrappers(words)
	if len(words) == 0 {
		return true
	}
	tool := toolName(words[0])
	return quiet[tool] || readers[tool]
}

// namesWrites reports whether a command can write the files that it names. Readers do not. Commands that delete
// files do not write a manifest that a package manager then reads: npm install after rm package-lock.json reads
// package.json. git writes the files that it names only when it takes them from another commit, as git checkout
// feature -- package.json and git restore --source=main package.json do, not when it restores them from the index or
// HEAD, as git checkout -- package-lock.json does.
func namesWrites(words []string) bool {
	if reads(words) {
		return false
	}
	words = stripWrappers(words)
	switch tool := toolName(words[0]); {
	case removers[tool]:
		return false
	case tool == "git":
		return gitTakesFromCommit(words[1:])
	}
	return true
}

// gitTakesFromCommit reports whether the arguments of git restore files from another commit: git checkout with a commit
// and files, or git restore --source.
func gitTakesFromCommit(args []string) bool {
	args = skipFlags(args, map[string]bool{"-C": true, "-c": true, "--git-dir": true, "--work-tree": true})
	if len(args) == 0 {
		return false
	}
	switch args[0] {
	case "checkout":
		var operands []string
		for _, a := range args[1:] {
			if a == "--" {
				return len(operands) > 0
			}
			if !strings.HasPrefix(a, "-") {
				operands = append(operands, a)
			}
		}
		return len(operands) > 1
	case "restore":
		for _, a := range args[1:] {
			if a == "--source" || strings.HasPrefix(a, "--source=") || (strings.HasPrefix(a, "-s") && !strings.HasPrefix(a, "--")) {
				return true
			}
		}
	}
	return false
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
		`requirements[\w.-]*\.txt|pyproject\.toml|poetry\.lock|uv\.lock|pdm\.lock|pipfile(\.lock)?|environment\.ya?ml|pixi\.toml|` +
		`gemfile(\.lock)?|cargo\.(toml|lock)|go\.(mod|sum)|brewfile(\.[\w.-]+)?)($|[^\w.-])`)
	// sourceFile matches a package manager configuration file that can name a registry, index or channel.
	sourceFile = regexp.MustCompile(`(?i)(^|[^\w.-])(\.npmrc|\.yarnrc(\.ya?ml)?|\.pnpmrc|bunfig\.toml|pip\.conf|pip\.ini|uv\.toml|` +
		`\.condarc|condarc|poetry\.toml|\.gemrc|\.cargo[/\\]config(\.toml)?|\.bundle[/\\]config)($|[^\w.-])`)
	// sourceEnv matches the assignment of an environment variable that points a package manager at a registry,
	// index or channel.
	sourceEnv = regexp.MustCompile(`(?i)\b(npm_config_(@[^\s=:]+:)?registry|yarn_registry|yarn_npm_registry_server|` +
		`pip_index_url|pip_extra_index_url|pip_find_links|uv_index_url|uv_extra_index_url|uv_index|uv_default_index|` +
		`uv_find_links|poetry_repositories_\w+|pipenv_pypi_mirror|conda_channels|bundle_mirror__\w+|` +
		`cargo_registries_\w+|cargo_registry_\w+|gem_source|npm_config_userconfig|npm_config_globalconfig|` +
		`bun_config_registry|pip_config_file|uv_config_file|condarc|mambarc|conda_channel_alias|yarn_rc_filename|` +
		`poetry_config_dir|cargo_home|bundle_user_config|gemrc|goproxy|goprivate|gonoproxy|gosumdb|goenv|goauth|pdm_config_file|pdm_pypi_url|pixi_home)\s*=`)
	// homeEnv matches the assignment of a home or configuration folder, where package managers read their
	// configuration.
	homeEnv = regexp.MustCompile(`(?i)(^|[\s;&|(:])(home|xdg_config_home|userprofile|appdata)\s*=`)
)

// sourceWords are the words of a configuration command that names a registry, index or channel.
var sourceWords = []string{"registry", "index", "find-links", "channel", "mirror", "source", "repositories", "url"}

// configWrites are the words of a configuration command that changes a value, as opposed to npm config get or
// conda config --show.
var configWrites = map[string]bool{"set": true, "add": true, "--add": true, "--set": true, "--append": true,
	"--prepend": true, "delete": true, "rm": true, "remove": true, "--remove": true, "--remove-key": true, "unset": true,
	"--unset": true, "edit": true, "--edit": true}

// setsSource reports whether a command changes the registry, index or channel of a package manager, such as npm
// config set registry, pip config set global.index-url, conda config --add channels or gem sources --add.
func setsSource(words []string) bool {
	words = stripWrappers(words)
	if len(words) > 2 && isPython(toolName(words[0])) {
		if mod, rest, ok := pythonModuleArgs(words[1:]); ok {
			words = append([]string{mod}, rest...)
		}
	}
	if len(words) < 2 {
		return false
	}
	tool := toolName(words[0])
	switch {
	case tool == "npm" || tool == "pnpm" || tool == "yarn" || tool == "bun" || isPip(tool) || tool == "uv" || tool == "poetry" ||
		tool == "pipenv" || tool == "pdm" || tool == "conda" || tool == "mamba" || tool == "micromamba" || tool == "pixi" ||
		tool == "gem" || tool == "bundle" || tool == "cargo":
	default:
		return false
	}
	verb := firstArg(words[1:], nil)
	switch verb {
	case "config", "source", "sources", "set":
	default:
		return false
	}
	writes := verb == "set"
	for _, w := range words[1:] {
		writes = writes || configWrites[w] || (tool == "gem" && (w == "-a" || w == "-r"))
	}
	if !writes && (tool == "poetry" || tool == "bundle" || tool == "pdm") && verb == "config" {
		writes = configValue(words[1:])
	}
	if !writes {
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

// configValue reports whether poetry config, pdm config or bundle config gets a key and a value, which sets the key.
func configValue(args []string) bool {
	n := 0
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			n++
		}
	}
	return n >= 3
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
	tool         string
	dir          string
	target       string
	files        []string
	lockRequired bool
	// args are the arguments of the command.
	args []string
	verb string
	eco  Ecosystem
	pkgs []Package
	// fromManifest is set when the command installs the packages of a manifest or a lock file, as npm ci does.
	fromManifest bool
	// constrained is set when a constraints file on the command line can set the version of a package.
	constrained bool
	// otherSource is set when a flag points the command at a registry, index or channel that is not the public one.
	otherSource bool
	// runs is set when the command runs a command after its package, as npx and uv run do.
	runs bool
	// localBin is the command name of npx, npm exec or bunx, which runs the local copy from node_modules/.bin when
	// the project has one.
	localBin string
	// dynamicVerb is set when the verb of the command is made when the command runs, as in npm $V evil.
	dynamicVerb bool
	// namesPackage is set for a command with a dynamic verb that names a package when the verb is an install verb, as
	// npm $V evil does and go $c ./... does not.
	namesPackage bool
}

// findInstalls finds the installs of a simple command. It also finds an install after a prefix that it does not
// know, such as timeout 60 npm install, and the install of a command that an install runs, such as uv run npm
// install, but not after a command that only prints or searches, such as echo npm install. An install after xargs
// or parallel also installs names made when the command runs. A command whose name is made when the command runs,
// such as $PM install x, installs a name made when the command runs.
func findInstalls(words []string) []install {
	if len(words) > 1 && toolName(words[0]) == "command" && (words[1] == "-v" || words[1] == "-V") {
		return nil
	}
	words = stripWrappers(words)
	if len(words) == 0 || quiet[toolName(words[0])] {
		return nil
	}
	if words[0] == dynamicWord && len(words) > 1 && (words[1] == "install" || words[1] == "i" || words[1] == "add") {
		return []install{{pkgs: []Package{{Name: dynamicName, Problem: problemDynamic}}}}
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
		if i > 0 && (tool == "yarn" || tool == "bundle") && len(words) == i+1 {
			continue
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
	"bunx": true, "volta": true, "uv": true, "uvx": true, "poetry": true, "pipenv": true, "pipx": true, "pdm": true,
	"conda": true, "mamba": true, "micromamba": true, "pixi": true, "go": true, "cargo": true, "gem": true,
	"bundle": true, "bundler": true, "ruby": true, "deno": true, "brew": true}

// installer describes one install command.
type installer struct {
	eco              Ecosystem
	requirementFiles bool
	// valued are the flags that take a value.
	valued []string
	// sources are the flags whose value is a registry, index, channel, configuration file, git source or path.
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
	// localBin is set for npx, npm exec and bunx, which run a command of node_modules/.bin when the project has it.
	localBin bool
	// dynamicVerb is set when the verb of the command is made when the command runs, as in npm $VERB x.
	dynamicVerb bool
	// ignore holds arguments that are not packages of the ecosystem, such as the node of volta install node.
	ignore []string
}

var (
	npmValued = []string{"--registry", "--prefix", "-w", "--workspace", "--tag", "--cache", "--userconfig", "--globalconfig",
		"--omit", "--include", "--install-strategy", "--filter", "-F", "--dir", "-C", "--store-dir", "--cwd", "--save-prefix",
		"--before", "--loglevel", "--logs-dir", "--logs-max", "--cafile", "--ca", "--cert", "--key", "--proxy",
		"--https-proxy", "--noproxy", "--local-address", "--fetch-retries", "--fetch-retry-factor",
		"--fetch-retry-mintimeout", "--fetch-retry-maxtimeout", "--fetch-timeout", "--maxsockets", "--node-options",
		"--script-shell", "--shell", "--otp", "--lockfile-version", "--depth", "--reporter", "--modules-folder",
		"--cache-folder", "--cache-dir", "--network-timeout", "--mutex", "--backend", "--config", "--location",
		"--use-yarnrc"}
	npxValued = append(append([]string{}, npmValued...), "-p", "--package", "-c", "--call")
	pipValued = []string{"-r", "--requirement", "-c", "--constraint", "--constraints", "-e", "--editable", "-i", "--index-url", "--extra-index-url",
		"-t", "--target", "--prefix", "--root", "-f", "--find-links", "--trusted-host", "--platform", "--python-version",
		"--implementation", "--abi", "--src", "--upgrade-strategy", "--progress-bar", "--log", "--cache-dir", "--report", "-C",
		"--config-settings", "--group", "--optional", "--extra", "--index", "--default-index", "--package", "--directory",
		"--project", "-p", "--python", "-G", "--source", "-E", "--extras", "--only-binary", "--no-binary", "--retries",
		"--timeout", "--proxy", "--cert", "--client-cert", "--exists-action", "--keyring-provider", "--categories",
		"--dev-group", "--from", "-w", "--with", "--with-requirements", "--with-editable", "--spec", "--suffix", "--pip-args",
		"--pypi-mirror", "--global-option", "--config-file"}
	condaValued  = []string{"-c", "--channel", "-n", "--name", "-p", "--prefix", "--file", "-f", "--repodata-fn", "--solver", "-s", "--spec", "-e", "--environment", "--manifest-path", "--feature"}
	cargoValued  = []string{"--vers", "--version", "--git", "--branch", "--tag", "--rev", "--path", "--registry", "-p", "--package", "-F", "--features", "--rename", "--target", "--root", "--index", "-j", "--jobs", "--profile", "--manifest-path"}
	gemValued    = []string{"-v", "--version", "-i", "--install-dir", "-n", "--bindir", "--source", "-s", "--platform", "--group", "--git", "--github", "--branch", "--path"}
	denoValued   = []string{"-c", "--config", "--root", "-n", "--name", "--import-map", "--lock", "--cert", "--location", "--seed", "--v8-flags", "--env-file"}
	goValued     = []string{"-C"}
	brewValued   = []string{"--cc", "--file", "--appdir", "--fontdir", "--colorpickerdir", "--prefpanedir", "--qlplugindir", "--mdimporterdir", "--dictionarydir", "--servicedir", "--input-methoddir", "--internet-plugindir", "--audio-unit-plugindir", "--vst-plugindir", "--vst3-plugindir", "--screen-saverdir", "--language"}
	npmSources   = []string{"--registry", "--userconfig", "--globalconfig", "--config", "--use-yarnrc"}
	pipSources   = []string{"-i", "--index-url", "--extra-index-url", "-f", "--find-links", "--index", "--default-index", "--source", "--pypi-mirror", "--config-file"}
	condaSources = []string{"-c", "--channel"}
	cargoSources = []string{"--git", "--registry", "--index", "--path"}
	gemSources   = []string{"--source", "-s", "--git", "--github", "--path"}
	installVerbs = map[string]bool{"install": true, "i": true, "in": true, "ins": true, "inst": true, "insta": true, "instal": true,
		"isnt": true, "isnta": true, "isntal": true, "isntall": true, "add": true, "it": true, "install-test": true}
	npmCIVerbs = map[string]bool{"ci": true, "clean-install": true, "ic": true, "install-clean": true, "isntall-clean": true,
		"cit": true, "install-ci-test": true}
	updateVerbs = map[string]bool{"update": true, "up": true, "upgrade": true, "udpate": true}
	// knownVerbs are the commands of the package managers. A word before one of them that follows a flag that the
	// check does not know is the value of that flag.
	knownVerbs = map[string]bool{"run": true, "run-script": true, "test": true, "t": true, "start": true, "stop": true,
		"restart": true, "build": true, "exec": true, "x": true, "dlx": true, "ls": true, "list": true, "view": true,
		"info": true, "show": true, "config": true, "pkg": true, "publish": true, "pack": true, "audit": true,
		"outdated": true, "why": true, "explain": true, "create": true, "init": true, "remove": true, "rm": true,
		"uninstall": true, "un": true, "link": true, "cache": true, "help": true, "pip": true, "tool": true, "sync": true,
		"lock": true, "self": true, "inject": true, "runpip": true, "download": true, "freeze": true, "check": true,
		"env": true, "global": true, "workspace": true, "version": true, "get": true, "set": true, "search": true,
		"doctor": true, "prune": true, "dedupe": true, "rebuild": true, "fund": true, "whoami": true, "login": true,
		"logout": true, "completion": true, "shell": true, "source": true, "sources": true, "export": true,
		"venv": true, "wheel": true, "hash": true, "debug": true, "inspect": true, "index": true, "fetch": true,
		"ci": true, "clean-install": true, "mod": true, "tidy": true, "bundle": true}
)

var (
	installWord = regexp.MustCompile(`\b(install|reinstall|add|get|i|it|ci|dlx|exec|create|sync|run|update|up|upgrade|inject|runpip|tidy|bundle)\b`)
	installTool = regexp.MustCompile(`\b(npm|pnpm|yarn|bun|pip3?|python3?|uv|poetry|pipenv|pipx|pdm|conda|mamba|micromamba|pixi|volta|go|cargo|gem|bundle|bundler|ruby|deno|brew)\b`)
	runnerTool  = regexp.MustCompile(`\b(npx|pnpx|bunx|uvx)\b`)
	pipTool     = regexp.MustCompile(`^pip(3(\.\d+)?)?$`)
	pythonTool  = regexp.MustCompile(`^(python(3(\.\d+)?)?|py)$`)
)

func looksLikeInstall(script string) bool {
	return runnerTool.MatchString(script) || (installWord.MatchString(script) && installTool.MatchString(script))
}

// verbTools maps a tool whose first argument is a verb to its ecosystem and the flags that take a value.
var verbTools = map[string]struct {
	eco    Ecosystem
	valued []string
}{
	"npm": {EcosystemNPM, npxValued}, "pnpm": {EcosystemNPM, npxValued}, "yarn": {EcosystemNPM, npxValued},
	"bun": {EcosystemNPM, npxValued}, "volta": {EcosystemNPM, npxValued}, "uv": {EcosystemPyPI, pipValued},
	"poetry": {EcosystemPyPI, pipValued}, "pipenv": {EcosystemPyPI, pipValued}, "pipx": {EcosystemPyPI, pipValued},
	"pdm": {EcosystemPyPI, pipValued}, "conda": {EcosystemConda, condaValued}, "mamba": {EcosystemConda, condaValued},
	"micromamba": {EcosystemConda, condaValued}, "pixi": {EcosystemConda, condaValued}, "go": {EcosystemGo, goValued},
	"cargo": {EcosystemCargo, cargoValued}, "gem": {EcosystemGem, gemValued}, "bundle": {EcosystemGem, gemValued},
	"bundler": {EcosystemGem, gemValued}, "deno": {EcosystemNPM, denoValued}, "brew": {EcosystemBrew, brewValued},
}

// dropFlagValue removes the value of a flag that the check does not know before the verb, such as the silent of
// npm --loglevel silent install: when the first word that is not a flag follows such a flag, is no verb, and a
// later word is a verb.
func dropFlagValue(args []string, valued []string) []string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			if !strings.Contains(a, "=") && contains(valued, a) {
				i++
			}
			continue
		}
		if i == 0 || !strings.HasPrefix(args[i-1], "-") || strings.Contains(args[i-1], "=") || a == dynamicWord ||
			installVerbs[a] || npmCIVerbs[a] || updateVerbs[a] || knownVerbs[a] {
			return args
		}
		for _, next := range args[i+1:] {
			if strings.HasPrefix(next, "-") {
				continue
			}
			if installVerbs[next] || npmCIVerbs[next] || updateVerbs[next] || knownVerbs[next] {
				return append(append([]string{}, args[:i]...), args[i+1:]...)
			}
			return args
		}
		return args
	}
	return args
}

// selectInstaller returns the installer of a command and the arguments that it reads, from the verb on. ok is false
// when the command is not an install.
func selectInstaller(tool string, args []string) (installer, []string, bool) {
	if tool == "cargo" && len(args) > 0 && strings.HasPrefix(args[0], "+") {
		// The toolchain of cargo +nightly install x.
		args = args[1:]
	}
	if vt, ok := verbTools[tool]; ok {
		args = dropFlagValue(args, vt.valued)
		if firstArg(args, vt.valued) == dynamicWord {
			return installer{eco: vt.eco, dynamicVerb: true}, args, true
		}
	}

	npm := installer{eco: EcosystemNPM, valued: npmValued, sources: npmSources, parse: parseNPMArg}
	npx := installer{eco: EcosystemNPM, valued: npxValued, sources: npmSources, pkgFlags: []string{"-p", "--package"}, parse: parseNPMArg, runner: true}
	create := installer{eco: EcosystemNPM, valued: npmValued, sources: npmSources, parse: parseCreateArg, runner: true}
	pip := installer{eco: EcosystemPyPI, valued: pipValued, sources: pipSources, pkgFlags: []string{"-e", "--editable"}, parse: parsePEP508Arg}
	uvx := installer{eco: EcosystemPyPI, valued: pipValued, sources: pipSources, pkgFlags: []string{"--from", "-w", "--with", "--with-editable"}, parse: parsePEP508Arg, runner: true}

	verb := firstArg(args, npmValued)
	switch {
	case tool == "npm" && (installVerbs[verb] || updateVerbs[verb]):
		return npm, args, true
	case tool == "npm" && npmCIVerbs[verb]:
		npm.manifest = true
		return npm, args, true
	case tool == "npm" && (verb == "exec" || verb == "x"):
		npx.localBin = true
		return npx, args, true
	case (tool == "npm" && verb == "init") || ((tool == "npm" || tool == "pnpm" || tool == "yarn" || tool == "bun") && verb == "create"):
		return create, args, true
	case tool == "npx" || tool == "bunx":
		npx.noVerb, npx.localBin = true, true
		return npx, args, true
	case tool == "pnpx":
		npx.noVerb = true
		return npx, args, true
	case tool == "pnpm" && npmCIVerbs[verb], tool == "bun" && verb == "ci":
		npm.manifest = true
		return npm, args, true
	case tool == "pnpm" && (verb == "add" || verb == "install" || verb == "i" || updateVerbs[verb]):
		return npm, args, true
	case (tool == "pnpm" || tool == "yarn") && verb == "dlx":
		return npx, args, true
	case tool == "bun" && verb == "x":
		npx.localBin = true
		return npx, args, true
	case tool == "yarn" && verb == "workspace":
		return selectInstaller(tool, dropWorkspace(args))
	case tool == "yarn" && (verb == "add" || verb == "global" || verb == "up" || verb == "upgrade"):
		return npm, dropWord(args, "global"), true
	case tool == "yarn" && (verb == "install" || verb == "" && !contains(args, "--version") && !contains(args, "-v") && !contains(args, "--help")):
		npm.manifest = true
		return npm, args, true
	case tool == "bun" && (verb == "add" || verb == "install" || verb == "i" || verb == "update"):
		return npm, args, true
	case tool == "volta" && verb == "install":
		npm.ignore = []string{"node"}
		return npm, args, true
	}

	verb = firstArg(args, pipValued)
	switch {
	case isPip(tool) && verb == "install":
		return pip, args, true
	case isPython(tool):
		if mod, modArgs, ok := pythonModuleArgs(args); ok {
			switch {
			case isPip(mod) && firstArg(modArgs, pipValued) == "install":
				return pip, modArgs, true
			case mod == "uv" || mod == "pipx" || mod == "poetry" || mod == "pdm" || mod == "pipenv":
				return selectInstaller(mod, modArgs)
			}
		}
	case tool == "uv" && verb == "pip" && firstArg(dropWord(args, "pip"), pipValued) == "install":
		return pip, dropWord(args, "pip"), true
	case tool == "uv" && verb == "pip" && firstArg(dropWord(args, "pip"), pipValued) == "sync":
		pip.manifest, pip.requirementFiles = true, true
		return pip, dropWord(args, "pip"), true
	case tool == "uv" && verb == "add", tool == "pdm" && verb == "add":
		return pip, args, true
	case tool == "uv" && verb == "sync", tool == "pdm" && (verb == "install" || verb == "sync" || verb == "update"):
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
	case tool == "pipx" && verb == "inject":
		return pip, dropArg(args, pipValued, 1), true
	case tool == "pipx" && verb == "runpip":
		return selectInstaller("pip", dropArg(dropArg(args, pipValued, 0), pipValued, 0))
	case tool == "pipx" && verb == "run":
		uvx.pkgFlags = []string{"--spec"}
		return uvx, args, true
	case tool == "poetry" && verb == "self":
		return selectInstaller(tool, dropWord(args, "self"))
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
	case tool == "pixi" && (verb == "add" || verb == "global"):
		if verb == "global" && firstArg(dropWord(args, "global"), condaValued) != "install" {
			return installer{}, nil, false
		}
		if contains(args, "--pypi") {
			return pip, dropWord(args, "global"), true
		}
		return conda, dropWord(args, "global"), true
	case tool == "pixi" && verb == "exec":
		conda.runner, conda.pkgFlags = true, []string{"-s", "--spec"}
		return conda, args, true
	case tool == "pixi" && (verb == "install" || verb == "update" || verb == "upgrade"):
		conda.manifest = true
		return conda, args, true
	case tool == "go" && firstArg(args, goValued) == "mod" && (firstArg(dropWord(args, "mod"), goValued) == "download" || firstArg(dropWord(args, "mod"), goValued) == "tidy"):
		sub := firstArg(dropWord(args, "mod"), goValued)
		return installer{eco: EcosystemGo, valued: goValued, parse: parseGoArg, manifest: sub == "tidy"}, dropWord(args, "mod"), true
	case tool == "go" && firstArg(args, goValued) == "run" && strings.Contains(firstArg(dropWord(args, "run"), goValued), "@"):
		return installer{eco: EcosystemGo, valued: goValued, parse: parseGoArg, runner: true}, args, true
	case tool == "go" && (firstArg(args, goValued) == "get" || firstArg(args, goValued) == "install"):
		return installer{eco: EcosystemGo, valued: goValued, parse: parseGoArg}, args, true
	case tool == "cargo" && (firstArg(args, cargoValued) == "fetch" || firstArg(args, cargoValued) == "update"):
		return installer{eco: EcosystemCargo, valued: cargoValued, sources: cargoSources, parse: parseAtArg(EcosystemCargo), manifest: true}, args, true
	case tool == "cargo" && (firstArg(args, cargoValued) == "add" || firstArg(args, cargoValued) == "install"):
		return installer{eco: EcosystemCargo, valued: cargoValued, sources: cargoSources, parse: parseAtArg(EcosystemCargo)}, args, true
	case tool == "gem" && (firstArg(args, gemValued) == "install" || firstArg(args, gemValued) == "update"):
		return installer{eco: EcosystemGem, valued: gemValued, sources: gemSources, parse: parseAtArg(EcosystemGem)}, args, true
	case tool == "bundler":
		return selectInstaller("bundle", args)
	case tool == "ruby":
		if sub, subArgs, ok := rubyScriptArgs(args); ok {
			return selectInstaller(sub, subArgs)
		}
	case tool == "bundle" && firstArg(args, gemValued) == "add":
		return installer{eco: EcosystemGem, valued: gemValued, sources: gemSources, parse: parseAtArg(EcosystemGem)}, args, true
	case tool == "bundle" && (len(args) == 0 || firstArg(args, gemValued) == "install" || firstArg(args, gemValued) == "update"):
		return installer{eco: EcosystemGem, valued: gemValued, sources: gemSources, parse: parseAtArg(EcosystemGem), manifest: true}, args, true
	case tool == "deno" && (firstArg(args, denoValued) == "add" || firstArg(args, denoValued) == "install" || firstArg(args, denoValued) == "i"):
		return installer{eco: EcosystemNPM, valued: denoValued, parse: parseDenoArg}, args, true
	case tool == "deno" && firstArg(args, denoValued) == "run" && registrySpecifier(firstArg(dropWord(args, "run"), denoValued)):
		return installer{eco: EcosystemNPM, valued: denoValued, parse: parseDenoArg, runner: true}, args, true
	case tool == "brew":
		brewVerb := firstArg(args, brewValued)
		switch brewVerb {
		case "install", "reinstall", "upgrade":
			return installer{eco: EcosystemBrew, valued: brewValued, parse: parseBrewArg}, args, true
		case "bundle":
			return installer{eco: EcosystemBrew, valued: brewValued, parse: parseBrewArg, manifest: true}, args, true
		}
	}
	return installer{}, nil, false
}

// registrySpecifier reports whether a Deno module is a package of a registry, such as npm:x or jsr:@std/path.
func registrySpecifier(module string) bool {
	return strings.HasPrefix(module, "npm:") || strings.HasPrefix(module, "jsr:")
}

// dropArg removes the word that is not a flag or a flag value at index n, counted from 0: the verb is 0.
func dropArg(args []string, valued []string, n int) []string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			if !strings.Contains(a, "=") && contains(valued, a) {
				i++
			}
			continue
		}
		if n == 0 {
			return append(append([]string{}, args[:i]...), args[i+1:]...)
		}
		n--
	}
	return args
}

// npxLocalFlags are the npx flags that run only a command that is already installed.
var npxLocalFlags = []string{"--no-install", "--no", "--offline"}

// parseInstall reads one simple command. ok is true when it is an install command.
func parseInstall(words []string) (install, bool) {
	if len(words) == 0 {
		return install{}, false
	}
	tool := toolName(words[0])
	if len(words) < 2 && tool != "yarn" && tool != "bundle" && tool != "bundler" {
		return install{}, false
	}
	in, args, ok := selectInstaller(tool, words[1:])
	if !ok {
		return install{}, false
	}
	out := install{tool: tool, lockRequired: tool == "npm" && in.manifest, eco: in.eco, runs: in.runner || in.noArgs,
		args: words[1:], verb: firstArg(args, in.valued)}
	if tool == "yarn" && firstArg(words[1:], npmValued) == "workspace" {
		out.target = dynamicWord
	}
	if in.dynamicVerb {
		out.pkgs = []Package{{Ecosystem: in.eco, Name: dynamicName, Problem: problemDynamic}}
		out.dynamicVerb = true
		for _, verb := range []string{"install", "add"} {
			sub, ok := parseInstall(append([]string{words[0]}, replaceWord(args, dynamicWord, verb)...))
			out.namesPackage = out.namesPackage || (ok && len(sub.pkgs) > 0)
		}
		return out, true
	}
	if in.localBin && runsLocalOnly(args, in.valued, in.noVerb) {
		return out, false
	}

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
		case localPath(a), in.eco == EcosystemPyPI && strings.ContainsAny(a, `/\`) && !notRegistry(a):
			out.pkgs = append(out.pkgs, Package{Ecosystem: in.eco, Name: a, Problem: problemLocal})
		default:
			if p := in.parse(a); !contains(in.ignore, p.Name) {
				out.pkgs = append(out.pkgs, p)
			}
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
			if len(name) > 2 && strings.HasPrefix(name, "-w") && contains(in.pkgFlags, "-w") {
				name, value, hasValue = "-w", a[2:], true
			}
			if !hasValue && len(name) > 2 && name[1] != '-' && (contains(in.sources, name[:2]) ||
				in.eco == EcosystemPyPI && (name[:2] == "-r" || name[:2] == "-c") || in.eco == EcosystemConda && name[:2] == "-f" ||
				(in.eco == EcosystemNPM || tool == "poetry") && name[:2] == "-C") {
				name, value, hasValue = name[:2], name[2:], true
			}
			if last := "-" + name[len(name)-1:]; !hasValue && len(name) > 2 && name[1] != '-' && contains(in.valued, last) {
				// A group of short flags whose last flag takes the next word, such as the -G of pdm add -dG test.
				name = last
			}
			takesValue := contains(in.valued, name) ||
				tool == "pnpm" && name == "--frozen-lockfile" && i+1 < len(args) && (args[i+1] == "true" || args[i+1] == "false")
			if !hasValue && takesValue && i+1 < len(args) {
				value, hasValue = args[i+1], true
				i++
			}
			switch {
			case tool == "go" && name == "-C", tool == "npm" && (name == "--prefix" || name == "-C"),
				tool == "pnpm" && (name == "--dir" || name == "-C"),
				(tool == "yarn" || tool == "bun") && name == "--cwd",
				tool == "uv" && (name == "--directory" || name == "--project"),
				tool == "poetry" && (name == "--directory" || name == "--project" || name == "-C"),
				tool == "pdm" && name == "--project":
				if out.target != "" || value == "" {
					out.target = dynamicWord
				} else {
					out.target = value
				}
			case in.eco == EcosystemNPM && contains([]string{"--workspace", "--workspaces", "-w", "--filter", "-F"}, name),
				in.eco == EcosystemPyPI && name == "--with-requirements":
				out.target = dynamicWord
				if name == "--with-requirements" {
					out.fromManifest = true
				}
			case in.eco == EcosystemPyPI && (name == "-r" || name == "--requirement"),
				in.eco == EcosystemConda && (name == "-f" || name == "--file"),
				in.eco == EcosystemBrew && name == "--file":
				out.fromManifest = true
				out.files = append(out.files, value)
			case in.eco == EcosystemPyPI && contains([]string{"-c", "--constraint", "--constraints"}, name):
				out.constrained = true
			case contains(in.pkgFlags, name) && hasValue:
				if name != "-w" && name != "--with" && name != "--with-editable" {
					pkgFlagSeen = true
				}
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
			case strings.HasPrefix(name, "--config.") && strings.Contains(name, "registry"):
				out.otherSource = true
			case name == "--pip-args" && hasValue && pipArgsSource(value):
				out.otherSource = true
			case in.eco == EcosystemGem && (name == "-g" || name == "--file" || name == "--gemfile"),
				in.eco == EcosystemCargo && (name == "--manifest-path" || name == "--config"),
				in.eco == EcosystemGo && name == "-modfile":
				out.target = dynamicWord
				out.fromManifest = true
			}
			if name == "-v" && in.eco == EcosystemGem || name == "--version" || name == "--vers" {
				versionFlag = value
			}
			continue
		}
		if !verbSeen {
			verbSeen = true
			continue
		}
		if in.requirementFiles {
			out.files = append(out.files, a)
			continue
		}
		if in.noArgs || (in.runner && pkgFlagSeen) {
			break
		}
		if in.localBin && in.runner {
			out.localBin = a
		}
		if in.runner && (tool == "uv" || tool == "uvx") {
			if name, version, ok := strings.Cut(a, "@"); ok && version != "" && version[0] >= '0' && version[0] <= '9' && !notRegistry(a) {
				a = name + "==" + version
			}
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
		if in.eco == EcosystemCargo && firstArg(args, cargoValued) == "add" && !strings.HasPrefix(p.Spec, "=") {
			p.Version = ""
		}
		if versionFlag != "" && p.Spec == "" && (in.eco == EcosystemGem || in.eco == EcosystemCargo) {
			p.Spec = versionFlag
			p.Version, _ = exactVersion(in.eco, versionFlag)
		}
	}
	if tool == "go" && firstArg(args, goValued) == "download" && len(out.pkgs) == 0 {
		out.fromManifest = true
	}
	if in.manifest || (len(out.pkgs) == 0 && !in.runner && in.eco != EcosystemGo) {
		out.fromManifest = true
	}
	(&requirements{}).limit(out.pkgs, out.constrained)
	return out, len(out.pkgs) > 0 || out.fromManifest
}

// runsLocalOnly reports whether npx, npm exec or bunx gets --no-install, --no or --offline before the command that it
// runs, so that it runs only a command that is already installed. These flags after the command are arguments of the
// command, as in npx evil --offline. verbSeen is set when args has no verb before the command, as for npx.
func runsLocalOnly(args, valued []string, verbSeen bool) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return false
		case contains(npxLocalFlags, a):
			return true
		case strings.HasPrefix(a, "-"):
			if !strings.Contains(a, "=") && contains(valued, a) {
				i++
			}
		case !verbSeen:
			verbSeen = true
		default:
			return false
		}
	}
	return false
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

// replaceWord returns args with the first word that is word replaced by with.
func replaceWord(args []string, word, with string) []string {
	out := append([]string{}, args...)
	for i, a := range out {
		if a == word {
			out[i] = with
			break
		}
	}
	return out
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

// pythonModuleArgs parses python interpreter flags before -m <module>, returning the module name and trailing arguments.
func pythonModuleArgs(args []string) (string, []string, bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" || !strings.HasPrefix(a, "-") || a == "-" {
			return "", nil, false
		}
		if a == "-m" {
			if i+1 < len(args) {
				return strings.ToLower(args[i+1]), args[i+2:], true
			}
			return "", nil, false
		}
		if strings.HasPrefix(a, "-m") && len(a) > 2 {
			return strings.ToLower(a[2:]), args[i+1:], true
		}
		if a == "-c" || strings.HasPrefix(a, "-c") {
			return "", nil, false
		}
		if a == "-W" || a == "-X" || a == "--check-hash-based-pycs" {
			i++
			continue
		}
		if !strings.HasPrefix(a, "--") && len(a) > 2 && strings.HasSuffix(a, "m") {
			if i+1 < len(args) {
				return strings.ToLower(args[i+1]), args[i+2:], true
			}
			return "", nil, false
		}
	}
	return "", nil, false
}

// rubyScriptArgs parses ruby interpreter flags before -S <script> for gem/bundle/bundler invocations.
func rubyScriptArgs(args []string) (string, []string, bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" || !strings.HasPrefix(a, "-") || a == "-" {
			return "", nil, false
		}
		if a == "-S" {
			if i+1 < len(args) {
				sub := toolName(args[i+1])
				if sub == "gem" || sub == "bundle" || sub == "bundler" {
					return sub, args[i+2:], true
				}
			}
			return "", nil, false
		}
		if a == "-e" || a == "-E" || a == "-I" || a == "-r" || a == "-C" {
			i++
			continue
		}
	}
	return "", nil, false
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
	for _, p := range []string{".", "/", "~/", "file:", "git+", "git:", "github:", "gitlab:", "bitbucket:", "http:", "https:", "link:", "workspace:"} {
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

func parseBrewArg(arg string) Package {
	if notRegistry(arg) || strings.HasSuffix(strings.ToLower(arg), ".rb") {
		return Package{Ecosystem: EcosystemBrew, Name: arg, Problem: problemNotRegistry}
	}
	// Strip official core/cask tap prefixes (e.g. homebrew/core/jq -> jq).
	trimmed := arg
	for _, prefix := range []string{"homebrew/core/", "homebrew/cask/"} {
		if strings.HasPrefix(strings.ToLower(trimmed), prefix) {
			trimmed = trimmed[len(prefix):]
			break
		}
	}
	if strings.Contains(trimmed, "/") {
		return Package{Ecosystem: EcosystemBrew, Name: arg, Problem: problemOtherSource}
	}
	name, spec, _ := strings.Cut(trimmed, "@")
	p := Package{Ecosystem: EcosystemBrew, Name: name, Spec: spec}
	p.Version, _ = exactVersion(EcosystemBrew, spec)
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
