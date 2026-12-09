package permissions

import (
	"bytes"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

var (
	errNotOneCommand = errors.New("a command rule must be one simple command")
	errDynamicRule   = errors.New("a command rule can hold only literal words")
)

// maxInnerScriptDepth bounds how deep sh -c and eval scripts are parsed for deny and ask rules.
const maxInnerScriptDepth = 3

// shellCall is one simple command found in a shell program.
type shellCall struct {
	words  []string // unquoted values; the source text for a word that is not literal
	simple bool     // every word is a plain literal and the call has no assignments
	// cdsBefore is the number of cd, pushd and popd calls of the program that all ran, with success, before this call:
	// the first cdsBefore entries of cdTargets. It is 0 when the call can run in the starting folder.
	cdsBefore int
}

// shellAnalysis is what the engine needs to know about a shell program.
type shellAnalysis struct {
	parsed   bool
	simple   bool           // the whole program is only literal commands joined by &&, || or |
	segments []shellCall    // the commands that must each be allowed
	calls    []shellCall    // every command anywhere, inner sh -c scripts included, for deny and ask rules
	lines    [][]string     // the raw words of each line when the program does not parse
	pathArgs []string       // literal words and redirect targets that may name a path
	ruleArgs []string       // pathArgs without the words that pathWords removes, for Read and Edit deny rules
	patterns []*syntax.Word // words with an unquoted glob, brace or tilde, which the shell expands to paths
	writes   bool           // a redirection can write to a file (see redirectWrites)
	// cdTargets are the folders of each cd, pushd and popd in order. nil is the home folder; unknownDir is a folder that
	// cannot be known.
	cdTargets []*syntax.Word
	// afterCd holds, for a call in a chain of && at the top level, the number of cd, pushd and popd calls before it in
	// the chain.
	afterCd map[*syntax.CallExpr]int
}

func newShellParser() *syntax.Parser {
	return syntax.NewParser(syntax.Variant(syntax.LangBash))
}

// analyzeShell parses a command and collects its calls. A program that does not parse is not simple.
func analyzeShell(command string) shellAnalysis {
	f, err := newShellParser().Parse(strings.NewReader(command), "")
	if err != nil {
		a := shellAnalysis{}
		for _, line := range strings.Split(command, "\n") {
			fields := strings.Fields(line)
			if len(fields) > 0 {
				a.lines = append(a.lines, fields)
			}
			for i, field := range fields {
				w := parseWord(field)
				if w != nil && hasPattern(w) {
					a.patterns = append(a.patterns, w)
				}
				if i > 0 && (fields[i-1] == "cd" || fields[i-1] == "pushd") && w != nil {
					a.cdTargets = append(a.cdTargets, w)
				}
			}
		}
		return a
	}
	a := shellAnalysis{parsed: true, simple: len(f.Stmts) > 0, afterCd: map[*syntax.CallExpr]int{}}
	for _, s := range f.Stmts {
		if !simpleStmt(s) {
			a.simple = false
		}
		cds := 0
		for _, c := range andChain(s) {
			a.afterCd[c] = cds
			if changesDir[path.Base(newShellCall(c).words[0])] {
				cds++
			}
		}
	}
	a.collect(f, 0)
	if a.simple {
		a.segments = a.calls
	}
	return a
}

// collect adds every call in node to a.calls, and parses literal sh -c and eval scripts.
func (a *shellAnalysis) collect(node syntax.Node, depth int) {
	syntax.Walk(node, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.CallExpr:
			if len(n.Args) == 0 {
				return true
			}
			call := newShellCall(n)
			if k, ok := a.afterCd[n]; ok && k == len(a.cdTargets) {
				call.cdsBefore = k
			}
			a.calls = append(a.calls, call)
			a.pathArgs = append(a.pathArgs, call.words...)
			a.ruleArgs = append(a.ruleArgs, pathWords(call.words)...)
			for _, w := range n.Args {
				if hasPattern(w) {
					a.patterns = append(a.patterns, w)
				}
			}
			if !a.addCd(call.words, n.Args) {
				a.simple = false
			}
			if depth < maxInnerScriptDepth {
				for _, script := range innerScripts(call.words) {
					if inner, err := newShellParser().Parse(strings.NewReader(script), ""); err == nil {
						a.collect(inner, depth+1)
					}
				}
			}
		case *syntax.Redirect:
			a.writes = a.writes || redirectWrites(n)
			if n.Word != nil {
				v, _, _ := wordValue(n.Word)
				a.pathArgs = append(a.pathArgs, v)
				a.ruleArgs = append(a.ruleArgs, v)
				if hasPattern(n.Word) {
					a.patterns = append(a.patterns, n.Word)
				}
			}
		}
		return true
	})
}

// redirectWrites reports whether a redirection can write to a file: any redirection other than input from a file,
// a here-document, a here-string, a copy of a file descriptor, such as 2>&1, or output to /dev/null.
func redirectWrites(r *syntax.Redirect) bool {
	if r.Op == syntax.RdrIn || r.Op == syntax.DplIn || r.Op == syntax.Hdoc || r.Op == syntax.DashHdoc ||
		r.Op == syntax.WordHdoc {
		return false
	}
	if r.Word == nil {
		return true
	}
	v, _, simple := wordValue(r.Word)
	if !simple {
		return true
	}
	return v != "/dev/null" && (r.Op != syntax.DplOut || (v != "-" && !isDigits(v)))
}

// readOnlyCommands change no file, whatever their words. The rg options that run another program are denied flags
// (see hasDeniedFlag), so a call with them is never allowed by a wildcard rule.
var readOnlyCommands = map[string]bool{
	"cat": true, "head": true, "tail": true, "wc": true, "ls": true, "pwd": true, "echo": true, "printf": true,
	"true": true, "false": true, "cd": true, "pushd": true, "popd": true, "grep": true, "egrep": true, "fgrep": true,
	"rg": true,
}

// readOnly reports whether a program that parses changes no file: it has no redirection that can write, and each of
// its calls is a read-only command named without a folder (see readOnlyCommands).
func (a shellAnalysis) readOnly() bool {
	if !a.parsed || a.writes {
		return false
	}
	for _, c := range a.calls {
		if !readOnlyCommands[c.words[0]] {
			return false
		}
	}
	return true
}

// andChain returns the calls of a statement that is only calls joined by &&, in order, or nil. Each call in such a
// chain runs only when every call before it ran with success.
func andChain(s *syntax.Stmt) []*syntax.CallExpr {
	if s == nil || s.Negated || s.Background || s.Coprocess || s.Disown {
		return nil
	}
	switch c := s.Cmd.(type) {
	case *syntax.CallExpr:
		if len(c.Args) == 0 {
			return nil
		}
		return []*syntax.CallExpr{c}
	case *syntax.BinaryCmd:
		if c.Op != syntax.AndStmt {
			return nil
		}
		x, y := andChain(c.X), andChain(c.Y)
		if x == nil || y == nil {
			return nil
		}
		return append(x, y...)
	}
	return nil
}

// changesDir are the programs that change the folder of the shell.
var changesDir = map[string]bool{"cd": true, "pushd": true, "popd": true}

// unknownDir is the cd target of a change of folder that cannot be known from the words of the call: popd, pushd
// with no folder or with +N or -N, and cd -. The folders after it cannot be known, but they are all folders that
// the program was in before, because each command runs in a new shell with an empty folder stack.
var unknownDir = &syntax.Word{}

// addCd records the folder of a cd, pushd or popd call, so that each such call adds one target. It returns false for
// a change of folder that cannot be known and that can lead to a folder the program was not in before, such as cd -
// or pushd -n. The cd options -L, -P, -e and -@ and the end of options -- do not change the folder. After --, a word
// such as -1 or +1 names a folder, not a place in the folder stack, but - is still the previous folder.
func (a *shellAnalysis) addCd(words []string, args []*syntax.Word) bool {
	name := path.Base(words[0])
	if !changesDir[name] {
		return true
	}
	if name == "popd" {
		a.cdTargets = append(a.cdTargets, unknownDir)
		return true
	}
	i, endOfOptions := 1, false
	for i < len(words) {
		if words[i] == "--" {
			i, endOfOptions = i+1, true
			break
		}
		if name != "cd" || !cdOption(words[i]) {
			break
		}
		i++
	}
	switch {
	case i == len(words) && name == "cd":
		a.cdTargets = append(a.cdTargets, nil)
		return true
	case i == len(words):
		a.cdTargets = append(a.cdTargets, unknownDir)
		return true
	case i == len(words)-1 && endOfOptions && words[i] != "-",
		i == len(words)-1 && !strings.HasPrefix(words[i], "-") && !strings.HasPrefix(words[i], "+"):
		a.cdTargets = append(a.cdTargets, args[i])
		return true
	case i == len(words)-1 && name == "pushd" && strings.ContainsAny(words[i][:1], "+-") && isDigits(words[i][1:]):
		a.cdTargets = append(a.cdTargets, unknownDir)
		return true
	default:
		a.cdTargets = append(a.cdTargets, unknownDir)
		return false
	}
}

// cdOption reports whether w is a group of the cd options that only change how links in the path are read.
func cdOption(w string) bool {
	return len(w) > 1 && strings.HasPrefix(w, "-") && strings.Trim(w[1:], "LPe@") == ""
}

// hasPattern reports whether a word has a part that the shell can expand to other text: an unquoted glob, brace or
// tilde, or a parameter, also inside double quotes.
func hasPattern(w *syntax.Word) bool {
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			if strings.ContainsAny(p.Value, "*?[{~") {
				return true
			}
		case *syntax.ParamExp:
			return true
		case *syntax.DblQuoted:
			for _, inner := range p.Parts {
				if _, ok := inner.(*syntax.ParamExp); ok {
					return true
				}
			}
		}
	}
	return false
}

// parseWord parses text as one shell word. It returns nil when the text is not one word.
func parseWord(text string) *syntax.Word {
	f, err := newShellParser().Parse(strings.NewReader(text), "")
	if err != nil || len(f.Stmts) != 1 {
		return nil
	}
	call, ok := f.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) != 1 {
		return nil
	}
	return call.Args[0]
}

func newShellCall(c *syntax.CallExpr) shellCall {
	call := shellCall{simple: len(c.Assigns) == 0}
	for _, w := range c.Args {
		v, _, simple := wordValue(w)
		call.words = append(call.words, v)
		if !simple {
			call.simple = false
		}
	}
	return call
}

// subcommandPrograms take the name of a subcommand as their first word that is not an option.
var subcommandPrograms = map[string]bool{
	"git": true, "go": true, "npm": true, "pnpm": true, "yarn": true, "bun": true, "deno": true, "cargo": true,
	"docker": true, "podman": true, "kubectl": true, "helm": true, "terraform": true, "gh": true, "dotnet": true,
	"uv": true, "poetry": true, "pip": true, "pip3": true, "brew": true, "nullify": true,
}

// targetPrograms take the names of targets or tasks, not paths, as their bare words.
var targetPrograms = map[string]bool{
	"make": true, "gmake": true, "mvn": true, "gradle": true, "gradlew": true, "just": true, "rake": true,
	"ninja": true, "task": true,
}

// pathWords returns the words of a call that can name a path for Read and Edit deny rules. A program name counts
// only with a slash, because the shell finds other names in PATH. The subcommand of a program such as go or git,
// and the bare target names of a build program such as make, do not count. A bare word has no slash, no "=" and
// does not start with "-", "." or "~". A word after an option word with no "=" always counts, because it can be the
// value of the option, such as the folder of make -C.
func pathWords(words []string) []string {
	name := path.Base(words[0])
	var out []string
	if strings.ContainsAny(words[0], `/\`) {
		out = append(out, words[0])
	}
	subcommand := subcommandPrograms[name]
	afterOption := false
	for _, w := range words[1:] {
		option := strings.HasPrefix(w, "-")
		bare := w != "" && !option && !strings.ContainsAny(w, `/\=`) && !strings.HasPrefix(w, ".") &&
			!strings.HasPrefix(w, "~")
		valueOK := bare && !afterOption
		afterOption = option && !strings.Contains(w, "=")
		switch {
		case valueOK && subcommand:
			subcommand = false
			continue
		case valueOK && targetPrograms[name]:
			continue
		}
		out = append(out, w)
	}
	return out
}

// innerScripts returns the literal scripts that a call runs through a shell -c option or eval.
func innerScripts(words []string) []string {
	name := path.Base(words[0])
	if name == "eval" {
		return []string{strings.Join(words[1:], " ")}
	}
	if !shellNames[name] {
		return nil
	}
	for i := 1; i < len(words)-1; i++ {
		w := words[i]
		if strings.HasPrefix(w, "-") && !strings.HasPrefix(w, "--") && strings.Contains(w, "c") {
			return []string{words[i+1]}
		}
	}
	return nil
}

var shellNames = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "fish": true, "pwsh": true,
	"powershell": true, "cmd": true,
}

// simpleStmt reports whether a statement is only literal calls joined by &&, || or |, with no background jobs and
// only harmless redirects.
func simpleStmt(s *syntax.Stmt) bool {
	if s == nil || s.Background || s.Coprocess || s.Disown {
		return false
	}
	for _, r := range s.Redirs {
		if !harmlessRedirect(r) {
			return false
		}
	}
	switch c := s.Cmd.(type) {
	case *syntax.CallExpr:
		return len(c.Assigns) == 0 && len(c.Args) > 0 && newShellCall(c).simple
	case *syntax.BinaryCmd:
		if c.Op != syntax.AndStmt && c.Op != syntax.OrStmt && c.Op != syntax.Pipe {
			return false
		}
		return simpleStmt(c.X) && simpleStmt(c.Y)
	default:
		return false
	}
}

// harmlessRedirect allows output to /dev/null and file descriptor duplicates such as 2>&1.
func harmlessRedirect(r *syntax.Redirect) bool {
	if r.N != nil && !isDigits(r.N.Value) {
		return false
	}
	if r.Word == nil || r.Hdoc != nil {
		return false
	}
	target, _, simple := wordValue(r.Word)
	if !simple {
		return false
	}
	switch r.Op {
	case syntax.RdrOut, syntax.AppOut:
		return target == "/dev/null"
	case syntax.DplOut, syntax.DplIn:
		return isDigits(target) || target == "-"
	default:
		return false
	}
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// wordValue returns the unquoted value of a word. literal is false when the word holds an expansion; then the
// value is the source text. simple is true only for a literal word with no unquoted tilde, brace, glob or escape.
func wordValue(w *syntax.Word) (value string, literal, simple bool) {
	var b strings.Builder
	literal, simple = true, true
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			if strings.ContainsAny(p.Value, "~{}*?[\\$") {
				simple = false
			}
			b.WriteString(unescapeLit(p.Value))
		case *syntax.SglQuoted:
			if p.Dollar {
				literal, simple = false, false
			}
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			if p.Dollar {
				literal, simple = false, false
			}
			for _, inner := range p.Parts {
				lit, ok := inner.(*syntax.Lit)
				if !ok {
					literal, simple = false, false
					continue
				}
				if strings.Contains(lit.Value, `\`) {
					simple = false
				}
				b.WriteString(lit.Value)
			}
		default:
			literal, simple = false, false
		}
	}
	if !literal {
		return printNode(w), false, false
	}
	return b.String(), true, simple
}

// unescapeLit removes the backslashes of an unquoted literal.
func unescapeLit(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	escaped := false
	for _, r := range s {
		if r == '\\' && !escaped {
			escaped = true
			continue
		}
		escaped = false
		b.WriteRune(r)
	}
	return b.String()
}

func printNode(n syntax.Node) string {
	var buf bytes.Buffer
	if err := syntax.NewPrinter().Print(&buf, n); err != nil {
		return ""
	}
	return buf.String()
}

// opaqueCommands run other commands or scripts, so no allow rule can vouch for them.
var opaqueCommands = map[string]bool{
	"eval": true, "exec": true, "source": true, ".": true,
	"sudo": true, "doas": true, "su": true,
	"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "fish": true, "pwsh": true,
	"powershell": true, "cmd": true,
	"xargs": true, "watch": true, "setsid": true, "nohup": true, "time": true, "timeout": true, "nice": true,
	"stdbuf": true, "command": true, "builtin": true, "ionice": true, "flock": true, "parallel": true,
}

// findActions are find options that run commands, delete files or write files.
var findActions = []string{"-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fls", "-files0-from"}

// isOpaque reports whether a call runs another program in a way that a rule cannot see.
func isOpaque(words []string) bool {
	name := path.Base(words[0])
	if opaqueCommands[name] {
		return true
	}
	switch name {
	case "env":
		return len(words) > 1
	case "find":
		for _, w := range words[1:] {
			for _, a := range findActions {
				if strings.HasPrefix(w, a) {
					return true
				}
			}
		}
	}
	return false
}

// hasDeniedFlag reports whether a call uses an option that runs other programs, reads other config, writes files
// where a rule cannot see it, or follows symbolic links to files that a rule cannot see.
func hasDeniedFlag(words []string) bool {
	name := path.Base(words[0])
	for i, w := range words[1:] {
		if deniedFlag(name, w, i == 0) {
			return true
		}
	}
	return false
}

func deniedFlag(name, w string, first bool) bool {
	long := strings.HasPrefix(w, "--")
	short := strings.HasPrefix(w, "-") && !long
	switch name {
	case "git":
		if short && (strings.HasPrefix(w, "-c") || strings.HasPrefix(w, "-C") || strings.HasPrefix(w, "-O")) {
			return true
		}
		return hasAnyPrefix(w, "--git-dir", "--work-tree", "--exec-path", "--config-env", "--open-files-in-pager",
			"--output") || abbreviates(w, "--git-dir", "--work-tree", "--exec-path", "--config-env",
			"--open-files-in-pager", "--output", "--ext-diff", "--textconv", "--no-index")
	case "go":
		flag, _, _ := strings.Cut(strings.TrimLeft(w, "-"), "=")
		return (short || long) && flagIs(flag, "exec", "toolexec", "vettool", "modfile", "overlay")
	case "rg":
		return strings.HasPrefix(w, "--pre") || abbreviates(w, "--pre", "--follow") || (short && strings.Contains(w, "L"))
	case "grep", "egrep", "fgrep":
		return abbreviates(w, "--dereference-recursive") || (short && strings.Contains(w, "R"))
	case "find":
		return flagIs(w, "-L", "-H", "-follow")
	case "ls", "cp", "du":
		letters := "LH"
		if name == "du" {
			letters = "LHD"
		}
		return strings.HasPrefix(w, "--dereference") || abbreviates(w, "--dereference", "--dereference-args",
			"--dereference-command-line", "--dereference-command-line-symlink-to-dir") ||
			(short && strings.ContainsAny(w, letters))
	case "rsync":
		return abbreviates(w, "--copy-links", "--copy-dirlinks", "--copy-unsafe-links") ||
			(short && strings.ContainsAny(w, "Lk"))
	case "tar":
		if short && strings.ContainsAny(w, "IFh") {
			return true
		}
		if first && !strings.HasPrefix(w, "-") && strings.ContainsAny(w, "IFh") {
			return true
		}
		return hasAnyPrefix(w, "--to-command", "--checkpoint-action", "--use-compress-program", "--info-script",
			"--new-volume-script") || abbreviates(w, "--dereference", "--to-command", "--checkpoint-action",
			"--use-compress-program", "--info-script", "--new-volume-script")
	case "sort":
		return strings.HasPrefix(w, "--compress-program") || abbreviates(w, "--compress-program")
	case "fd", "fdfind":
		return flagIs(w, "-x", "-X") || strings.HasPrefix(w, "--exec") || abbreviates(w, "--exec", "--exec-batch")
	}
	return false
}

func hasAnyPrefix(w string, prefixes ...string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(w, p) {
			return true
		}
	}
	return false
}

// abbreviates reports whether w is a long option that is one of names or the start of one, alone or with an
// =value. GNU programs accept any start of a long option that names only one option.
func abbreviates(w string, names ...string) bool {
	flag, _, _ := strings.Cut(w, "=")
	if len(flag) < 3 || !strings.HasPrefix(flag, "--") {
		return false
	}
	for _, n := range names {
		if strings.HasPrefix(n, flag) {
			return true
		}
	}
	return false
}

// walkingCommands read folders recursively without a recursive option.
var walkingCommands = map[string]bool{
	"rg": true, "find": true, "fd": true, "fdfind": true, "tar": true, "bsdtar": true, "du": true, "tree": true,
	"ag": true, "ack": true, "7z": true, "7za": true, "7zr": true, "cpio": true, "pax": true, "afio": true,
}

// namesOnlyCommands read only the names and the metadata of the files in the folders that they walk, not their
// contents.
var namesOnlyCommands = map[string]bool{"find": true, "fd": true, "fdfind": true, "du": true, "tree": true, "ls": true}

// recursiveChangeCommands change or delete the files in the folders that they walk.
var recursiveChangeCommands = map[string]bool{
	"rm": true, "chmod": true, "chown": true, "chgrp": true, "chattr": true, "setfacl": true, "shred": true,
}

// walkedRuleTool returns the tool of the deny rules that apply to the files below a folder that a call reads
// recursively: Edit for a program that changes those files and Read for a program that can read their contents. ok
// is false for a program that reads only their names.
func walkedRuleTool(words []string) (ToolKind, bool) {
	name := path.Base(words[0])
	switch {
	case recursiveChangeCommands[name]:
		return ToolEdit, true
	case namesOnlyCommands[name]:
		return ToolRead, false
	}
	return ToolRead, true
}

// linkSafeCommands never follow a symbolic link to a folder when they read folders.
var linkSafeCommands = map[string]bool{"git": true, "go": true}

// folderlessCommands never read a local folder, so options such as curl -L (follow redirects) and -H (a header) do
// not make them walk folders. The files that they read are checked from their words (see pathCandidates).
var folderlessCommands = map[string]bool{"curl": true}

// mayWalkFolders reports whether a call can read folders recursively, and so follow a symbolic link in them: a
// program that walks folders by default, a short option group with r, R, L or H, or a long option that starts a
// recursive or link-following option name.
func mayWalkFolders(words []string) bool {
	name := path.Base(words[0])
	if walkingCommands[name] {
		return true
	}
	if linkSafeCommands[name] || folderlessCommands[name] {
		return false
	}
	for _, w := range words[1:] {
		switch {
		case w == "--":
			return false
		case strings.HasPrefix(w, "--"):
			if abbreviates(w, "--recursive", "--recurse", "--recurse-paths", "--recurse-patterns",
				"--dereference", "--dereference-recursive", "--follow", "--copy-links", "--copy-dirlinks") {
				return true
			}
		case strings.HasPrefix(w, "-") && strings.ContainsAny(w[1:], "rRLH"):
			return true
		}
	}
	return false
}

// readsFileNames reports whether a call reads the names of the files to open from its input or from a list file,
// and so can open a symbolic link that no word of the command names: zip -@, tar -T, file -f, a checksum program
// with -c, or an option such as --files-from, --files0-from or --names-stdin.
func readsFileNames(words []string) bool {
	name := path.Base(words[0])
	for i, w := range words[1:] {
		long := strings.HasPrefix(w, "--")
		short := strings.HasPrefix(w, "-") && !long
		switch {
		case long && abbreviates(w, "--files-from", "--files0-from", "--names-stdin"):
			return true
		case long && strings.HasSuffix(name, "sum") && abbreviates(w, "--check"):
			return true
		case short && name == "zip" && strings.Contains(w, "@"):
			return true
		case short && name == "file" && strings.Contains(w, "f"):
			return true
		case short && strings.HasSuffix(name, "sum") && strings.Contains(w, "c"):
			return true
		case (name == "tar" || name == "bsdtar") && (short || (i == 0 && !long)) && strings.Contains(w, "T"):
			return true
		}
	}
	return false
}

// flagIs reports whether w is one of names, alone or with an =value.
func flagIs(w string, names ...string) bool {
	flag, _, _ := strings.Cut(w, "=")
	for _, n := range names {
		if flag == n {
			return true
		}
	}
	return false
}

// bashPattern is a compiled Bash rule specifier.
type bashPattern struct {
	words []patternWord
	re    *regexp.Regexp // the whole pattern as one string, for deny and ask rules
}

// patternWord is one word of a pattern. A lone unquoted * matches any number of words; another word matches one
// word, with each unquoted * matching any run of characters inside it.
type patternWord struct {
	rest   bool
	pieces []string // literal text between stars; one piece means no star
}

func compileBashPattern(spec string) (bashPattern, error) {
	f, err := newShellParser().Parse(strings.NewReader(spec), "")
	if err != nil {
		return bashPattern{}, err
	}
	if len(f.Stmts) != 1 {
		return bashPattern{}, errNotOneCommand
	}
	s := f.Stmts[0]
	call, ok := s.Cmd.(*syntax.CallExpr)
	if !ok || s.Background || s.Negated || len(s.Redirs) > 0 || len(call.Assigns) > 0 || len(call.Args) == 0 {
		return bashPattern{}, errNotOneCommand
	}

	var p bashPattern
	var re strings.Builder
	re.WriteString("^")
	for i, w := range call.Args {
		pw, err := newPatternWord(w)
		if err != nil {
			return bashPattern{}, err
		}
		p.words = append(p.words, pw)
		switch {
		case pw.rest && i == 0:
			re.WriteString(".*")
		case pw.rest:
			re.WriteString("(?: .*)?")
		default:
			if i > 0 {
				re.WriteString(" ")
			}
			quoted := make([]string, len(pw.pieces))
			for j, piece := range pw.pieces {
				quoted[j] = regexp.QuoteMeta(piece)
			}
			re.WriteString(strings.Join(quoted, ".*"))
		}
	}
	re.WriteString("$")
	p.re, err = regexp.Compile(re.String())
	if err != nil {
		return bashPattern{}, err
	}
	return p, nil
}

func newPatternWord(w *syntax.Word) (patternWord, error) {
	pieces := []string{""}
	appendText := func(s string) { pieces[len(pieces)-1] += s }
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			escaped := false
			for _, r := range p.Value {
				switch {
				case escaped:
					appendText(string(r))
					escaped = false
				case r == '\\':
					escaped = true
				case r == '*':
					pieces = append(pieces, "")
				default:
					appendText(string(r))
				}
			}
		case *syntax.SglQuoted:
			if p.Dollar {
				return patternWord{}, errDynamicRule
			}
			appendText(p.Value)
		case *syntax.DblQuoted:
			for _, inner := range p.Parts {
				lit, ok := inner.(*syntax.Lit)
				if !ok || p.Dollar {
					return patternWord{}, errDynamicRule
				}
				appendText(lit.Value)
			}
		default:
			return patternWord{}, fmt.Errorf("%w: %q", errDynamicRule, printNode(w))
		}
	}
	if len(pieces) == 2 && pieces[0] == "" && pieces[1] == "" {
		return patternWord{rest: true}, nil
	}
	return patternWord{pieces: pieces}, nil
}

// exact reports whether the pattern has no star, so that it matches only one command.
func (p bashPattern) exact() bool {
	for _, w := range p.words {
		if w.rest || len(w.pieces) > 1 {
			return false
		}
	}
	return len(p.words) > 0
}

// matchString matches the pattern against a call written as one string, as deny and ask rules do.
func (p bashPattern) matchString(s string) bool {
	return p.re.MatchString(s)
}

// matchWords matches the pattern word by word, as allow rules do. It returns the indexes of the words that a star
// matched.
func (p bashPattern) matchWords(words []string) ([]int, bool) {
	return matchFrom(p.words, words, 0, nil)
}

func matchFrom(pattern []patternWord, words []string, offset int, wild []int) ([]int, bool) {
	if len(pattern) == 0 {
		return wild, len(words) == 0
	}
	pw := pattern[0]
	if pw.rest {
		for k := 0; k <= len(words); k++ {
			w := append(append([]int(nil), wild...), indexRange(offset, k)...)
			if got, ok := matchFrom(pattern[1:], words[k:], offset+k, w); ok {
				return got, true
			}
		}
		return nil, false
	}
	if len(words) == 0 || !pw.matchWord(words[0]) {
		return nil, false
	}
	if len(pw.pieces) > 1 {
		wild = append(append([]int(nil), wild...), offset)
	}
	return matchFrom(pattern[1:], words[1:], offset+1, wild)
}

func indexRange(offset, n int) []int {
	out := make([]int, n)
	for i := range out {
		out[i] = offset + i
	}
	return out
}

func (pw patternWord) matchWord(w string) bool {
	if len(pw.pieces) == 1 {
		return w == pw.pieces[0]
	}
	first, last := pw.pieces[0], pw.pieces[len(pw.pieces)-1]
	if !strings.HasPrefix(w, first) || len(w) < len(first)+len(last) || !strings.HasSuffix(w, last) {
		return false
	}
	middle := w[len(first) : len(w)-len(last)]
	for _, piece := range pw.pieces[1 : len(pw.pieces)-1] {
		i := strings.Index(middle, piece)
		if i < 0 {
			return false
		}
		middle = middle[i+len(piece):]
	}
	return true
}

// wrapperCommands run the command that follows them. Deny and ask rules also match the command without them.
var wrapperCommands = map[string]bool{
	"timeout": true, "time": true, "nice": true, "nohup": true, "stdbuf": true, "command": true, "builtin": true,
	"env": true, "sudo": true, "doas": true, "exec": true, "xargs": true, "setsid": true, "ionice": true,
	"noglob": true, "watch": true,
}

// denyForms returns the strings that deny and ask rules match for a call: the call as written, with the program
// name as a base name, with each leading wrapper removed, and, for a program that takes a subcommand, with the
// options before the subcommand removed, so that git -P push matches git push *.
func denyForms(words []string) []string {
	var forms []string
	for len(words) > 0 {
		forms = append(forms, strings.Join(words, " "))
		name := path.Base(words[0])
		if name != words[0] {
			forms = append(forms, strings.Join(append([]string{name}, words[1:]...), " "))
		}
		if subcommandPrograms[name] {
			for _, rest := range afterLeadingOptions(words) {
				forms = append(forms, strings.Join(append([]string{name}, rest...), " "))
			}
		}
		if !wrapperCommands[name] {
			break
		}
		words = words[1:]
		for len(words) > 0 && (strings.HasPrefix(words[0], "-") || strings.Contains(words[0], "=") ||
			(name == "timeout" || name == "nice") && isDurationOrNumber(words[0])) {
			words = words[1:]
		}
	}
	return forms
}

// afterLeadingOptions returns the words of a call from each word that can be its subcommand when options come
// before it. An option word with no "=" can take the next word as its value, as in git -C dir push, so both that
// word and the word after it can be the subcommand.
func afterLeadingOptions(words []string) [][]string {
	var out [][]string
	afterOption := false
	for i := 1; i < len(words); i++ {
		w := words[i]
		if strings.HasPrefix(w, "-") && w != "-" && w != "--" {
			afterOption = !strings.Contains(w, "=")
			continue
		}
		if w == "--" {
			afterOption = false
			continue
		}
		if i > 1 {
			out = append(out, words[i:])
		}
		if !afterOption {
			break
		}
		afterOption = false
	}
	return out
}

func isDurationOrNumber(s string) bool {
	s = strings.TrimRight(s, "smhd")
	return isDigits(strings.Replace(s, ".", "", 1))
}

// quoteWord writes a word so that a rule parses back to the same word, with no wildcard.
func quoteWord(w string) string {
	if w != "" && !strings.ContainsAny(w, ";\"'()$|&><`\\ \t\r\n#{}~*?[]") {
		return w
	}
	q, err := syntax.Quote(w, syntax.LangBash)
	if err != nil {
		return "'" + strings.ReplaceAll(w, "'", `'\''`) + "'"
	}
	return q
}

// exactSpec returns a rule specifier that matches exactly the given words.
func exactSpec(words []string) string {
	quoted := make([]string, len(words))
	for i, w := range words {
		quoted[i] = quoteWord(w)
	}
	return strings.Join(quoted, " ")
}

// curatedWildcard returns the wildcard rule offered for a call, if there is one, and whether that rule lets
// commands run code from the folder.
func curatedWildcard(words []string) (string, bool, bool) {
	if len(words) < 2 {
		return "", false, false
	}
	switch words[0] {
	case "git":
		switch words[1] {
		case "status", "diff", "log", "show", "branch", "blame", "rev-parse", "ls-files":
			return "git " + words[1] + " *", false, true
		}
	case "go":
		switch words[1] {
		case "test", "build", "vet":
			return "go " + words[1] + " *", true, true
		}
	case "npm", "pnpm", "yarn":
		if words[1] == "test" {
			return words[0] + " test *", true, true
		}
	}
	return "", false, false
}

// gitWildcards are the curated git rules. They match only calls that change nothing (see gitReadOnly) and that name
// paths only in plain words (see gitPlainWords). They do not stop a call that names no path, such as git log --all
// -p, from showing the history of any tracked file, sensitive files and files that deny rules name included. They
// stay active after an edit was accepted automatically when no file that such an edit writes can make them run code.
// git status can run the post-index-change hook when it writes the index. Hooks run only from the hooks folder in
// .git, which is protected at every depth, or from a core.hooksPath folder, which is protected too (see
// readGitConfigs), so an edit cannot write a hook. The other code that these subcommands can run (fsmonitor, filter,
// diff and textconv drivers, signature programs for log --show-signature, and the programs that a fetch runs for
// the objects that a partial clone fetches) comes only from git config. Pagers never run, because the shell sets GIT_PAGER=cat and
// gives git no terminal. The config of the repository is in .git, which is protected at every depth. A root
// .gitconfig and every file that a git config file includes (include.path, includeIf.<condition>.path), as named
// and with links resolved, are protected too, so an edit cannot add config through an include. A program that the
// config names can still load a file that an edit wrote, such as python3 -m nbstripout, so the rules are suspended
// as others are when the config names one (see gitKeyRunsCode). A .gitattributes file, also protected, can only name
// drivers that config defines. A bare repository that an edit plants in the folder is refused, because the shell
// sets safe.bareRepository=explicit. A program file that an edit writes in a PATH folder inside the project can
// stand in for git, so then the rules are suspended as others are (see pathReachesProject).
var gitWildcards = map[string]bool{
	"git status *": true, "git diff *": true, "git log *": true, "git show *": true, "git branch *": true,
	"git blame *": true, "git rev-parse *": true, "git ls-files *": true,
}

// gitBranchListOptions are the long git branch options that only list branches. The value is true for an option
// that makes the other words patterns of branch names, not the name of a new branch.
var gitBranchListOptions = map[string]bool{
	"--list": true, "--verbose": true, "--contains": true, "--no-contains": true, "--merged": true,
	"--no-merged": true, "--points-at": true,
	"--all": false, "--remotes": false, "--quiet": false, "--ignore-case": false, "--show-current": false,
	"--sort": false, "--format": false, "--column": false, "--no-column": false, "--color": false,
	"--no-color": false, "--abbrev": false, "--no-abbrev": false, "--omit-empty": false,
}

// gitBranchListLetters are the short git branch options that only list branches. l and v make the other words
// patterns.
const gitBranchListLetters = "alrvqi"

// gitBranchValueOptions take the next word as their value when no value is attached.
var gitBranchValueOptions = map[string]bool{
	"--contains": true, "--no-contains": true, "--merged": true, "--no-merged": true, "--points-at": true,
	"--sort": true, "--format": true,
}

// gitPlainWords reports whether every word of a git call that is not an option names a path, if it does, in a form
// that the path checks read: no ":" as in a revision path (HEAD:a.txt, :0:a.txt) or pathspec magic (:(icase)a), and
// no glob characters, which git expands itself. The words of git branch are branch names, not paths.
func gitPlainWords(words []string) bool {
	if len(words) < 2 || words[1] == "branch" {
		return true
	}
	for _, w := range words[2:] {
		if !strings.HasPrefix(w, "-") && strings.ContainsAny(w, ":*?[]{") {
			return false
		}
	}
	return true
}

// gitReadOnly reports whether a call of a curated git subcommand changes nothing. Only git branch can change
// something: it deletes, moves, copies or creates branches, sets their upstream, and opens an editor for
// --edit-description. A git branch call is read-only when every option only lists, and other words are patterns
// after a listing option. An option that is not known asks.
func gitReadOnly(words []string) bool {
	if len(words) < 2 || words[1] != "branch" {
		return true
	}
	listing, patterns := false, false
	for i := 2; i < len(words); i++ {
		w := words[i]
		if !strings.HasPrefix(w, "-") || w == "-" {
			patterns = true
			continue
		}
		if w == "--" {
			patterns = patterns || i < len(words)-1
			break
		}
		if !strings.HasPrefix(w, "--") {
			if strings.Trim(w[1:], gitBranchListLetters) != "" {
				return false
			}
			listing = listing || strings.ContainsAny(w, "lv")
			continue
		}
		name, _, attached := strings.Cut(w, "=")
		makesPatterns, ok := gitBranchListOptions[name]
		if !ok {
			return false
		}
		listing = listing || makesPatterns
		if gitBranchValueOptions[name] && !attached {
			i++
		}
	}
	return listing || !patterns
}
