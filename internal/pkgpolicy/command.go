package pkgpolicy

import (
	"path"
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// dynamicWord stands for a shell word whose value is known only when the shell runs, such as $PKG.
const dynamicWord = "\x00"

// maxScriptDepth bounds how deep sh -c scripts are read.
const maxScriptDepth = 3

const (
	problemDynamic     = "its name is made when the command runs"
	problemNotRegistry = "it does not come from the public registry (a git host, URL or archive)"
	problemUnparsed    = "the command could not be read"
)

// ParseCommand returns the packages that a shell command installs by name. ok is false when the command installs no
// named package, for example npm ci or pip install -r requirements.txt, whose packages come from a manifest. A
// package that cannot be checked has its Problem set.
func ParseCommand(command string) (pkgs []Package, ok bool) {
	pkgs, installs := parseScript(command, 0)
	return pkgs, installs
}

func parseScript(script string, depth int) ([]Package, bool) {
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(script), "")
	if err != nil {
		if looksLikeInstall(script) {
			return []Package{{Name: strings.TrimSpace(script), Problem: problemUnparsed}}, true
		}
		return nil, false
	}
	var pkgs []Package
	installs := false
	syntax.Walk(f, func(node syntax.Node) bool {
		call, ok := node.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		words := make([]string, len(call.Args))
		for i, w := range call.Args {
			words[i] = wordValue(w)
		}
		if inner, ok := innerScript(words); ok && depth < maxScriptDepth {
			p, in := parseScript(inner, depth+1)
			pkgs = append(pkgs, p...)
			installs = installs || in
			return true
		}
		if p, in := parseInstall(words); in {
			pkgs = append(pkgs, p...)
			installs = true
		}
		return true
	})
	return pkgs, installs
}

// wordValue returns the value of a word made of literal and quoted parts, or dynamicWord.
func wordValue(w *syntax.Word) string {
	var b strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			b.WriteString(p.Value)
		case *syntax.SglQuoted:
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			for _, inner := range p.Parts {
				lit, ok := inner.(*syntax.Lit)
				if !ok {
					return dynamicWord
				}
				b.WriteString(lit.Value)
			}
		default:
			return dynamicWord
		}
	}
	return b.String()
}

// innerScript returns the script of sh -c, bash -c or zsh -c.
func innerScript(words []string) (string, bool) {
	words = stripWrappers(words)
	if len(words) < 3 {
		return "", false
	}
	switch path.Base(words[0]) {
	case "sh", "bash", "zsh", "dash":
	default:
		return "", false
	}
	for i := 1; i+1 < len(words); i++ {
		if words[i] == "-c" || (strings.HasPrefix(words[i], "-") && strings.HasSuffix(words[i], "c") && !strings.HasPrefix(words[i], "--")) {
			return words[i+1], words[i+1] != dynamicWord
		}
	}
	return "", false
}

// stripWrappers removes commands that run the next word as a command: sudo, env, command, time, nice, exec and
// corepack.
func stripWrappers(words []string) []string {
	for len(words) > 0 {
		switch path.Base(words[0]) {
		case "sudo":
			words = skipFlags(words[1:], map[string]bool{"-u": true, "-g": true, "-C": true, "-h": true, "-p": true, "-U": true})
		case "env":
			words = words[1:]
			for len(words) > 0 && (strings.Contains(words[0], "=") || strings.HasPrefix(words[0], "-")) {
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

// installer describes one install command: the ecosystem, the flags that take a value, and how to read a package
// argument.
type installer struct {
	eco    Ecosystem
	valued []string
	parse  func(arg string) Package
}

var (
	npmValued    = []string{"--registry", "--prefix", "-w", "--workspace", "--tag", "--cache", "--userconfig", "--globalconfig", "--omit", "--include", "--install-strategy", "--filter", "-F", "--dir", "-C", "--store-dir", "--cwd", "--save-prefix"}
	pipValued    = []string{"-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-i", "--index-url", "--extra-index-url", "-t", "--target", "--prefix", "--root", "-f", "--find-links", "--trusted-host", "--platform", "--python-version", "--implementation", "--abi", "--src", "--upgrade-strategy", "--progress-bar", "--log", "--cache-dir", "--report", "-C", "--config-settings", "--group", "--optional", "--extra", "--index", "--default-index", "--package", "--directory", "--project", "-p", "--python", "-G", "--source", "-E", "--extras", "--only-binary", "--no-binary", "--retries", "--timeout", "--proxy", "--cert", "--client-cert", "--exists-action", "--keyring-provider", "--categories", "--dev-group"}
	condaValued  = []string{"-c", "--channel", "-n", "--name", "-p", "--prefix", "--file", "--repodata-fn", "--solver"}
	cargoValued  = []string{"--vers", "--version", "--git", "--branch", "--tag", "--rev", "--path", "--registry", "-p", "--package", "-F", "--features", "--rename", "--target", "--root", "--index", "-j", "--jobs", "--profile", "--manifest-path"}
	gemValued    = []string{"-v", "--version", "-i", "--install-dir", "-n", "--bindir", "--source", "-s", "--platform", "--group", "--git", "--branch", "--path", "-g"}
	installVerbs = map[string]bool{"install": true, "i": true, "in": true, "ins": true, "inst": true, "insta": true, "instal": true,
		"isnt": true, "isnta": true, "isntal": true, "isntall": true, "add": true}
)

var (
	installWord = regexp.MustCompile(`\b(install|add|get|i)\b`)
	installTool = regexp.MustCompile(`\b(npm|pnpm|yarn|bun|pip3?|uv|poetry|pipenv|conda|mamba|micromamba|go|cargo|gem|bundle)\b`)
	pipTool     = regexp.MustCompile(`^pip(3(\.\d+)?)?$`)
	pythonTool  = regexp.MustCompile(`^(python(3(\.\d+)?)?|py)$`)
)

func looksLikeInstall(script string) bool {
	return installWord.MatchString(script) && installTool.MatchString(script)
}

// parseInstall reads one simple command. installs is true when it is an install command.
func parseInstall(words []string) (pkgs []Package, installs bool) {
	words = stripWrappers(words)
	if len(words) < 2 {
		return nil, false
	}
	tool := path.Base(words[0])
	args := words[1:]

	var in installer
	switch {
	case tool == "npm" && installVerbs[firstArg(args, npmValued)]:
		in = installer{eco: EcosystemNPM, valued: npmValued, parse: parseNPMArg}
	case tool == "pnpm" && (firstArg(args, npmValued) == "add" || firstArg(args, npmValued) == "install" || firstArg(args, npmValued) == "i"):
		in = installer{eco: EcosystemNPM, valued: npmValued, parse: parseNPMArg}
	case (tool == "yarn" || tool == "bun") && (firstArg(args, npmValued) == "add" || firstArg(args, npmValued) == "global"):
		args = dropWord(args, "global")
		in = installer{eco: EcosystemNPM, valued: npmValued, parse: parseNPMArg}
	case tool == "bun" && (firstArg(args, npmValued) == "install" || firstArg(args, npmValued) == "i"):
		in = installer{eco: EcosystemNPM, valued: npmValued, parse: parseNPMArg}
	case isPip(tool) && firstArg(args, pipValued) == "install":
		in = installer{eco: EcosystemPyPI, valued: pipValued, parse: parsePEP508Arg}
	case isPython(tool) && len(args) >= 3 && args[0] == "-m" && isPip(args[1]) && args[2] == "install":
		args = args[2:]
		in = installer{eco: EcosystemPyPI, valued: pipValued, parse: parsePEP508Arg}
	case tool == "uv" && firstArg(args, pipValued) == "pip" && len(args) >= 2 && firstArg(dropWord(args, "pip"), pipValued) == "install":
		args = dropWord(args, "pip")
		in = installer{eco: EcosystemPyPI, valued: pipValued, parse: parsePEP508Arg}
	case tool == "uv" && firstArg(args, pipValued) == "add":
		in = installer{eco: EcosystemPyPI, valued: pipValued, parse: parsePEP508Arg}
	case tool == "poetry" && firstArg(args, pipValued) == "add":
		in = installer{eco: EcosystemPyPI, valued: pipValued, parse: parsePoetryArg}
	case tool == "pipenv" && firstArg(args, pipValued) == "install":
		in = installer{eco: EcosystemPyPI, valued: pipValued, parse: parsePEP508Arg}
	case (tool == "conda" || tool == "mamba" || tool == "micromamba") && firstArg(args, condaValued) == "install":
		in = installer{eco: EcosystemConda, valued: condaValued, parse: parseCondaArg}
	case tool == "go" && (firstArg(args, nil) == "get" || firstArg(args, nil) == "install"):
		in = installer{eco: EcosystemGo, parse: parseGoArg}
	case tool == "cargo" && (firstArg(args, cargoValued) == "add" || firstArg(args, cargoValued) == "install"):
		in = installer{eco: EcosystemCargo, valued: cargoValued, parse: parseAtArg(EcosystemCargo)}
	case tool == "gem" && firstArg(args, gemValued) == "install":
		in = installer{eco: EcosystemGem, valued: gemValued, parse: parseAtArg(EcosystemGem)}
	case tool == "bundle" && firstArg(args, gemValued) == "add":
		in = installer{eco: EcosystemGem, valued: gemValued, parse: parseAtArg(EcosystemGem)}
	default:
		return nil, false
	}

	verbSeen := false
	pytorchIndex := false
	versionFlag := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			name, value, hasValue := strings.Cut(a, "=")
			if !hasValue && contains(in.valued, name) && i+1 < len(args) {
				value = args[i+1]
				i++
			}
			if (name == "-i" || name == "--index-url" || name == "--extra-index-url" || name == "--index" || name == "--default-index") &&
				strings.Contains(value, "download.pytorch.org") {
				pytorchIndex = true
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
		if in.eco == EcosystemGo && !strings.Contains(a, "@") && !strings.Contains(a, ".") {
			continue
		}
		if localPath(a) {
			continue
		}
		if a == dynamicWord {
			pkgs = append(pkgs, Package{Ecosystem: in.eco, Name: "(a name made when the command runs)", Problem: problemDynamic})
			continue
		}
		pkgs = append(pkgs, in.parse(a))
	}
	for i := range pkgs {
		if pytorchIndex && pkgs[i].Ecosystem == EcosystemPyPI {
			pkgs[i].Ecosystem = EcosystemPyTorch
		}
		if versionFlag != "" && pkgs[i].Spec == "" && (in.eco == EcosystemGem || in.eco == EcosystemCargo) {
			pkgs[i].Spec = versionFlag
			pkgs[i].Version, _ = exactVersion(in.eco, versionFlag)
		}
	}
	return pkgs, len(pkgs) > 0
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

// localPath reports whether an argument names a local folder or file, such as . or ./dist/app.whl. Its code is
// already on the computer, and its dependencies come from its manifest, which a change to a manifest checks.
func localPath(arg string) bool {
	return arg == "." || arg == ".." || strings.HasPrefix(arg, "./") || strings.HasPrefix(arg, "../") ||
		strings.HasPrefix(arg, "/") || strings.HasPrefix(arg, "~/")
}

// notRegistry reports whether an argument names a path, a URL, an archive or a git source.
func notRegistry(arg string) bool {
	lower := strings.ToLower(arg)
	for _, p := range []string{".", "/", "~", "file:", "git+", "git:", "github:", "gitlab:", "bitbucket:", "http:", "https:", "link:", "workspace:"} {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}
	for _, s := range []string{".tgz", ".tar.gz", ".whl", ".zip", ".tar.bz2", ".conda"} {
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
	if _, rest, ok := strings.Cut(arg, "::"); ok {
		arg = rest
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
		name, spec, _ := strings.Cut(arg, "@")
		if e == EcosystemGem {
			name, spec, _ = strings.Cut(arg, ":")
		}
		p := Package{Ecosystem: e, Name: name, Spec: spec}
		p.Version, _ = exactVersion(e, spec)
		return p
	}
}
