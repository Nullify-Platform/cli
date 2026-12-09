package permissions

import "strings"

// goFlag is an option that the go command reads itself. A wildcard can match an allowed option. An option that is
// not allowed runs a program other than the Go tool chain, reads a file in place of the files of the project,
// changes the user's go settings, or edits files that a command rule does not name, so only a word that the rule
// writes out can use it.
type goFlag struct {
	takesValue bool
	allowed    bool
}

type goFlagSet map[string]goFlag

// goCommand is a go subcommand, with the options that it reads, as defined in cmd/go.
type goCommand struct {
	flags goFlagSet
	test  bool                  // go test: options that go does not know go to the test binary
	tool  bool                  // go tool: the first word that is not an option names the tool
	sub   map[string]*goCommand // the subcommands of a group such as go mod
}

func goFlags(takesValue, allowed bool, names ...string) goFlagSet {
	s := goFlagSet{}
	for _, n := range names {
		s[n] = goFlag{takesValue: takesValue, allowed: allowed}
	}
	return s
}

func mergeGoFlags(sets ...goFlagSet) goFlagSet {
	out := goFlagSet{}
	for _, s := range sets {
		for n, f := range s {
			out[n] = f
		}
	}
	return out
}

var (
	goChdirFlags = goFlags(true, true, "C")
	goNXFlags    = goFlags(false, true, "n", "x")
	// goModCommonFlags are the options of work.AddModCommonFlags. -modfile and -overlay read files in place of the
	// files of the project.
	goModCommonFlags = mergeGoFlags(goFlags(false, true, "modcacherw"), goFlags(true, false, "modfile", "overlay"))
	// goBuildCoreFlags are the options that work.AddBuildFlags always adds. The linker runs the program that -extld,
	// -extar or -linkmode=external in -ldflags names, gccgo runs the plugins that -gccgoflags names, -compiler
	// selects gccgo, -toolexec runs a program for each tool, -pkgdir reads compiled packages from another folder,
	// and the -debug options write files.
	goBuildCoreFlags = mergeGoFlags(goChdirFlags, goNXFlags, goModCommonFlags,
		goFlags(false, true, "a", "asan", "msan", "race", "linkshared", "trimpath", "work", "buildvcs"),
		goFlags(true, true, "p", "asmflags", "buildmode", "gcflags", "installsuffix", "pgo", "tags"),
		goFlags(true, false, "compiler", "gccgoflags", "ldflags", "toolexec", "pkgdir", "debug-actiongraph",
			"debug-runtime-trace", "debug-trace"),
	)
	goBuildVFlag    = goFlags(false, true, "v")
	goBuildModFlag  = goFlags(true, true, "mod")
	goBuildJSONFlag = goFlags(false, true, "json")
	goCoverFlags    = mergeGoFlags(goFlags(false, true, "cover"), goFlags(true, true, "covermode", "coverpkg"))
	// goBuildFlags are the options of work.AddBuildFlags with no option left out.
	goBuildFlags = mergeGoFlags(goBuildCoreFlags, goBuildVFlag, goBuildModFlag, goBuildJSONFlag)

	// goTestBinaryFlags are the options that go test reads and also passes to the test binary. The value is true for
	// an option that takes a value.
	goTestBinaryFlags = map[string]bool{
		"artifacts": false, "bench": true, "benchmem": false, "benchtime": true, "blockprofile": true,
		"blockprofilerate": true, "count": true, "coverprofile": true, "cpu": true, "cpuprofile": true,
		"failfast": false, "fullpath": false, "fuzz": true, "fuzzminimizetime": true, "fuzztime": true, "list": true,
		"memprofile": true, "memprofilerate": true, "mutexprofile": true, "mutexprofilefraction": true,
		"outputdir": true, "parallel": true, "run": true, "short": false, "shuffle": true, "skip": true,
		"timeout": true, "trace": true, "v": false,
	}

	// goVetAnalyzerFlags are the options of the go vet tool of the tool chain (go tool vet -flags). The value is
	// true for an option that takes a value.
	goVetAnalyzerFlags = map[string]bool{
		"V": false, "all": false, "appends": false, "asmdecl": false, "assign": false, "atomic": false, "bool": false,
		"bools": false, "buildtag": false, "buildtags": false, "cgocall": false, "composites": false,
		"composites.whitelist": false, "compositewhitelist": false, "copylocks": false, "defers": false,
		"directive": false, "errorsas": false, "flags": false, "framepointer": false, "hostport": false,
		"httpresponse": false, "ifaceassert": false, "loopclosure": false, "lostcancel": false, "methods": false,
		"nilfunc": false, "printf": false, "printf.funcs": true, "printfuncs": true, "rangeloops": false,
		"shift": false, "sigchanyzer": false, "slog": false, "source": false, "stdmethods": false,
		"stdversion": false, "stringintconv": false, "structtag": false, "testinggoroutine": false,
		"testinggoroutine.subtest": false, "tests": false, "timeformat": false, "unmarshal": false,
		"unreachable": false, "unsafeptr": false, "unusedfuncs": true, "unusedresult": false,
		"unusedresult.funcs": true, "unusedresult.stringmethods": true, "unusedstringmethods": true,
		"waitgroup": false,
	}
)

// goCommands is the go command and its subcommands. A subcommand that is not here takes no option that a wildcard
// matches.
var goCommands = &goCommand{sub: map[string]*goCommand{
	"build":   {flags: mergeGoFlags(goBuildFlags, goCoverFlags, goFlags(true, true, "o"))},
	"install": {flags: mergeGoFlags(goBuildFlags, goCoverFlags)},
	"run":     {flags: mergeGoFlags(goBuildFlags, goCoverFlags, goFlags(true, false, "exec"))},
	"test":    {flags: newGoTestFlags(), test: true},
	"vet":     {flags: newGoVetFlags()},
	"list": {flags: mergeGoFlags(goBuildCoreFlags, goBuildVFlag, goBuildModFlag, goCoverFlags,
		goFlags(false, true, "json", "compiled", "deps", "e", "export", "find", "m", "retracted", "test", "u",
			"versions"),
		goFlags(true, true, "f", "reuse"))},
	"clean": {flags: mergeGoFlags(goBuildCoreFlags, goBuildVFlag, goBuildModFlag,
		goFlags(false, true, "cache", "testcache", "fuzzcache"), goFlags(false, false, "i", "r", "modcache"))},
	"generate": {flags: mergeGoFlags(goBuildCoreFlags, goBuildVFlag, goBuildModFlag, goFlags(true, true, "run", "skip"))},
	"get": {flags: mergeGoFlags(goBuildCoreFlags, goBuildVFlag, goBuildJSONFlag, goFlags(false, true, "t", "u", "d"),
		goFlags(false, false, "f", "fix", "m", "tool", "insecure"))},
	"doc": {flags: mergeGoFlags(goChdirFlags, goFlags(false, true, "u", "c", "all", "cmd", "src", "short"),
		goFlags(false, false, "http"))},
	"env": {flags: mergeGoFlags(goChdirFlags, goNXFlags, goFlags(false, true, "json", "changed"),
		goFlags(false, false, "u", "w"))},
	"fmt":     {flags: mergeGoFlags(goChdirFlags, goNXFlags, goBuildModFlag, goModCommonFlags)},
	"version": {flags: mergeGoFlags(goChdirFlags, goFlags(false, true, "m", "v", "json"))},
	"tool":    {flags: mergeGoFlags(goChdirFlags, goModCommonFlags, goFlags(false, true, "n")), tool: true},
	"mod": {sub: map[string]*goCommand{
		"download": {flags: mergeGoFlags(goChdirFlags, goModCommonFlags, goFlags(false, true, "json", "x"),
			goFlags(true, true, "reuse"))},
		"edit": {flags: mergeGoFlags(goChdirFlags, goNXFlags, goModCommonFlags, goFlags(false, true, "fmt", "json", "print"),
			goFlags(true, false, "go", "toolchain", "module", "godebug", "dropgodebug", "require", "droprequire",
				"exclude", "dropexclude", "replace", "dropreplace", "retract", "dropretract", "tool", "droptool",
				"ignore", "dropignore"))},
		"graph":  {flags: mergeGoFlags(goChdirFlags, goModCommonFlags, goFlags(false, true, "x"), goFlags(true, true, "go"))},
		"init":   {flags: mergeGoFlags(goChdirFlags, goModCommonFlags)},
		"tidy":   {flags: mergeGoFlags(goChdirFlags, goModCommonFlags, goFlags(false, true, "v", "x", "e", "diff"), goFlags(true, true, "go", "compat"))},
		"vendor": {flags: mergeGoFlags(goChdirFlags, goModCommonFlags, goFlags(false, true, "v", "e"), goFlags(true, true, "o"))},
		"verify": {flags: mergeGoFlags(goChdirFlags, goModCommonFlags)},
		"why":    {flags: mergeGoFlags(goChdirFlags, goModCommonFlags, goFlags(false, true, "m", "vendor"))},
	}},
}}

// goCoverToolFlags are the options of go tool cover. -pkgcfg and -outfilelist are for the go command itself.
var goCoverToolFlags = mergeGoFlags(goFlags(false, true, "V"), goFlags(true, true, "mode", "var", "o", "html", "func"),
	goFlags(true, false, "pkgcfg", "outfilelist"))

// newGoTestFlags returns the options of go test: the build options with no -v and no build -json, the cover
// options, the options of go test itself, and the options that go test passes to the test binary, also with a
// "test." prefix.
func newGoTestFlags() goFlagSet {
	s := mergeGoFlags(goBuildCoreFlags, goBuildModFlag, goCoverFlags,
		goFlags(false, true, "c", "json"), goFlags(true, true, "o", "vet"), goFlags(true, false, "exec"))
	for name, takesValue := range goTestBinaryFlags {
		s[name] = goFlag{takesValue: takesValue, allowed: true}
		s["test."+name] = goFlag{takesValue: takesValue, allowed: true}
	}
	return s
}

// newGoVetFlags returns the options of go vet: the build options with no build -json, the options of go vet itself
// and the options of the vet tool. -vettool runs another program and -fix edits files.
func newGoVetFlags() goFlagSet {
	s := mergeGoFlags(goBuildCoreFlags, goBuildVFlag, goBuildModFlag, goFlags(false, true, "diff", "json"),
		goFlags(true, true, "c"), goFlags(true, false, "vettool"), goFlags(false, false, "fix"))
	for name, takesValue := range goVetAnalyzerFlags {
		if _, ok := s[name]; !ok {
			s[name] = goFlag{takesValue: takesValue, allowed: true}
		}
	}
	return s
}

// goFlagsOK reports whether every word of a go call that a wildcard matched (the indexes in wild) and that the go
// command reads as its own option is an allowed option. It reads the words as cmd/go does: -C before or just after
// the subcommand, then the options of the subcommand up to the first word that is not an option or "--". An option
// that takes a value takes the next word when no "=value" is attached, even when that word starts with "-". go test
// also reads its options after the packages, and passes the options that it does not know, and the words after
// -args or "--", to the test binary. go tool passes the words after the name of the tool to that tool.
func goFlagsOK(words []string, wild []int) bool {
	matched := map[int]bool{}
	for _, i := range wild {
		matched[i] = true
	}

	i := 1
	i = skipGoChdir(words, i)
	cmd := goCommands
	for i < len(words) && len(cmd.sub) > 0 {
		next, ok := cmd.sub[words[i]]
		if !ok {
			return noMatchedOption(words, i, matched)
		}
		cmd = next
		i++
	}
	if len(cmd.sub) > 0 {
		return true
	}
	i = skipGoChdir(words, i)

	if cmd.test {
		return goTestFlagsOK(cmd.flags, words, i, matched)
	}
	end, ok := goStandardFlagsOK(cmd.flags, words, i, matched)
	if !ok || !cmd.tool || end >= len(words) {
		return ok
	}
	if words[end] != "cover" {
		return noMatchedOption(words, end+1, matched)
	}
	_, ok = goStandardFlagsOK(goCoverToolFlags, words, end+1, matched)
	return ok
}

// skipGoChdir returns the index after a -C option at i, which go reads before the subcommand and just after it.
func skipGoChdir(words []string, i int) int {
	if i >= len(words) {
		return i
	}
	switch w := words[i]; {
	case w == "-C" || w == "--C":
		return i + 2
	case strings.HasPrefix(w, "-C=") || strings.HasPrefix(w, "--C="):
		return i + 1
	}
	return i
}

// noMatchedOption reports whether no word from index i that a wildcard matched starts with "-".
func noMatchedOption(words []string, i int, matched map[int]bool) bool {
	for ; i < len(words); i++ {
		if matched[i] && strings.HasPrefix(words[i], "-") {
			return false
		}
	}
	return true
}

// goStandardFlagsOK reads options from index i as the flag package does, and returns the index of the first word
// that is not an option. A matched option must be in set and allowed. The flag package stops at an option that it
// does not know, and the go command then stops with an error.
func goStandardFlagsOK(set goFlagSet, words []string, i int, matched map[int]bool) (int, bool) {
	for ; i < len(words); i++ {
		w := words[i]
		if w == "--" {
			return i + 1, true
		}
		if len(w) < 2 || w[0] != '-' {
			return i, true
		}
		name, _, attached := strings.Cut(strings.TrimPrefix(w[1:], "-"), "=")
		f, known := set[name]
		if matched[i] && !f.allowed {
			return i, false
		}
		if !known {
			return len(words), true
		}
		if f.takesValue && !attached {
			i++
		}
	}
	return i, true
}

// goTestFlagsOK reads the words of go test from index i as cmd/go/internal/test.testFlags does with
// cmdflag.ParseOne. A matched option that go test knows must be allowed. An option that go test does not know goes to
// the test binary and takes no value. After the packages, a word that is not an option ends the options of go test,
// unless it follows an unknown option with no "=value", where it can be that option's value.
func goTestFlagsOK(set goFlagSet, words []string, i int, matched map[int]bool) bool {
	packagesSeen, inPackages, afterUnknown := false, false, false
	for i < len(words) {
		raw := words[i]
		wasAfterUnknown := afterUnknown
		afterUnknown = false
		if raw == "--" {
			return true
		}
		arg := raw
		if strings.HasPrefix(arg, "--") {
			arg = arg[1:]
		}
		if len(arg) < 2 || arg[0] != '-' || arg[1] == '-' || arg[1] == '=' {
			if packagesSeen && !inPackages && !wasAfterUnknown {
				return true
			}
			if !packagesSeen || inPackages {
				packagesSeen, inPackages = true, true
			}
			i++
			continue
		}
		inPackages = false

		name, _, attached := strings.Cut(arg[1:], "=")
		f, known := set[name]
		if !known {
			if raw == "-args" || raw == "--args" {
				return true
			}
			packagesSeen = true
			afterUnknown = !attached
			i++
			continue
		}
		if matched[i] && !f.allowed {
			return false
		}
		i++
		if f.takesValue && !attached {
			i++
		}
	}
	return true
}
