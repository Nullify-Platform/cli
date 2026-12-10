package pkgpolicy

import (
	"encoding/base64"
	"errors"
	"regexp"
	"strings"
	"unicode/utf16"
)

// ParsePowerShell returns the packages that a PowerShell command installs by name, as ParseCommand does for a POSIX
// shell command. It reads statements split by ;, |, &&, || and new lines, the call operator &, quoted words, backtick
// escapes and backtick line continuations, the scripts of pwsh -Command, powershell -Command, cmd /c and
// Invoke-Expression, and the program and arguments of Start-Process. A command that it cannot read, such as one with
// a script block or a subexpression, gives an install that cannot be checked when the command looks like an install,
// and no install otherwise.
func ParsePowerShell(command string) (pkgs []Package, ok bool) {
	return ParsePowerShellIn(command, "")
}

// ParsePowerShellIn is ParsePowerShell for a command that runs in the folder dir, as ParseCommandIn is for
// ParseCommand.
func ParsePowerShellIn(command, dir string) (pkgs []Package, ok bool) {
	s := scan{dir: dir}
	s.powerShell(command, 0)
	return s.result(command)
}

// psRedirect matches the file of a PowerShell redirection, such as > package.json.
var psRedirect = regexp.MustCompile(`>>?\s*['"]?([^\s'";|&>]+)`)

func (s *scan) powerShell(script string, depth int) {
	for _, m := range psRedirect.FindAllStringSubmatch(script, -1) {
		s.wrote(m[1])
	}
	statements, readable := psStatements(script)
	if !readable {
		if looksLikeInstall(script) {
			s.pkgs = append(s.pkgs, Package{Name: strings.TrimSpace(script), Problem: problemUnparsed})
		}
		return
	}
	for _, words := range statements {
		if len(words) > 0 && (words[0] == "&" || words[0] == ".") {
			words = words[1:]
		}
		if len(words) == 0 {
			continue
		}
		words[0] = psTool(words[0])
		switch inner, kind := psInnerScript(words); {
		case kind == unreadableScript:
			s.pkgs = append(s.pkgs, Package{Name: strings.TrimSpace(script), Problem: problemUnparsed})
			continue
		case kind == knownScript && depth < maxScriptDepth:
			s.powerShell(inner, depth+1)
			continue
		case kind == knownScript:
			s.run(inner, kind, script, "", depth)
			continue
		case kind == dynamicScript:
			// The PowerShell script is not read as a POSIX shell script: the whole command is the hint.
			s.run("", kind, script, script, depth)
			continue
		}
		s.command(psStartProcess(words), false)
	}
}

// psStartProcess returns the program and arguments of Start-Process, such as npm install x of
// Start-Process npm -ArgumentList 'install','x'. It returns other commands as they are.
func psStartProcess(words []string) []string {
	switch words[0] {
	case "start-process", "start", "saps":
	default:
		return words
	}
	var file string
	var args []string
	positional := 0
	for i := 1; i < len(words); i++ {
		w, lower := words[i], strings.ToLower(words[i])
		hasValue := i+1 < len(words)
		switch {
		case psParam(lower, "-filepath", 2) || lower == "-path" || lower == "-pspath":
			if hasValue {
				file, positional = words[i+1], 1
				i++
			}
		case psParam(lower, "-argumentlist", 2) || lower == "-args":
			// A list such as "install", "x" goes on to the next word after a comma.
			for hasValue {
				i++
				args = append(args, psArgs(words[i])...)
				hasValue = i+1 < len(words) && (strings.HasSuffix(words[i], ",") || strings.HasPrefix(words[i+1], ","))
			}
		case psParam(lower, "-workingdirectory", 2) || psParam(lower, "-verb", 2) || psParam(lower, "-windowstyle", 3) ||
			psParam(lower, "-redirectstandardinput", 2) || psParam(lower, "-redirectstandardoutput", 2) ||
			psParam(lower, "-redirectstandarderror", 2) || psParam(lower, "-credential", 2) || psParam(lower, "-environment", 3):
			i++
		case strings.HasPrefix(w, "-"):
		case positional == 0:
			file, positional = w, 1
		default:
			args = append(args, psArgs(w)...)
		}
	}
	if file == "" {
		return words
	}
	return append([]string{psTool(file)}, args...)
}

// psParam reports whether a word names the parameter param, which PowerShell lets a command shorten to at least min
// letters after the dash.
func psParam(word, param string, min int) bool {
	return len(word) > min && strings.HasPrefix(param, word)
}

// psArgs splits the argument list of Start-Process, given as 'install','x' or 'install x'.
func psArgs(list string) []string {
	return strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
}

// psTool returns the command name of a word: the last part of a Windows or POSIX path, in lower case, without the
// .exe, .cmd, .bat or .ps1 extension.
func psTool(word string) string {
	if i := strings.LastIndexAny(word, `/\`); i >= 0 {
		word = word[i+1:]
	}
	word = strings.ToLower(word)
	for _, ext := range []string{".exe", ".cmd", ".bat", ".ps1"} {
		word = strings.TrimSuffix(word, ext)
	}
	return word
}

// psInnerScript returns the script of pwsh -Command, powershell -Command, cmd /c and Invoke-Expression, and the decoded
// script of pwsh -EncodedCommand. PowerShell takes any prefix of a parameter name, such as -comm, and - or / before
// it. Invoke-Expression with no script runs a script made when the command runs. An encoded script that does not
// decode is unreadableScript.
func psInnerScript(words []string) (string, scriptKind) {
	script, found := "", false
	switch words[0] {
	case "pwsh", "powershell":
		for i := 1; i+1 < len(words); i++ {
			if !strings.HasPrefix(words[i], "-") && !strings.HasPrefix(words[i], "/") {
				continue
			}
			flag := "-" + strings.TrimLeft(strings.ToLower(words[i]), "-/")
			if flag == "-" {
				continue
			}
			switch {
			case strings.HasPrefix("-command", flag), strings.HasPrefix("-commandwithargs", flag), flag == "-cwa":
				script, found = strings.Join(words[i+1:], " "), true
			case strings.HasPrefix("-encodedcommand", flag), flag == "-ec":
				decoded, err := psDecode(words[i+1])
				if err != nil {
					return strings.Join(words, " "), unreadableScript
				}
				script, found = decoded, true
			default:
				continue
			}
			break
		}
	case "cmd":
		for i := 1; i < len(words); i++ {
			flag := strings.ToLower(words[i])
			if flag == "/c" || flag == "/k" {
				script, found = strings.Join(words[i+1:], " "), i+1 < len(words)
				break
			}
		}
	case "iex", "invoke-expression":
		var parts []string
		for _, w := range words[1:] {
			if !strings.EqualFold(w, "-command") {
				parts = append(parts, w)
			}
		}
		if len(parts) == 0 {
			// Invoke-Expression with no script reads it from the pipeline, as in irm https://x/install.ps1 | iex.
			return "", dynamicScript
		}
		script, found = strings.Join(parts, " "), true
	}
	switch {
	case !found:
		return "", noScript
	case strings.Contains(script, dynamicWord):
		return script, dynamicScript
	}
	return script, knownScript
}

// psStatements splits a PowerShell script into statements of words. readable is false for syntax that it does not
// read: script blocks, subexpressions, here-strings and unclosed quotes.
func psStatements(script string) (statements [][]string, readable bool) {
	var words []string
	var word strings.Builder
	inWord, dynamic, skipNext := false, false, false
	endWord := func() {
		if !inWord {
			return
		}
		w := word.String()
		if dynamic {
			w = dynamicWord
		}
		if !skipNext {
			words = append(words, w)
		}
		skipNext = false
		word.Reset()
		inWord, dynamic = false, false
	}
	endStatement := func() {
		endWord()
		if len(words) > 0 {
			statements = append(statements, words)
		}
		words, skipNext = nil, false
	}

	r := []rune(script)
	for i := 0; i < len(r); i++ {
		c := r[i]
		switch {
		case c == '`':
			switch {
			case i+1 < len(r) && r[i+1] == '\n':
				i++
			case i+2 < len(r) && r[i+1] == '\r' && r[i+2] == '\n':
				i += 2
			case i+1 < len(r):
				word.WriteRune(r[i+1])
				inWord = true
				i++
			}
		case c == '\'':
			end := i + 1
			var lit strings.Builder
			for ; end < len(r); end++ {
				if r[end] == '\'' && end+1 < len(r) && r[end+1] == '\'' {
					lit.WriteRune('\'')
					end++
					continue
				}
				if r[end] == '\'' {
					break
				}
				lit.WriteRune(r[end])
			}
			if end >= len(r) {
				return nil, false
			}
			word.WriteString(lit.String())
			inWord, i = true, end
		case c == '"':
			end := i + 1
			for ; end < len(r) && r[end] != '"'; end++ {
				switch {
				case r[end] == '`' && end+1 < len(r):
					end++
					word.WriteRune(r[end])
				case r[end] == '$':
					dynamic = true
				default:
					word.WriteRune(r[end])
				}
			}
			if end >= len(r) {
				return nil, false
			}
			inWord, i = true, end
		case c == '@' && !inWord && i+1 < len(r) && (r[i+1] == '"' || r[i+1] == '\'' || r[i+1] == '(' || r[i+1] == '{'):
			return nil, false
		case c == '{' || c == '}' || c == '(' || c == ')':
			return nil, false
		case c == '$':
			dynamic, inWord = true, true
		case c == '#' && !inWord:
			for i < len(r) && r[i] != '\n' {
				i++
			}
			endStatement()
		case c == ';' || c == '\n' || c == '|':
			if c == '|' && i+1 < len(r) && r[i+1] == '|' {
				i++
			}
			endStatement()
		case c == '&':
			switch {
			case i+1 < len(r) && r[i+1] == '&':
				i++
				endStatement()
			case len(words) == 0 && !inWord:
				words = append(words, "&")
			default:
				endStatement()
			}
		case c == '>' || c == '<':
			if inWord && psStreamPrefix(word.String()) {
				word.Reset()
				inWord = false
			}
			endWord()
			for i+1 < len(r) && (r[i+1] == '>' || r[i+1] == '&' || (r[i+1] >= '0' && r[i+1] <= '9')) {
				i++
			}
			skipNext = true
		case c == ' ' || c == '\t' || c == '\r':
			endWord()
		default:
			word.WriteRune(c)
			inWord = true
		}
	}
	endStatement()
	return statements, true
}

// psStreamPrefix reports whether a word is the stream number of a redirection, such as the 2 of 2>.
func psStreamPrefix(word string) bool {
	return word == "*" || (word != "" && strings.Trim(word, "0123456789") == "")
}

// psDecode decodes the script of pwsh -EncodedCommand: base64 of UTF-16LE text.
func psDecode(encoded string) (string, error) {
	data, err := base64.StdEncoding.DecodeString(strings.Trim(encoded, `'"`))
	if err != nil {
		return "", err
	}
	if len(data)%2 != 0 {
		return "", errOddUTF16
	}
	units := make([]uint16, len(data)/2)
	for i := range units {
		units[i] = uint16(data[2*i]) | uint16(data[2*i+1])<<8
	}
	return string(utf16.Decode(units)), nil
}

// errOddUTF16 is returned for an encoded script whose length is not whole UTF-16 code units.
var errOddUTF16 = errors.New("the encoded script is not UTF-16 text")
