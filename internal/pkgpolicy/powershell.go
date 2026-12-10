package pkgpolicy

import (
	"regexp"
	"strings"
)

// ParsePowerShell returns the packages that a PowerShell command installs by name, as ParseCommand does for a POSIX
// shell command. It reads statements split by ;, |, &&, || and new lines, the call operator &, quoted words, backtick
// escapes and backtick line continuations, and the scripts of pwsh -Command, powershell -Command and cmd /c. A
// command that it cannot read, such as one with a script block or a subexpression, gives an install that cannot be
// checked when the command looks like an install, and no install otherwise.
func ParsePowerShell(command string) (pkgs []Package, ok bool) {
	var s scan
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
		if inner, ok := psInnerScript(words); ok && depth < maxScriptDepth {
			s.powerShell(inner, depth+1)
			continue
		}
		s.command(words)
	}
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

// psInnerScript returns the script of pwsh -Command, powershell -Command or cmd /c.
func psInnerScript(words []string) (string, bool) {
	switch words[0] {
	case "pwsh", "powershell":
		for i := 1; i+1 < len(words); i++ {
			flag := strings.ToLower(words[i])
			if flag == "-c" || flag == "-command" || flag == "/c" || flag == "/command" {
				script := strings.Join(words[i+1:], " ")
				return script, !strings.Contains(script, dynamicWord)
			}
		}
	case "cmd":
		for i := 1; i < len(words); i++ {
			flag := strings.ToLower(words[i])
			if flag == "/c" || flag == "/k" {
				script := strings.Join(words[i+1:], " ")
				return script, script != "" && !strings.Contains(script, dynamicWord)
			}
		}
	}
	return "", false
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
