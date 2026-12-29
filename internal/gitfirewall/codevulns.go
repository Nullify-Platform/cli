package gitfirewall

import (
	"bytes"
	"context"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// CodeVuln describes a static security finding on an added line.
type CodeVuln struct {
	RuleID   string `json:"ruleId"`
	Category string `json:"category"`
	Severity string `json:"severity"`
	CWE      string `json:"cwe"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Commit   string `json:"commit,omitempty"`
	Message  string `json:"message"`
	FixHint  string `json:"fixHint"`
}

type addedLine struct {
	number int
	text   string
}

type codeVulnRule struct {
	id            string
	category      string
	severity      string
	cwe           string
	message       string
	fixHint       string
	alwaysInTests bool
	langs         map[string]bool
	match         func(line, lang string) bool
}

var (
	reSQLGoFmt      = regexp.MustCompile(`fmt\.Sprintf\s*\([^)]*(?i:\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b)[^)]*%[svqdx]`)
	reSQLTemplateJS = regexp.MustCompile("`[^`]*(?i:\\b(?:SELECT|INSERT\\s+INTO|UPDATE|DELETE\\s+FROM)\\b)[^`]*\\$\\{[^}]+\\}")
	reSQLPyFString  = regexp.MustCompile(`(?i)\bf(?:"[^"]*\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^"]*\{[^}]+\}|'[^']*\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^']*\{[^}]+\})`)
	reSQLRubyInterp = regexp.MustCompile(`(?i)"[^"]*\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^"]*#\{[^}]+\}`)
	reSQLConcat     = regexp.MustCompile(`(?i)["'][^"']*\b(?:SELECT\b.+\bFROM|INSERT\s+INTO|UPDATE\b.+\bSET|DELETE\s+FROM)\b[^"']*["']\s*(?:\+|%\s*[a-zA-Z_(]|\.format\s*\()`)
	reSQLConcatLeft = regexp.MustCompile(`(?i)(?:Query|Exec|Execute|raw|query|exec|execute|Prepare)\s*\([^)]*["'][^"']*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"']*["']\s*\+`)

	reGoExecShell       = regexp.MustCompile(`exec\.Command(?:Context)?\s*\([^)]*["'](?:/bin/)?(?:sh|bash|zsh|cmd|powershell)["']\s*,\s*["'](?:-c|/c|/C)["']\s*,\s*(.+)`)
	rePyOSSystem        = regexp.MustCompile(`\bos\.(?:system|popen)\s*\(\s*(?:f["']|["'][^"']*["']\s*(?:\+|%|\.format)|[a-zA-Z_][a-zA-Z0-9_.]*\s*[,)])`)
	rePySubprocessShell = regexp.MustCompile(`\bsubprocess\.(?:run|Popen|call|check_call|check_output)\s*\([^)]*shell\s*=\s*True\b`)
	reJSChildExec       = regexp.MustCompile(`(?:child_process\.)?exec(?:Sync)?\s*\(\s*(?:` + "`" + `[^` + "`" + `]*\$\{[^}]+\}|[^"'` + "`" + `,\s)][^)]*|["'][^"']*["']\s*\+)`)
	reRubySystemInterp  = regexp.MustCompile(`\bsystem\s*\(\s*"[^"]*#\{[^}]+\}`)

	reEvalCall    = regexp.MustCompile(`(?:^|[^.\w])eval\s*\(\s*[^)\s]`)
	reNewFunction = regexp.MustCompile(`\bnew\s+Function\s*\(`)
	rePickleLoad  = regexp.MustCompile(`\b(?:c?pickle|marshal|shelve)\.loads?\s*\(`)
	reYAMLLoad    = regexp.MustCompile(`\byaml\.load\s*\(`)
	reYAMLSafe    = regexp.MustCompile(`(?i)SafeLoader|CSafeLoader|BaseLoader`)

	reGoInsecureTLS   = regexp.MustCompile(`\bInsecureSkipVerify\s*:\s*true\b`)
	reJSInsecureTLS   = regexp.MustCompile(`\brejectUnauthorized\s*:\s*false\b`)
	rePyInsecureTLS   = regexp.MustCompile(`\bverify\s*=\s*False\b`)
	reNodeInsecureTLS = regexp.MustCompile(`NODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*['"]?0['"]?`)
	rePySSLUnverified = regexp.MustCompile(`\bssl\._create_unverified_context\b`)

	rePrivateKeyHeader       = regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----`)
	reHardcodedSecret        = regexp.MustCompile(`(?i)\b(?:jwt_secret|jwtSecret|hmac_secret|hmacSecret|signing_secret|signingSecret|token_secret|tokenSecret)\b\s*(?::=|=|:)\s*["']([^"'\r\n]{10,})["']`)
	reBrokenCipher           = regexp.MustCompile(`(?:"crypto/(?:des|rc4)"|\b(?:des|rc4)\.New)`)
	reWeakHash               = regexp.MustCompile(`(?:\b(?:md5|sha1)\.(?:New|Sum)\b|\bhashlib\.(?:md5|sha1)\s*\(|\bcreateHash\s*\(\s*['"](?:md5|sha1)['"]\s*\)|\bMessageDigest\.getInstance\s*\(\s*['"](?:MD5|SHA-?1)['"]\s*\))`)
	reCryptoSensitiveContext = regexp.MustCompile(`(?i)(?:pass(?:word|wd|phrase)?|pwd|secret|token|hmac|sign(?:ing|ature)?|auth|cred(?:ential)?|session|jwt|api[_-]?key|kdf|derive|salt)`)

	reSSRFMetadata      = regexp.MustCompile(`(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)`)
	reDefensiveMetadata = regexp.MustCompile(`(?i)(?:(?:block(?:ed|list)?|deny(?:list)?|allow(?:list)?|forbid(?:den)?|reject(?:ed)?|disallow(?:ed)?|ban(?:ned)?|ssrf|isMetadata|isPrivate|reserved|privateIP|cidr|filter|exempt)|(?:==|!=)\s*["'](?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)["']|\bcase\s+["'](?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)["'])`)
	reOutboundHTTP      = regexp.MustCompile(`(?i)(?:https?://(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)|\b(?:http\.(?:Get|Post|Do|NewRequest)|requests\.(?:get|post|request)|fetch|axios\.|urllib|curl)\b)`)

	rePathSink     = regexp.MustCompile(`\b(?:os\.ReadFile|os\.Open|ioutil\.ReadFile|http\.ServeFile|fs\.readFile(?:Sync)?|res\.sendFile|send_file)\s*\(`)
	reBareOpenSink = regexp.MustCompile(`(?:^|[^.\w])open\s*\(`)
	reUserInput    = regexp.MustCompile(`(?:\br\.(?:URL|FormValue|PathValue|Header)|req\.(?:query|params|body|url|path)|request\.(?:args|form|values|GET|POST|path)|c\.(?:Param|Query)|params\[|filepath\.Join\s*\([^)]*(?:r\.URL|req\.|request\.|user|input)|\+\s*(?:file|filename|filepath|path|userPath|req\.|r\.))`)
	reDotDotSink   = regexp.MustCompile(`\b(?:os\.ReadFile|os\.Open|fs\.readFile(?:Sync)?|http\.ServeFile|send_file)\s*\([^)]*\.\./`)
)

var codeVulnRules = []codeVulnRule{
	{
		id:            "private-key-literal",
		category:      "Hardcoded Private Key",
		severity:      "critical",
		cwe:           "CWE-798",
		message:       "private key material embedded in source code",
		fixHint:       "load the private key from a secret manager or runtime environment variable instead of committing it",
		alwaysInTests: true,
		match:         func(line, _ string) bool { return rePrivateKeyHeader.MatchString(line) },
	},
	{
		id:            "hardcoded-signing-secret",
		category:      "Hardcoded Cryptographic Secret",
		severity:      "critical",
		cwe:           "CWE-798",
		message:       "hardcoded JWT or HMAC signing secret literal",
		fixHint:       "read signing secrets from a secrets manager or environment variable at runtime",
		alwaysInTests: true,
		match:         func(line, _ string) bool { return matchesHardcodedSecret(line) },
	},
	{
		id:       "sql-injection",
		category: "SQL Injection",
		severity: "high",
		cwe:      "CWE-89",
		message:  "dynamic SQL query constructed via string concatenation or interpolation",
		fixHint:  "use parameterized queries or prepared statements with bind placeholders",
		langs:    langSet("go", "js", "ts", "py", "java", "rb", "php", "sql"),
		match:    func(line, _ string) bool { return matchesSQLInjection(line) },
	},
	{
		id:       "os-command-injection",
		category: "OS Command Injection",
		severity: "high",
		cwe:      "CWE-78",
		message:  "shell command execution with dynamic or interpolated input",
		fixHint:  "pass executable and arguments as an argv slice without invoking a shell",
		langs:    langSet("go", "js", "ts", "py", "rb", "php"),
		match:    func(line, _ string) bool { return matchesCommandInjection(line) },
	},
	{
		id:       "dangerous-eval",
		category: "Code Injection",
		severity: "high",
		cwe:      "CWE-94",
		message:  "dynamic code execution via eval or Function constructor",
		fixHint:  "replace dynamic evaluation with structured parsing or an explicit dispatch map",
		langs:    langSet("js", "ts", "py", "rb", "php"),
		match: func(line, _ string) bool {
			return reEvalCall.MatchString(line) || reNewFunction.MatchString(line)
		},
	},
	{
		id:       "unsafe-deserialization",
		category: "Unsafe Deserialization",
		severity: "high",
		cwe:      "CWE-502",
		message:  "unsafe deserialization via pickle, marshal, or unguarded yaml.load",
		fixHint:  "use json or yaml.safe_load instead of pickle or yaml.load without SafeLoader",
		langs:    langSet("py"),
		match: func(line, _ string) bool {
			if rePickleLoad.MatchString(line) {
				return true
			}
			return reYAMLLoad.MatchString(line) && !reYAMLSafe.MatchString(line)
		},
	},
	{
		id:       "insecure-tls",
		category: "Insecure TLS Verification",
		severity: "high",
		cwe:      "CWE-295",
		message:  "TLS certificate verification is disabled",
		fixHint:  "enable certificate verification and configure a trusted CA bundle instead",
		match: func(line, _ string) bool {
			return reGoInsecureTLS.MatchString(line) ||
				reJSInsecureTLS.MatchString(line) ||
				rePyInsecureTLS.MatchString(line) ||
				reNodeInsecureTLS.MatchString(line) ||
				rePySSLUnverified.MatchString(line)
		},
	},
	{
		id:       "ssrf-metadata",
		category: "SSRF Cloud Metadata",
		severity: "high",
		cwe:      "CWE-918",
		message:  "direct reference to cloud instance metadata endpoint",
		fixHint:  "use official cloud SDK credential providers and block link-local metadata IPs in outbound HTTP clients",
		match:    func(line, _ string) bool { return matchesSSRFMetadata(line) },
	},
	{
		id:       "path-traversal",
		category: "Path Traversal",
		severity: "high",
		cwe:      "CWE-22",
		message:  "file system access using unsanitized request or concatenated path input",
		fixHint:  "validate resolved paths stay under an allowed root directory (for example with os.OpenRoot or filepath.Rel)",
		langs:    langSet("go", "js", "ts", "py", "java", "rb", "php"),
		match:    matchesPathTraversal,
	},
	{
		id:       "weak-crypto",
		category: "Weak Cryptography",
		severity: "medium",
		cwe:      "CWE-327",
		message:  "use of cryptographically broken hash or cipher (MD5, SHA-1, DES, or RC4)",
		fixHint:  "use SHA-256/SHA-512 for digests, Argon2/bcrypt for passwords, and AES-GCM or ChaCha20-Poly1305 for encryption",
		langs:    langSet("go", "js", "ts", "py", "java", "rb", "php"),
		match:    func(line, _ string) bool { return matchesWeakCrypto(line) },
	},
}

func langSet(langs ...string) map[string]bool {
	m := make(map[string]bool, len(langs))
	for _, l := range langs {
		m[l] = true
	}
	return m
}

func matchesHardcodedSecret(line string) bool {
	m := reHardcodedSecret.FindStringSubmatch(line)
	if len(m) < 2 {
		return false
	}
	val := strings.ToLower(strings.TrimSpace(m[1]))
	if strings.Contains(val, "${") || strings.Contains(val, "{{") || strings.HasPrefix(val, "<") && strings.HasSuffix(val, ">") {
		return false
	}
	for _, placeholder := range []string{"changeme", "placeholder", "example", "your-", "your_", "replace", "xxxxxxx", "dummy"} {
		if strings.Contains(val, placeholder) {
			return false
		}
	}
	return true
}

func matchesSQLInjection(line string) bool {
	if reSQLGoFmt.MatchString(line) || reSQLTemplateJS.MatchString(line) || reSQLPyFString.MatchString(line) || reSQLRubyInterp.MatchString(line) {
		return true
	}
	return reSQLConcat.MatchString(line) || reSQLConcatLeft.MatchString(line)
}

func matchesPathTraversal(line, lang string) bool {
	if reDotDotSink.MatchString(line) {
		return true
	}
	if rePathSink.MatchString(line) && reUserInput.MatchString(line) {
		return true
	}
	if lang != "js" && lang != "ts" && reBareOpenSink.MatchString(line) && reUserInput.MatchString(line) {
		return true
	}
	return false
}

func matchesSSRFMetadata(line string) bool {
	loc := reSSRFMetadata.FindStringIndex(line)
	if loc == nil {
		return false
	}
	prefix := line[:loc[0]]
	if idx := strings.Index(prefix, "//"); idx >= 0 && (idx == 0 || prefix[idx-1] != ':') {
		return false
	}
	if strings.Contains(prefix, "#") {
		return false
	}
	if reDefensiveMetadata.MatchString(line) && !reOutboundHTTP.MatchString(line) {
		return false
	}
	return true
}

func matchesWeakCrypto(line string) bool {
	if reBrokenCipher.MatchString(line) {
		return true
	}
	return reWeakHash.MatchString(line) && reCryptoSensitiveContext.MatchString(line)
}

func matchesCommandInjection(line string) bool {
	if rePyOSSystem.MatchString(line) || rePySubprocessShell.MatchString(line) || reJSChildExec.MatchString(line) || reRubySystemInterp.MatchString(line) {
		return true
	}
	if m := reGoExecShell.FindStringSubmatch(line); len(m) == 2 {
		arg := strings.TrimSpace(m[1])
		// Pure static literal like exec.Command("sh", "-c", "echo ok") is safe.
		if strings.HasPrefix(arg, `"`) && strings.HasSuffix(strings.TrimSuffix(arg, ")"), `"`) && !strings.Contains(arg, "+") {
			return false
		}
		return true
	}
	return false
}

func codeLang(filePath string) string {
	switch strings.ToLower(path.Ext(filePath)) {
	case ".go":
		return "go"
	case ".js", ".jsx", ".mjs", ".cjs":
		return "js"
	case ".ts", ".tsx", ".mts", ".cts":
		return "ts"
	case ".py", ".pyw":
		return "py"
	case ".java", ".kt":
		return "java"
	case ".rb":
		return "rb"
	case ".php":
		return "php"
	case ".sql":
		return "sql"
	default:
		return ""
	}
}

func isSkippedCodeFile(filePath string) bool {
	base := strings.ToLower(path.Base(filePath))
	if base == "commit_editmsg" || base == "tag_editmsg" || base == "go.sum" || base == "go.work.sum" ||
		base == "package-lock.json" || base == "npm-shrinkwrap.json" || base == "pnpm-lock.yaml" {
		return true
	}
	for _, suffix := range []string{".lock", ".lockb", ".min.js", ".min.css", ".map", ".svg", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff", ".woff2", ".pdf"} {
		if strings.HasSuffix(base, suffix) {
			return true
		}
	}
	return false
}

func isTestFixture(filePath string) bool {
	lower := strings.ToLower(path.Clean(filePath))
	base := path.Base(lower)
	if strings.HasSuffix(base, "_test.go") || strings.Contains(base, ".spec.") || strings.Contains(base, ".test.") || strings.HasPrefix(base, "test_") {
		return true
	}
	for _, seg := range strings.Split(lower, "/") {
		switch seg {
		case "__tests__", "testdata", "fixtures", "__fixtures__", "__mocks__":
			return true
		}
	}
	return false
}

func isCommentLine(trimmed string) bool {
	return trimmed == "" ||
		strings.HasPrefix(trimmed, "//") ||
		strings.HasPrefix(trimmed, "#") ||
		strings.HasPrefix(trimmed, "/*") ||
		strings.HasPrefix(trimmed, "*") ||
		strings.HasPrefix(trimmed, "-- ")
}

var diffHunkRe = regexp.MustCompile(`^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@`)

// ScanCodeVulns runs the zero-dependency SAST scanner over added lines in changes.
func ScanCodeVulns(changes []Change, minSeverity string) []CodeVuln {
	minRank := severityLevel(minSeverity)
	var out []CodeVuln
	const maxFindings = 200

	for _, change := range changes {
		if change.NewOID == "" || len(change.After) == 0 || bytes.IndexByte(change.After, 0) >= 0 {
			continue
		}
		added := diffAddedLines(change.Before, change.After)
		out = scanAddedLines(change.Path, change.Commit, added, minRank, maxFindings, out)
		if len(out) >= maxFindings {
			return out
		}
	}
	return out
}

// ScanUnifiedDiffCodeVulns runs the zero-dependency SAST scanner over added lines in a unified git diff.
func ScanUnifiedDiffCodeVulns(diff, minSeverity string) []CodeVuln {
	minRank := severityLevel(minSeverity)
	const maxFindings = 200
	var (
		out         []CodeVuln
		currentFile string
		lineNum     int
		before      int // the lines of the old side left in the hunk
		after       int // the lines of the new side left in the hunk
		fileLines   []addedLine
	)
	flush := func() {
		if currentFile == "" || len(fileLines) == 0 || len(out) >= maxFindings {
			fileLines = fileLines[:0]
			return
		}
		out = scanAddedLines(currentFile, "", fileLines, minRank, maxFindings, out)
		fileLines = fileLines[:0]
	}

	for line := range strings.SplitSeq(diff, "\n") {
		if before > 0 || after > 0 {
			switch {
			case strings.HasPrefix(line, "+"):
				fileLines = append(fileLines, addedLine{number: lineNum, text: strings.TrimPrefix(line, "+")})
				lineNum++
				after--
			case strings.HasPrefix(line, "-"):
				before--
			case strings.HasPrefix(line, `\`):
			default:
				lineNum++
				before--
				after--
			}
			continue
		}
		if name, ok := strings.CutPrefix(line, "+++ "); ok {
			flush()
			currentFile = diffFile(name)
			continue
		}
		if m := diffHunkRe.FindStringSubmatch(line); m != nil {
			lineNum, _ = strconv.Atoi(m[2])
			before, after = diffCount(m[1]), diffCount(m[3])
		}
	}
	flush()
	return out
}

// diffFile returns the path of a "+++ b/<path>" line. Git writes a path with unusual characters as a C string, and adds
// a tab after a path that has a space. It returns "" for a deleted file.
func diffFile(name string) string {
	name = strings.TrimSuffix(name, "\t")
	if unquoted, err := strconv.Unquote(name); err == nil && strings.HasPrefix(name, `"`) {
		name = unquoted
	}
	path, ok := strings.CutPrefix(name, "b/")
	if !ok {
		return ""
	}
	return path
}

// diffCount returns a line count of a hunk header, which leaves out a count of 1.
func diffCount(text string) int {
	if text == "" {
		return 1
	}
	n, _ := strconv.Atoi(text)
	return n
}

func scanAddedLines(filePath, commit string, added []addedLine, minRank, maxFindings int, out []CodeVuln) []CodeVuln {
	if isSkippedCodeFile(filePath) {
		return out
	}
	lang := codeLang(filePath)
	testFile := isTestFixture(filePath)
	for _, line := range added {
		trimmed := strings.TrimSpace(line.text)
		if isCommentLine(trimmed) && !rePrivateKeyHeader.MatchString(trimmed) {
			continue
		}
		for _, rule := range codeVulnRules {
			if minRank > 0 && severityLevel(rule.severity) < minRank {
				continue
			}
			if testFile && !rule.alwaysInTests {
				continue
			}
			if rule.langs != nil && (lang == "" || !rule.langs[lang]) {
				continue
			}
			if !rule.match(line.text, lang) {
				continue
			}
			out = append(out, CodeVuln{
				RuleID:   rule.id,
				Category: rule.category,
				Severity: rule.severity,
				CWE:      rule.cwe,
				File:     filePath,
				Line:     line.number,
				Commit:   commit,
				Message:  rule.message,
				FixHint:  rule.fixHint,
			})
			if len(out) >= maxFindings {
				return out
			}
		}
	}
	return out
}

// CodeVulnCheck builds a Check that scans added lines for high-confidence vulnerabilities.
func CodeVulnCheck(policy Policy) Check {
	return func(ctx context.Context, changes []Change) ([]Finding, error) {
		if !policy.CodeVulns.Enabled() {
			return nil, nil
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		vulns := ScanCodeVulns(changes, policy.VulnMinSeverity)
		findings := make([]Finding, 0, len(vulns))
		for _, v := range vulns {
			findings = append(findings, Finding{
				Rule: "codeVulns",
				Message: fmt.Sprintf("[%s] %s (%s) at %s:%d — %s. Fix: %s",
					v.Severity, v.Category, v.CWE, v.File, v.Line, v.Message, v.FixHint),
			})
		}
		return findings, nil
	}
}

func splitLines(data []byte) []string {
	if len(data) == 0 {
		return nil
	}
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

func diffAddedLines(before, after []byte) []addedLine {
	afterLines := splitLines(after)
	if len(afterLines) == 0 {
		return nil
	}
	beforeLines := splitLines(before)
	if len(beforeLines) == 0 {
		out := make([]addedLine, len(afterLines))
		for i, l := range afterLines {
			out[i] = addedLine{number: i + 1, text: l}
		}
		return out
	}

	prefix := 0
	for prefix < len(beforeLines) && prefix < len(afterLines) && beforeLines[prefix] == afterLines[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < len(beforeLines)-prefix && suffix < len(afterLines)-prefix &&
		beforeLines[len(beforeLines)-1-suffix] == afterLines[len(afterLines)-1-suffix] {
		suffix++
	}

	aMid := beforeLines[prefix : len(beforeLines)-suffix]
	bMid := afterLines[prefix : len(afterLines)-suffix]
	if len(bMid) == 0 {
		return nil
	}
	if len(aMid) == 0 {
		out := make([]addedLine, len(bMid))
		for i, l := range bMid {
			out[i] = addedLine{number: prefix + i + 1, text: l}
		}
		return out
	}

	if int64(len(aMid))*int64(len(bMid)) <= 65_536 {
		return lcsAddedLines(aMid, bMid, prefix)
	}

	return boundedWindowAddedLines(aMid, bMid, prefix)
}

func boundedWindowAddedLines(a, b []string, offset int) []addedLine {
	const window = 64
	positions := make(map[string][]int, len(a))
	for i, l := range a {
		positions[l] = append(positions[l], i)
	}
	var out []addedLine
	cursor := 0
	for j, l := range b {
		idxs := positions[l]
		matched := false
		for k, pos := range idxs {
			if pos < cursor {
				continue
			}
			if pos-cursor <= window || pos-j <= window {
				cursor = pos + 1
				positions[l] = idxs[k+1:]
				matched = true
				break
			}
			break
		}
		if !matched {
			out = append(out, addedLine{number: offset + j + 1, text: l})
		}
	}
	return out
}

func lcsAddedLines(a, b []string, offset int) []addedLine {
	m, n := len(a), len(b)
	stride := n + 1
	dp := make([]int32, (m+1)*stride)
	for i := m - 1; i >= 0; i-- {
		row := i * stride
		nextRow := (i + 1) * stride
		for j := n - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[row+j] = dp[nextRow+j+1] + 1
			} else if dp[nextRow+j] >= dp[row+j+1] {
				dp[row+j] = dp[nextRow+j]
			} else {
				dp[row+j] = dp[row+j+1]
			}
		}
	}
	var out []addedLine
	i, j := 0, 0
	for i < m && j < n {
		switch {
		case a[i] == b[j]:
			i++
			j++
		case dp[(i+1)*stride+j] >= dp[i*stride+j+1]:
			i++
		default:
			out = append(out, addedLine{number: offset + j + 1, text: b[j]})
			j++
		}
	}
	for ; j < n; j++ {
		out = append(out, addedLine{number: offset + j + 1, text: b[j]})
	}
	return out
}
