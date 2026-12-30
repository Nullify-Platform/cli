package gitfirewall

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestScanCodeVulnsDetection(t *testing.T) {
	tests := []struct {
		name     string
		file     string
		code     string
		wantRule string
		wantCWE  string
		wantSev  string
	}{
		{
			name:     "Go SQL injection via fmt.Sprintf",
			file:     "api/users.go",
			code:     "package api\nfunc q(id string) string { return fmt.Sprintf(\"SELECT * FROM users WHERE id = '%s'\", id) }\n",
			wantRule: "sql-injection",
			wantCWE:  "CWE-89",
			wantSev:  "high",
		},
		{
			name:     "Python SQL injection via f-string",
			file:     "app/db.py",
			code:     "query = f\"DELETE FROM sessions WHERE token = '{tok}'\"\n",
			wantRule: "sql-injection",
			wantCWE:  "CWE-89",
			wantSev:  "high",
		},
		{
			name:     "JS SQL injection via template literal",
			file:     "src/repo.ts",
			code:     "const sql = `SELECT * FROM accounts WHERE email = '${email}'`;\n",
			wantRule: "sql-injection",
			wantCWE:  "CWE-89",
			wantSev:  "high",
		},
		{
			name:     "Go OS command injection",
			file:     "pkg/run.go",
			code:     "cmd := exec.Command(\"sh\", \"-c\", \"grep \" + userArg)\n",
			wantRule: "os-command-injection",
			wantCWE:  "CWE-78",
			wantSev:  "high",
		},
		{
			name:     "Python subprocess shell=True",
			file:     "scripts/deploy.py",
			code:     "subprocess.run(cmd, shell=True, check=True)\n",
			wantRule: "os-command-injection",
			wantCWE:  "CWE-78",
			wantSev:  "high",
		},
		{
			name:     "Python os.system f-string",
			file:     "scripts/run.py",
			code:     "os.system(f\"rm -rf {target}\")\n",
			wantRule: "os-command-injection",
			wantCWE:  "CWE-78",
			wantSev:  "high",
		},
		{
			name:     "JS child_process.exec template interpolation",
			file:     "src/exec.js",
			code:     "child_process.exec(`ls ${dir}`);\n",
			wantRule: "os-command-injection",
			wantCWE:  "CWE-78",
			wantSev:  "high",
		},
		{
			name:     "JS eval injection",
			file:     "src/calc.js",
			code:     "const out = eval(expr);\n",
			wantRule: "dangerous-eval",
			wantCWE:  "CWE-94",
			wantSev:  "high",
		},
		{
			name:     "JS new Function",
			file:     "src/calc.ts",
			code:     "const fn = new Function('x', body);\n",
			wantRule: "dangerous-eval",
			wantCWE:  "CWE-94",
			wantSev:  "high",
		},
		{
			name:     "Python pickle.loads",
			file:     "app/cache.py",
			code:     "obj = pickle.loads(raw)\n",
			wantRule: "unsafe-deserialization",
			wantCWE:  "CWE-502",
			wantSev:  "high",
		},
		{
			name:     "Python yaml.load without SafeLoader",
			file:     "app/config.py",
			code:     "cfg = yaml.load(stream)\n",
			wantRule: "unsafe-deserialization",
			wantCWE:  "CWE-502",
			wantSev:  "high",
		},
		{
			name:     "Go InsecureSkipVerify",
			file:     "net/client.go",
			code:     "tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}\n",
			wantRule: "insecure-tls",
			wantCWE:  "CWE-295",
			wantSev:  "high",
		},
		{
			name:     "JS rejectUnauthorized false",
			file:     "src/http.ts",
			code:     "const agent = new https.Agent({ rejectUnauthorized: false });\n",
			wantRule: "insecure-tls",
			wantCWE:  "CWE-295",
			wantSev:  "high",
		},
		{
			name:     "Python verify=False",
			file:     "app/http.py",
			code:     "resp = requests.get(url, verify=False)\n",
			wantRule: "insecure-tls",
			wantCWE:  "CWE-295",
			wantSev:  "high",
		},
		{
			name:     "NODE_TLS_REJECT_UNAUTHORIZED=0",
			file:     "scripts/start.sh",
			code:     "export NODE_TLS_REJECT_UNAUTHORIZED=0\n",
			wantRule: "insecure-tls",
			wantCWE:  "CWE-295",
			wantSev:  "high",
		},
		{
			name:     "Private key literal",
			file:     "config/key.go",
			code:     "const k = \"-----BEGIN RSA PRIVATE KEY-----\"\n",
			wantRule: "private-key-literal",
			wantCWE:  "CWE-798",
			wantSev:  "critical",
		},
		{
			name:     "Hardcoded JWT secret",
			file:     "auth/jwt.ts",
			code:     "const jwtSecret = \"super_secret_prod_signing_key_99123\";\n",
			wantRule: "hardcoded-signing-secret",
			wantCWE:  "CWE-798",
			wantSev:  "critical",
		},
		{
			name:     "Weak crypto md5 for password hashing",
			file:     "pkg/auth.go",
			code:     "passwordHash := md5.New()\n",
			wantRule: "weak-crypto",
			wantCWE:  "CWE-327",
			wantSev:  "medium",
		},
		{
			name:     "Weak crypto sha1 for HMAC token signing",
			file:     "pkg/token.go",
			code:     "mac := hmac.New(sha1.New, signingKey)\n",
			wantRule: "weak-crypto",
			wantCWE:  "CWE-327",
			wantSev:  "medium",
		},
		{
			name:     "Weak crypto DES import",
			file:     "pkg/cipher.go",
			code:     "import \"crypto/des\"\n",
			wantRule: "weak-crypto",
			wantCWE:  "CWE-327",
			wantSev:  "medium",
		},
		{
			name:     "SSRF metadata IP",
			file:     "pkg/fetch.go",
			code:     "resp, _ := http.Get(\"http://169.254.169.254/latest/meta-data/\")\n",
			wantRule: "ssrf-metadata",
			wantCWE:  "CWE-918",
			wantSev:  "high",
		},
		{
			name:     "Path traversal sink with request input",
			file:     "api/files.go",
			code:     "data, _ := os.ReadFile(filepath.Join(baseDir, r.URL.Query().Get(\"f\")))\n",
			wantRule: "path-traversal",
			wantCWE:  "CWE-22",
			wantSev:  "high",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vulns := ScanCodeVulns([]Change{{Path: tt.file, NewOID: "new", After: []byte(tt.code)}}, "")
			require.NotEmpty(t, vulns, "expected finding for %s", tt.name)
			require.Equal(t, tt.wantRule, vulns[0].RuleID)
			require.Equal(t, tt.wantCWE, vulns[0].CWE)
			require.Equal(t, tt.wantSev, vulns[0].Severity)
			require.Equal(t, tt.file, vulns[0].File)
			require.Greater(t, vulns[0].Line, 0)
			require.NotEmpty(t, vulns[0].FixHint)
		})
	}
}

func TestScanCodeVulnsPrecisionAndSafeCode(t *testing.T) {
	safeChanges := []Change{
		{Path: "api/users.go", NewOID: "n1", After: []byte("db.Query(\"SELECT * FROM users WHERE id = $1\", id)\n")},
		{Path: "api/counter.go", NewOID: "n1b", After: []byte("db.Exec(\"UPDATE items SET count = count + 1 WHERE id = $1\", id)\n")},
		{Path: "ml/model.py", NewOID: "n2", After: []byte("model.eval()\n")},
		{Path: "app/config.py", NewOID: "n3", After: []byte("cfg = yaml.load(stream, Loader=yaml.SafeLoader)\n")},
		{Path: "auth/jwt.ts", NewOID: "n4", After: []byte("const jwtSecret = \"${JWT_SECRET}\";\nconst hmacSecret = \"changeme-example-value\";\n")},
		{Path: "pkg/run.go", NewOID: "n5", After: []byte("cmd := exec.Command(\"sh\", \"-c\", \"echo hello\")\n")},
		{Path: "pkg/comment.go", NewOID: "n6", After: []byte("// InsecureSkipVerify: true is dangerous\n")},
		{Path: "web/nav.ts", NewOID: "n7", After: []byte("window.open(req.url, '_blank');\n")},
		{Path: "net/ssrf_guard.go", NewOID: "n8", After: []byte("var blockedSSRFHosts = []string{\"169.254.169.254\", \"metadata.google.internal\"}\n")},
		{Path: "net/ssrf_comment.go", NewOID: "n9", After: []byte("ip := net.ParseIP(host) // reject 169.254.169.254\n")},
		{Path: "pkg/etag.go", NewOID: "n10", After: []byte("etag := md5.New()\ncacheHash := sha1.New()\n")},
	}
	vulns := ScanCodeVulns(safeChanges, "")
	require.Empty(t, vulns)
}

func TestScanCodeVulnsAddedLinesOnly(t *testing.T) {
	before := []byte("package main\nfunc old() {\n\th := md5.New()\n\t_ = h\n}\n")
	after := []byte("package main\nfunc old() {\n\th := md5.New()\n\t_ = h\n}\nfunc added() {\n\t_ = http.Get(\"http://169.254.169.254/latest\")\n}\n")
	vulns := ScanCodeVulns([]Change{{Path: "main.go", OldOID: "old", NewOID: "new", Before: before, After: after}}, "")
	require.Len(t, vulns, 1)
	require.Equal(t, "ssrf-metadata", vulns[0].RuleID)
	require.Equal(t, 7, vulns[0].Line)
}

func TestScanCodeVulnsTestFixturesAndMinSeverity(t *testing.T) {
	// Test fixtures ignore non-critical rules (weak crypto, insecure TLS), but STILL catch critical keys/secrets.
	testFixtureCode := []byte("package foo\nvar _ = md5.New()\nvar tlsCfg = &tls.Config{InsecureSkipVerify: true}\nconst k = \"-----BEGIN OPENSSH PRIVATE KEY-----\"\n")
	vulns := ScanCodeVulns([]Change{{Path: "pkg/auth_test.go", NewOID: "new", After: testFixtureCode}}, "")
	require.Len(t, vulns, 1)
	require.Equal(t, "private-key-literal", vulns[0].RuleID)

	specCode := []byte("const a = eval(x);\nconst jwtSecret = \"real_production_hmac_secret_123456\";\n")
	specVulns := ScanCodeVulns([]Change{{Path: "__tests__/auth.spec.ts", NewOID: "new", After: specCode}}, "")
	require.Len(t, specVulns, 1)
	require.Equal(t, "hardcoded-signing-secret", specVulns[0].RuleID)

	// Min severity filtering.
	mixed := []byte("package main\nvar passwordHash = md5.New()\nvar _ = &tls.Config{InsecureSkipVerify: true}\n")
	require.Len(t, ScanCodeVulns([]Change{{Path: "main.go", NewOID: "n", After: mixed}}, "medium"), 2)
	highOnly := ScanCodeVulns([]Change{{Path: "main.go", NewOID: "n", After: mixed}}, "high")
	require.Len(t, highOnly, 1)
	require.Equal(t, "insecure-tls", highOnly[0].RuleID)
	require.Empty(t, ScanCodeVulns([]Change{{Path: "main.go", NewOID: "n", After: mixed}}, "critical"))
}

func TestDiffAddedLinesBoundedWindowLargeDiff(t *testing.T) {
	// Exercise bounded-window path (>65,536 cell product) without large allocations.
	var before, after []byte
	for i := range 300 {
		before = append(before, []byte("line-before-"+string(rune('a'+(i%26)))+"\n")...)
	}
	after = append(after, []byte("inserted-top\n")...)
	for i := range 300 {
		after = append(after, []byte("line-after-"+string(rune('a'+(i%26)))+"\n")...)
	}
	added := diffAddedLines(before, after)
	require.NotEmpty(t, added)
	require.Equal(t, 1, added[0].number)
	require.Equal(t, "inserted-top", added[0].text)
}

func TestScanUnifiedDiffCodeVulnsReadsHunksByLength(t *testing.T) {
	const unsafe = "+var cfg = &tls.Config{InsecureSkipVerify: true}\n"
	tests := []struct {
		name string
		diff string
		want []string
	}{
		{name: "an added line that looks like a file header", diff: "+++ b/a.go\n@@ -0,0 +1,2 @@\n+++ b/other.go\n" + unsafe, want: []string{"a.go:2"}},
		{name: "a removed line, then the next file", diff: "+++ b/a.go\n@@ -1 +1 @@\n--- a/x\n" + unsafe + "+++ b/b.go\n@@ -3,0 +4 @@\n" + unsafe, want: []string{"a.go:1", "b.go:4"}},
		{name: "context lines count", diff: "+++ b/a.go\n@@ -1,2 +1,3 @@\n x\n" + unsafe + " y\n", want: []string{"a.go:2"}},
		{name: "a quoted file name", diff: "+++ \"b/a \\\"q\\\".go\"\n@@ -0,0 +1 @@\n" + unsafe, want: []string{`a "q".go:1`}},
		{name: "a deleted file", diff: "+++ /dev/null\n@@ -1 +0,0 @@\n-x\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			for _, v := range ScanUnifiedDiffCodeVulns(tt.diff, "") {
				got = append(got, fmt.Sprintf("%s:%d", v.File, v.Line))
			}
			require.Equal(t, tt.want, got)
		})
	}
}
