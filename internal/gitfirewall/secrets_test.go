package gitfirewall

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nullify-platform/cli/internal/secretscan/engine"
	"github.com/stretchr/testify/require"
)

func TestGitEvidenceBoundToScope(t *testing.T) {
	key := []byte("test-only-device-key")
	m := engine.Match{RuleID: "generic-token", Secret: "sensitive-synthetic-material"}
	m.File = "do-not-transmit.txt"
	ev := evidenceFor(key, "tenant/repo", m)
	wire, err := json.Marshal(ev)
	if err != nil || strings.Contains(string(wire), m.Secret) || strings.Contains(string(wire), m.File) || len(ev.ID) != 64 {
		t.Fatal("invalid redacted evidence")
	}
	if evidenceFor(key, "tenant/repo", m) != ev || evidenceFor(key, "tenant/other", m) == ev || evidenceFor([]byte("other"), "tenant/repo", m) == ev {
		t.Fatal("evidence key scope mismatch")
	}
	m.Secret += "2"
	if evidenceFor(key, "tenant/repo", m) == ev {
		t.Fatal("different credentials must not share a verdict")
	}
	if validResults([]Evidence{ev}, map[string]string{ev.ID: "allow"}) || validResults([]Evidence{ev}, nil) || validResults([]Evidence{ev}, map[string]string{"another": "example"}) {
		t.Fatal("accepted invalid result")
	}
}

func TestGitSecretCheck(t *testing.T) {
	token := "ghp_" + strings.Repeat("Ab93CdEf8Za7Tp4Qz2", 2)
	awsKey := "AKIA" + "Z7QX5RTWPLM2VN4K"
	awsExample := "AKIA" + "IOSFODNN7EXAMPLE"
	tests := []struct {
		name    string
		file    string
		before  string
		content string
		want    []string
	}{
		{name: "a token is reported without its value", content: token, want: []string{"github credential in commit cccccccccccc, app.yml, line 1"}},
		{name: "an AWS key is reported", content: "id = " + awsKey, want: []string{"aws credential in commit cccccccccccc, app.yml, line 1"}},
		{name: "a real key next to a published example is reported", content: awsExample + "\n" + awsKey, want: []string{"aws credential in commit cccccccccccc, app.yml, line 2"}},
		{name: "a secret that the file already held passes", before: "id = " + awsKey, content: "# moved\nid = " + awsKey},
		{name: "a new secret in a file that held another is reported", before: token, content: token + "\n" + awsKey, want: []string{"aws credential in commit cccccccccccc, app.yml, line 2"}},
		{name: "a published example key passes", content: "AWS_ACCESS_KEY_ID=" + awsExample},
		{name: "a published example secret passes", content: "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY"},
		{name: "a default password on localhost passes", content: "postgres://postgres:postgres@localhost:5432/app"},
		{name: "a default password on a Compose service passes", content: "postgres://postgres:postgres@db/app"},
		{name: "a default password on another host is reported", content: "postgres://postgres:postgres@db.example.com/app", want: []string{"possible other credential in commit cccccccccccc, app.yml, line 1"}},
		{name: "a host that only starts with localhost is reported", content: "postgres://postgres:postgres@localhost.example.com/app", want: []string{"possible other credential in commit cccccccccccc, app.yml, line 1"}},
		{name: "one remote use reports a repeated local URL", content: "postgres://root:root@db/a\npostgres://root:root@db.example.com/a", want: []string{"possible other credential in commit cccccccccccc, app.yml, line 1", "possible other credential in commit cccccccccccc, app.yml, line 2"}},
		{name: "a list with a remote host is reported", content: "mongodb://root:root@mongo:27017,mongo2.example.com:27017/db", want: []string{"possible other credential in commit cccccccccccc, app.yml, line 1"}},
		{name: "a numeric public address is reported", content: "postgres://postgres:postgres@134744072:5432/db", want: []string{"possible other credential in commit cccccccccccc, app.yml, line 1"}},
		{name: "a host parameter is reported", content: "postgres://postgres:postgres@localhost/db?host=db.example.com", want: []string{"possible other credential in commit cccccccccccc, app.yml, line 1"}},
		{name: "a local URL that moves to a remote host is reported", before: "postgres://postgres:postgres@localhost/db", content: "postgres://postgres:postgres@db.example.com/db", want: []string{"possible other credential in commit cccccccccccc, app.yml, line 1"}},
		{name: "a member expression in code passes", file: "app.go", content: "token := login.creds.RefreshToken"},
		{name: "a member expression argument in code passes", file: "app.ts", content: "{ secret: values.facts.PostgresPasswords }"},
		{name: "a dotted password in a settings file is reported", content: "DB_PASSWORD=purple.monkey.dishwasher.quantum", want: []string{"possible generic credential in commit cccccccccccc, app.yml, line 1"}},
		{name: "a private field in code passes", file: "app.ts", content: "#accessToken = environment.auth.defaultAccessToken;"},
		{name: "a pointer assignment in code passes", file: "app.go", content: "*token = login.creds.RefreshToken"},
		{name: "a dotted password in a block comment is reported", file: "app.go", content: " * password: purple.monkey.dishwasher.quantum", want: []string{"possible generic credential in commit cccccccccccc, app.go, line 1"}},
		{name: "a dotted password in a comment is reported", file: "app.py", content: "# password: purple.monkey.dishwasher.quantum", want: []string{"possible generic credential in commit cccccccccccc, app.py, line 1"}},
		{name: "a quoted dotted value in code is reported", file: "app.go", content: `password = "values.facts.PostgresPasswords"`, want: []string{"possible generic credential in commit cccccccccccc, app.go, line 1"}},
		{name: "a secret in a URL parameter in code is reported", file: "app.go", content: "https://auth.example.com/t?client_secret=8f3kd93Lq7Zx02mVb5Rt&audience=api.example.com", want: []string{"possible generic credential in commit cccccccccccc, app.go, line 1"}},
		{name: "a token with a dotted suffix in code is reported", file: "app.go", content: "API_TOKEN=Zx81kQpL09vTn3Ws:acme.prod", want: []string{"possible generic credential in commit cccccccccccc, app.go, line 1"}},
		{name: "another password on localhost is reported", content: "postgres://app:S3cr3tPr0dPw9x@localhost/app", want: []string{"possible other credential in commit cccccccccccc, app.yml, line 1"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("HOME", dir)
			t.Setenv("USERPROFILE", dir)
			calls := 0
			scan := SecretCheck("tenant/repo", func(context.Context, []Evidence) (map[string]string, error) {
				calls++
				return nil, errClassification
			})

			findings, err := scan(t.Context(), []Change{{Commit: strings.Repeat("c", 40), NewOID: strings.Repeat("d", 40), Path: cmp.Or(tt.file, "app.yml"), Before: []byte(tt.before), After: []byte(tt.content)}})

			require.NoError(t, err)
			require.Zero(t, calls)
			var got []string
			for _, f := range findings {
				require.Equal(t, strings.HasPrefix(f.Message, "possible "), f.Rule == possibleSecret)
				got = append(got, f.Message)
			}
			require.Equal(t, tt.want, got)
		})
	}
}

func TestSecretCheckInspectsEncodedContentAndIgnoresInlineSuppressions(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	raw := "github_token = " + "ghp_" + strings.Repeat("Ab93CdEf8Za7Tp4Qz2", 2)
	for _, content := range []string{raw + " # nullify:allow", base64.StdEncoding.EncodeToString([]byte(raw))} {
		change := Change{NewOID: strings.Repeat("d", 40), Path: "vendor/example.txt", After: []byte(content)}
		findings, err := SecretCheck("tenant/repo", nil)(t.Context(), []Change{change})
		require.NoError(t, err)
		require.NotEmpty(t, findings)
		require.Contains(t, findings[0].Message, "github credential")
	}
}

func TestSecretIsReportedWhenTheHomeCannotBeWritten(t *testing.T) {
	home := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(home, nil, 0o600))
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	result := CheckLocalMessage(t.Context(), []byte("AKIA"+"Z7QX5RTWPLM2VN4K"))

	require.Len(t, result.Findings, 1)
	require.Equal(t, "secrets", result.Findings[0].Rule)
}

func TestLocalFolderPushDoesNotHideCommitsFromAServerPush(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	git := func(args ...string) string {
		out, err := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com"}, args...)...).CombinedOutput()
		require.NoError(t, err, string(out))
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a.py"), []byte("AKIA"+"Z7QX5RTWPLM2VN4K"), 0o600))
	git("add", "a.py")
	git("commit", "-qm", "add")
	tip := git("rev-parse", "HEAD")
	tests := []struct {
		name        string
		remote      string
		destination string
		want        int
	}{
		{name: "a folder has the commit and the push goes to a server", remote: "/srv/app.git", destination: "ssh://127.0.0.1:1/app.git", want: 1},
		{name: "a folder has the commit and the push goes to a folder", remote: "/srv/app.git", destination: "/srv/app.git"},
		{name: "a server that cannot be read has the commit", remote: "ssh://127.0.0.1:1/app.git", destination: "ssh://127.0.0.1:1/app.git", want: 1},
		{name: "the destination is not known", remote: "https://git.example.com/acme/app.git", want: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			git("config", "remote.other.url", tt.remote)
			git("update-ref", "refs/remotes/other/main", tip)

			result := CheckLocalSecrets(WithDestination(t.Context(), tt.destination), dir, []Update{{New: tip, Old: strings.Repeat("0", len(tip)), Ref: "refs/heads/x"}})

			require.Len(t, result.Findings, tt.want)
		})
	}
}

func TestTriageFailureMessages(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{context.DeadlineExceeded, "timed out"},
		{errClassification, "workspace and repository"},
		{ErrTriageSession, "could not connect"},
		{ErrTriageSend, "could not be sent"},
		{ErrTriageReply, "matching response"},
		{nil, "matching response"},
		{errors.New("private details"), "is unavailable"},
	} {
		got := triageFailureMessage(t.Context(), tc.err)
		if !strings.Contains(got, tc.want) || strings.Contains(got, "private details") {
			t.Fatalf("unexpected diagnostic %q", got)
		}
	}
}

func TestTypeScriptReferenceAudit(t *testing.T) {
	check := SecretCheck("", nil)
	source := "interface Session {\n readonly token: AIGatewayTokenResponse;\n readonly token: ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEF;\n}"
	found, err := check(t.Context(), []Change{{Path: "session.ts", NewOID: "new", After: []byte(source)}})
	require.NoError(t, err)
	builder := newDecisionBuilder(Policy{Secrets: Block}, false)
	for _, f := range found {
		builder.add(f, Block)
	}
	decision := builder.finish()
	require.False(t, decision.Blocked)
	require.Len(t, decision.AuditFindings, 1)
	require.Len(t, decision.WarnFindings, 1)
	require.Contains(t, decision.WarnFindings[0].Message, "line 3")
}

func TestOnlyASureSecretBlocks(t *testing.T) {
	tests := []struct {
		name     string
		content  string
		blocked  bool
		warnings int
	}{
		{name: "an AWS key", content: "id = AKIA" + "Z7QX5RTWPLM2VN4K", blocked: true},
		{name: "a private key", content: "-----BEGIN RSA PRIVATE " + "KEY-----\n" + strings.Repeat("MIIEowIBAAKCAQEA7Qx9Zk3v", 20) + "\n-----END RSA PRIVATE " + "KEY-----", blocked: true},
		{name: "a test password", content: "password = \"correct-horse-" + "battery-staple-9x2\"", warnings: 1},
		{name: "a test database URL", content: "postgres://app:" + "S3cr3tPr0dPw9x@localhost/app", warnings: 1},
		{name: "no secret", content: "a = 1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := CheckLocalMessage(t.Context(), []byte(tt.content))

			require.Equal(t, tt.blocked, result.Blocked)
			require.Len(t, result.WarnFindings, tt.warnings)
		})
	}
}

func TestAnUnfinishedCheckStopsOnlyAManagedDevice(t *testing.T) {
	policy := Policy{Secrets: Block, Incomplete: Block}
	unfinished := func(context.Context, []Change) ([]Finding, error) { return nil, errSecretCoverage }

	require.True(t, policy.EvaluateCommitMessage(t.Context(), []byte("x"), unfinished).Blocked)
	require.False(t, policy.ForPersonalDevice().EvaluateCommitMessage(t.Context(), []byte("x"), unfinished).Blocked)
	require.Len(t, policy.ForPersonalDevice().EvaluateCommitMessage(t.Context(), []byte("x"), unfinished).WarnFindings, 1)
}

func TestLargeFileReportsOnlyNewSecrets(t *testing.T) {
	filler := func(name string) string {
		var b strings.Builder
		for i := range 8000 {
			fmt.Fprintf(&b, "  %s%d: string; // filler text\n", name, i)
		}
		return b.String()
	}
	head, tail := filler("a"), filler("b")
	awsKey := "id = AKIA" + "Z7QX5RTWPLM2VN4K\n"
	privateKey := func(lines int) string {
		return "-----BEGIN RSA PRIVATE " + "KEY-----\n" + strings.Repeat("MIIEowIBAAKCAQEA7Qx9Zk3v\n", lines) + "-----END RSA PRIVATE " + "KEY-----\n"
	}
	twoKeys := func(edit string) string {
		return edit + strings.Repeat("filler line\n", 90) + privateKey(50) + tail + privateKey(51) + edit + tail
	}
	awsSecret := "q8Vd2LrT0pXy7KmZ" + "w3Hs9NfJb5GcE1uAo6Rti4Ye"
	encoded := "blob = " + base64.StdEncoding.EncodeToString([]byte(strings.TrimSpace(awsKey))) + "\n"

	tests := map[string]struct {
		before, after string
		want          []string
	}{
		"a new key between old lines":           {before: head + tail, after: head + awsKey + tail, want: []string{"line 8001"}},
		"a new key on the last line":            {before: head + tail, after: head + tail + awsKey, want: []string{"line 16001"}},
		"a new private key":                     {before: head + tail, after: head + privateKey(50) + tail, want: []string{"line 8001"}},
		"a new encoded key":                     {before: head + tail, after: head + encoded + tail, want: []string{"line 8001"}},
		"an old key far from the change":        {before: awsKey + head + tail, after: awsKey + head + "x\n" + tail},
		"an old key near the change":            {before: head + awsKey + tail, after: head + "x\n" + awsKey + tail},
		"an old private key cut by the context": {before: head + privateKey(300) + tail, after: head + "x\n" + privateKey(300) + tail},
		"an old key and a new one":              {before: head + awsKey + tail, after: head + awsKey + "id = AKIA" + "Q3WX5RTWPLM2VN7J\n" + tail, want: []string{"line 8002"}},
		"two changes near two old private keys": {before: head + twoKeys(""), after: head + twoKeys("x\n")},
		"a value joined to its name by a deletion": {
			before: head + "aws_secret_access_key =\n// see the wiki\n\"" + awsSecret + "\"\n" + tail,
			after:  head + "aws_secret_access_key =\n\"" + awsSecret + "\"\n" + tail,
			want:   []string{"line 8002"},
		},
		"a new file": {after: head + awsKey + tail, want: []string{"line 8001"}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			change := Change{Commit: "STAGED", Path: "types.gen.ts", NewOID: "new", Before: []byte(tt.before), After: []byte(tt.after)}

			found, err := SecretCheck("", nil)(t.Context(), []Change{change})

			require.ErrorIs(t, err, nil)
			var lines []string
			for _, f := range found {
				lines = append(lines, f.Message[strings.LastIndex(f.Message, "line "):])
			}
			require.Equal(t, tt.want, lines)
		})
	}
}

func TestNearChangesLeavesOutTheRest(t *testing.T) {
	old := strings.Repeat("the same line\n", 30000)
	change := Change{Before: []byte(old), After: []byte(old + "a new line\n")}

	near := nearChanges(change)

	require.Less(t, len(near), len(change.After)/5)
	require.Equal(t, bytes.Count(change.After, []byte("\n")), bytes.Count(near, []byte("\n")))
	require.Contains(t, string(near), "a new line")
}
