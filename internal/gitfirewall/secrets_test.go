package gitfirewall

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/nullify-platform/cli/internal/secretscan/engine"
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
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	value := "ghp_" + strings.Repeat("Ab93CdEf8Za7Tp4Qz2", 2)
	change := Change{Commit: strings.Repeat("c", 40), NewOID: strings.Repeat("d", 40), Path: "private-name.txt", After: []byte("github_token = \"" + value + "\"\n")}
	calls := 0
	scan := SecretCheck("tenant/repo", func(_ context.Context, batch []Evidence) (map[string]string, error) {
		calls++
		res := map[string]string{}
		for _, ev := range batch {
			res[ev.ID] = "example"
		}
		return res, nil
	})
	findings, err := scan(t.Context(), []Change{change, change})
	if err != nil || len(findings) == 0 || calls != 1 {
		t.Fatalf("expected redacted batch and findings, got %d calls, %d findings, %v", calls, len(findings), err)
	}
	output := fmt.Sprint(findings)
	if strings.Contains(output, value) {
		t.Fatal("leaked raw secret material")
	}
	if !strings.Contains(output, change.Path) {
		t.Fatalf("expected finding message to include file path %q, got %q", change.Path, output)
	}
	missing, err := SecretCheck("tenant/repo", nil)(t.Context(), []Change{change})
	if err != nil || len(missing) < 2 || missing[len(missing)-1].Rule != "incomplete" {
		t.Fatal("missing triage suppressed candidate")
	}
}

func TestSecretCheckInspectsEncodedContentAndIgnoresInlineSuppressions(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	raw := "github_token = " + "ghp_" + strings.Repeat("Ab93CdEf8Za7Tp4Qz2", 2)
	for _, tc := range []struct {
		content string
		encoded bool
	}{
		{raw + " # nullify:allow", false},
		{base64.StdEncoding.EncodeToString([]byte(raw)), true},
	} {
		change := Change{NewOID: strings.Repeat("d", 40), Path: "vendor/example.txt", After: []byte(tc.content)}
		seen := false
		findings, err := SecretCheck("tenant/repo", func(_ context.Context, batch []Evidence) (map[string]string, error) {
			results := map[string]string{}
			for _, e := range batch {
				seen = seen || (e.Family == "github" && e.Encoded == tc.encoded)
				results[e.ID] = "block"
			}
			return results, nil
		})(t.Context(), []Change{change})
		if err != nil || !seen || len(findings) == 0 {
			t.Fatalf("missing GitHub finding (encoded=%t) err=%v", tc.encoded, err)
		}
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
		{fmt.Errorf("private details"), "is unavailable"},
	} {
		got := triageFailureMessage(t.Context(), tc.err)
		if !strings.Contains(got, tc.want) || strings.Contains(got, "private details") {
			t.Fatalf("unexpected diagnostic %q", got)
		}
	}
}
