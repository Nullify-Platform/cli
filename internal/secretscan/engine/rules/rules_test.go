package rules

import (
	"testing"

	"github.com/nullify-platform/cli/internal/secretscan/engine"
)

func TestNativeCredentialExamples(t *testing.T) {
	rules := Credentials()
	compiled, err := engine.Compile(rules)
	if err != nil {
		t.Fatal(err)
	}

	seen := make(map[string]bool)
	for _, rule := range rules {
		if seen[rule.ID] {
			t.Fatalf("duplicate rule %s", rule.ID)
		}
		seen[rule.ID] = true
	}
	for id, examples := range nativeExamples {
		t.Run(id, func(t *testing.T) {
			if !seen[id] || len(examples) == 0 {
				t.Fatal("missing rule or example")
			}
			path := "config/app.env"
			if id == "npm-registry-auth" {
				path = ".npmrc"
			}
			for i, example := range examples {
				found := false
				matches, err := compiled.ScanContext(t.Context(), path, []byte(example))
				if err != nil {
					t.Fatal(err)
				}
				for _, m := range matches {
					if m.RuleID == id && m.Secret != "" {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("no matching credential for example %d", i)
				}
			}
		})
	}
}

func TestCredentialAssignments(t *testing.T) {
	compiled, err := engine.Compile(Credentials())
	if err != nil {
		t.Fatal(err)
	}
	const value = "qT8!1vW9D@mS72xBf#5y"
	const secret = "generic-credential-assignment"
	for _, tt := range []struct {
		name, input, rule, want string
	}{
		{"secretKey", "var secretKey = \"" + value + "\"", secret, value},
		{"password", "db_password=" + value, secret, value},
		{"json token", `{"accessToken":"` + value + `"}`, secret, value},
		{"yaml", "api-key: '" + value + "'", secret, value},
		{"substitution", "API_TOKEN=${CI_DEPLOY_TOKEN_2}", "", ""},
		{"partial substitution", "TOKEN=${CI_TOKEN}extra", "", ""},
		{"low entropy", "TOKEN=aaaaaaaaaaaaaaaaaaaaaaaa", "", ""},
		{"ordinary text", "description=" + value, "", ""},
		{"environment", "token=process.env.ADMIN_AUTH_TOKEN", "", ""},
		{"pagination", "page_token=" + value, "", ""},
		{"member expression", "token := login.creds.RefreshToken", "", ""},
		{"member expression argument", "secret: values.facts.PostgresPasswords,", "", ""},
		{"quoted dotted value", `password = "values.facts.PostgresPasswords"`, secret, "values.facts.PostgresPasswords"},
		{"dotted token", "token=MTk4NjIyNDgz.Cl2FMQ.ZnCjm1XVW7vRze4b7Cq4", secret, "MTk4NjIyNDgz.Cl2FMQ.ZnCjm1XVW7vRze4b7Cq4"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			found := false
			matches, err := compiled.ScanContext(t.Context(), "app.env", []byte(tt.input))
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range matches {
				if m.RuleID != secret {
					continue
				}
				if found || m.RuleID != tt.rule || m.Secret != tt.want {
					t.Fatalf("unexpected assignment capture for %s", m.RuleID)
				}
				found = true
			}
			if !found && tt.rule != "" {
				t.Errorf("missing %s match", tt.rule)
			}
		})
	}
}

func TestShortSlackExampleDoesNotMatchAnAssignment(t *testing.T) {
	scanner, err := engine.Compile(Credentials())
	if err != nil {
		t.Fatal(err)
	}
	sample := "token = " + "xoxb-" + "53918-742-Yzp"
	hits, err := scanner.ScanContext(t.Context(), "config.py", []byte(sample))
	if err != nil || len(hits) != 0 {
		t.Fatalf("detector returned %d matches for a malformed token, error %v", len(hits), err)
	}
}
