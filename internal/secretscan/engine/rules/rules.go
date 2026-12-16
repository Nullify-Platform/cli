package rules

import "github.com/nullify-platform/cli/internal/secretscan/engine"

const assignment = `(?im)(?:^|[^\w.-])(?:[a-z0-9][\w.-]{0,95}[_.-])?(?:(?:api|secret|signing|private|access|auth)[_-]?key|(?:access|auth|refresh|api|bearer)?[_-]?token|(?:client[_-]?)?secret|password|passwd|pwd)["']?[ \t]*(?::=|=>|=|:)[ \t]*["'\x60]?`

const literalEnd = `(?:$|[\s"'\x60,;}\])])`

// Credentials returns the provider, contextual and assignment rules for Git scans.
func Credentials() []engine.Rule {
	rules := append(credentialRules(), keywordProximityRules()...)
	return append(rules,
		engine.Rule{
			ID:          "generic-credential-assignment",
			Title:       "Credential assignment",
			Kind:        engine.KindCredential,
			SecretType:  "Generic Secret",
			Regex:       assignment + `([^\s"'\x60,;{}\[\]()]{16,512})` + literalEnd,
			SecretGroup: 1,
			Keywords:    []string{"key", "token", "secret", "password", "passwd", "pwd"},
			Entropy:     3.5,
			Confidence:  engine.ConfidenceMedium,
			Allowlists: []engine.Allowlist{{
				RegexTarget: "secret",
				Regexes:     []string{`^xoxb-[0-9]{1,9}-[0-9]{1,9}-[a-zA-Z0-9]{1,23}$`, `(?i)^(?:(?:process\.env|import\.meta\.env|os\.environ)\.|\$[a-z_][a-z0-9_]*$)`},
			}, {
				RegexTarget: "match",
				Regexes:     []string{`(?i)(?:^|[^a-z])(?:csrf|xsrf|public|page|pagination|continuation|cursor|sync)[_.-]?token`},
			}},
		},
		engine.Rule{
			ID:          "generic-credential-template",
			Title:       "Credential variable substitution",
			Kind:        engine.KindCredential,
			SecretType:  "Credential Template",
			Regex:       assignment + `(\$\{[a-z_][a-z0-9_]{0,127}\})` + literalEnd,
			SecretGroup: 1,
			Keywords:    []string{"${"},
			Confidence:  engine.ConfidenceMedium,
		},
	)
}
