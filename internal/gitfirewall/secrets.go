package gitfirewall

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/nullify-platform/cli/internal/secretscan/engine"
	"github.com/nullify-platform/cli/internal/secretscan/engine/rules"
)

const (
	maxSecretFindings    = 128
	maxFindingsPerSecret = 8
)

var compileCredentials = sync.OnceValues(func() (*engine.Ruleset, error) {
	return engine.Compile(rules.Credentials())
})

var errSecretCoverage = errors.New("secret scan incomplete")

func secretFamily(ruleID string) string {
	rule := strings.ToLower(ruleID)
	for _, category := range []string{"private-key", "github", "gitlab", "aws", "azure", "database", "password", "generic", "token", "api-key", "auth"} {
		if strings.Contains(rule, category) {
			return category
		}
	}
	return "other"
}

// SecretCheck scans every outgoing object supplied by the history walker on this computer.
func SecretCheck() Check {
	return func(ctx context.Context, changes []Change) ([]Finding, error) {
		ruleset, err := compileCredentials()
		if err != nil {
			return nil, errSecretCoverage
		}

		var findings []Finding
		reported := make(map[string]int)
		for i, change := range changes {
			if err := ctx.Err(); err != nil {
				return findings, errSecretCoverage
			}
			if change.NewOID == "" {
				continue
			}
			matches, err := ruleset.ScanContext(ctx, change.Path, change.After)
			if err != nil {
				return findings, errSecretCoverage
			}
			location := change.Path
			if location == "" {
				location = fmt.Sprintf("object %d", i+1)
			}

			for _, match := range matches {
				if reported[match.Secret] == maxFindingsPerSecret {
					continue
				}
				if len(findings) == maxSecretFindings {
					return findings, errSecretCoverage
				}
				reported[match.Secret]++
				findings = append(findings, Finding{Rule: "secrets", Message: fmt.Sprintf("possible %s credential in commit %.12s, %s, line %d",
					secretFamily(match.RuleID), change.Commit, location, match.StartLine)})
			}
		}
		return findings, nil
	}
}
