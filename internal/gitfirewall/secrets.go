package gitfirewall

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/nullify-platform/cli/internal/secretscan/engine"
	"github.com/nullify-platform/cli/internal/secretscan/engine/rules"
	"github.com/nullify-platform/cli/internal/statefile"
)

const detectorRevision = "nullify-credentials-v1"
const maxCandidates = 128
const maxBatch = 24

var compileCredentials = sync.OnceValues(func() (*engine.Ruleset, error) {
	return engine.Compile(rules.Credentials())
})

var errSecretCoverage = errors.New("secret scan incomplete")
var substitution = regexp.MustCompile(`^\$\{[A-Za-z_][A-Za-z0-9_]{0,127}\}$`)

// ErrTriageSession means the classifier connection did not open.
var ErrTriageSession = errors.New("cannot establish push triage session")

// ErrTriageSend means the client could not send a complete request.
var ErrTriageSend = errors.New("cannot submit push triage")

// ErrTriageReply means the classifier did not return a matching response.
var ErrTriageReply = errors.New("push triage response unavailable")

var errClassification = errors.New("secret classification unavailable")

// Evidence contains only local, non-reversible identifiers and categorical features.
type Evidence struct {
	ID         string `json:"id"`
	Family     string `json:"family"`
	Length     int    `json:"length"`
	Entropy    int    `json:"entropy"`
	Checksum   string `json:"checksum"`
	Template   bool   `json:"template"`
	Example    bool   `json:"example"`
	Structured bool   `json:"structured"`
	Encoded    bool   `json:"encoded"`
}

// Classifier returns one verdict per evidence key.
type Classifier func(context.Context, []Evidence) (map[string]string, error)

func evidenceKey() ([]byte, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	path := filepath.Join(home, ".nullify", "push-evidence.key")
	var key []byte
	err = statefile.WithLock(path, func() error {
		data, readErr := statefile.Read(path, 32)
		if errors.Is(readErr, os.ErrNotExist) {
			data = make([]byte, 32)
			_, _ = rand.Read(data)
			if err := statefile.Replace(path, data, 32); err != nil {
				return err
			}
		} else if readErr != nil {
			return readErr
		}
		if len(data) != 32 {
			return errSecretCoverage
		}
		key = data
		return nil
	})
	return key, err
}

func evidenceFor(key []byte, scope string, match engine.Match) Evidence {
	family := "other"
	rule := strings.ToLower(match.RuleID)
	for _, category := range []string{"private-key", "github", "gitlab", "aws", "azure", "database", "password", "generic", "token", "api-key", "auth"} {
		if strings.Contains(rule, category) {
			family = category
			break
		}
	}
	secret := match.Secret
	template := substitution.MatchString(secret)
	e := Evidence{Family: family, Length: min(len(secret)/8, 32), Entropy: min(max(int(match.Entropy), 0), 8), Checksum: match.Checksum,
		Template: template, Example: template, Structured: strings.ContainsAny(match.Match, ":="), Encoded: match.Encoded}
	mac := hmac.New(sha256.New, key)
	enc := json.NewEncoder(mac)
	_ = enc.Encode([]any{scope, detectorRevision, match.RuleID, match.File, secret, match.Match, e})
	e.ID = hex.EncodeToString(mac.Sum(nil))
	return e
}

// SecretCheck scans every outgoing object supplied by the history walker.
func SecretCheck(scope string, classify Classifier) Check {
	return func(ctx context.Context, changes []Change) ([]Finding, error) {
		ruleset, err := compileCredentials()
		if err != nil {
			return nil, errSecretCoverage
		}
		var key []byte
		var candidates []Evidence
		occurrences := make(map[string][]Finding)
		var confirmed []Finding
		for i, change := range changes {
			if err := ctx.Err(); err != nil {
				return nil, errSecretCoverage
			}
			if change.NewOID == "" {
				continue
			}
			matches, err := ruleset.ScanContext(ctx, change.Path, change.After)
			if err != nil {
				return nil, errSecretCoverage
			}
			for _, match := range matches {
				if key == nil {
					key, err = evidenceKey()
					if err != nil {
						return nil, errSecretCoverage
					}
				}
				ev := evidenceFor(key, scope, match)
				location := change.Path
				if location == "" {
					location = fmt.Sprintf("object %d", i+1)
				}
				f := Finding{Rule: "secrets", Message: fmt.Sprintf("possible %s credential in commit %.12s, %s, line %d", ev.Family, change.Commit, location, match.StartLine)}
				if ev.Checksum == "pass" || ev.Family == "private-key" {
					confirmed = append(confirmed, f)
					if len(confirmed) >= maxCandidates {
						return confirmed, nil
					}
					continue
				}
				if _, ok := occurrences[ev.ID]; !ok {
					if len(candidates) == maxCandidates {
						return nil, errSecretCoverage
					}
					candidates = append(candidates, ev)
				}
				if len(occurrences[ev.ID]) < 8 {
					occurrences[ev.ID] = append(occurrences[ev.ID], f)
				}
			}
		}
		if len(confirmed) > 0 {
			return confirmed, nil
		}
		if len(candidates) == 0 {
			return nil, nil
		}
		work, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		var findings []Finding
		for len(candidates) > 0 {
			n := min(maxBatch, len(candidates))
			batch := candidates[:n]
			candidates = candidates[n:]
			var result map[string]string
			if classify != nil {
				result, err = classify(work, batch)
			} else {
				err = errClassification
			}
			valid := err == nil && validResults(batch, result)
			for _, ev := range batch {
				if valid && result[ev.ID] == "example" && ev.Template && ev.Example {
					continue
				}
				findings = append(findings, occurrences[ev.ID]...)
			}
			if !valid {
				findings = append(findings, Finding{Rule: "incomplete", Message: triageFailureMessage(work, err)})
				break
			}
		}
		return findings, nil
	}
}

func validResults(batch []Evidence, results map[string]string) bool {
	if len(batch) != len(results) {
		return false
	}
	for _, ev := range batch {
		switch results[ev.ID] {
		case "block", "review", "example":
		default:
			return false
		}
	}
	return true
}

func triageFailureMessage(ctx context.Context, err error) string {
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded), errors.Is(err, context.DeadlineExceeded):
		return "Secret triage timed out. Retry the check."
	case errors.Is(err, errClassification):
		return "Secret triage requires workspace and repository context. Check the selected organization and repository."
	case errors.Is(err, ErrTriageSession):
		return "Secret triage could not connect. Check your connection and Nullify sign-in."
	case errors.Is(err, ErrTriageSend):
		return "The secret triage request could not be sent. Retry the check."
	case errors.Is(err, ErrTriageReply), err == nil:
		return "Secret triage did not return a complete matching response. Retry the check."
	default:
		return "Secret triage is unavailable. Review the reported credentials and retry."
	}
}
