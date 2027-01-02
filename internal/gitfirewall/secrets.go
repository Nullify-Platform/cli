package gitfirewall

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nullify-platform/cli/internal/secretscan/engine"
	"github.com/nullify-platform/cli/internal/secretscan/engine/rules"
	"github.com/nullify-platform/cli/internal/statefile"
)

const detectorRevision = "nullify-credentials-v1"
const maxCandidates = 128
const referenceAudit = "typescript-reference"

// possibleSecret is the rule of a match that only looks like a credential, such as a password in a test. It warns, and a
// person decides.
const possibleSecret = "possible-secret"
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

// publishedExamples are the credentials that AWS prints in its own documentation. They open nothing.
var publishedExamples = []string{
	"AKIAIOSFODNN7EXAMPLE",
	"AKIAI44QH8DHBEXAMPLE",
	"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
	"je7MtGbClwBF/2Zp9Utk/h3yCo8nvbEXAMPLEKEY",
}

// defaultPasswords are the passwords that local databases and queues start with.
var defaultPasswords = []string{"admin", "guest", "mysql", "password", "postgres", "root", "test"}

// localHost matches one host at the start of the text: a loopback address or a name without a domain, such as a Compose
// service. A list of hosts, a numeric address and a host parameter do not match.
var localHost = regexp.MustCompile("^(?:127\\.0\\.0\\.1|\\[::1\\]|[A-Za-z][A-Za-z0-9_-]*)(?::[0-9]+)?(?:/[A-Za-z0-9_-]*)?(?:\\?(?:sslmode|charset|parseTime|retryWrites)=[A-Za-z0-9_-]*)?(?:[\"'`\\s]|$)")

// sourceExtensions are the files in which an unquoted value is an expression, not text.
var sourceExtensions = []string{".cs", ".go", ".java", ".js", ".jsx", ".kt", ".mjs", ".py", ".rb", ".rs", ".swift", ".ts", ".tsx"}

// memberExpression matches a whole assignment of an unquoted member expression, such as token := login.RefreshToken.
var memberExpression = regexp.MustCompile("^[^\\w\"'`]?[\\w.-]+[ \\t]*(?::=|=|:)[ \\t]*[A-Za-z_]+(?:\\.[A-Za-z_]+)+[\\s,;})\\]]?$")

// knownPublic reports whether a match is not a secret: a published example, a member expression in source code, or a
// default password that the content uses only in URLs of local hosts.
func knownPublic(file string, content []byte, match engine.Match) bool {
	if slices.Contains(publishedExamples, match.Secret) {
		return true
	}
	if match.RuleID == "generic-credential-assignment" {
		return !match.Encoded && slices.Contains(sourceExtensions, path.Ext(file)) && memberExpression.MatchString(match.Match) && !commentLine(file, content, match.StartLine)
	}
	if match.RuleID != "url-embedded-credentials" || match.Encoded || !slices.Contains(defaultPasswords, match.Secret) {
		return false
	}
	_, rest, found := bytes.Cut(content, []byte(match.Match))
	if !found {
		return false
	}
	for found {
		if !localHost.Match(rest) {
			return false
		}
		_, rest, found = bytes.Cut(rest, []byte(match.Match))
	}
	return true
}

// commentLine reports whether the numbered line of a source file is a comment, in which a value is text.
func commentLine(file string, content []byte, number int) bool {
	lines := bytes.Split(content, []byte("\n"))
	if number < 1 || number > len(lines) {
		return true
	}
	line := bytes.TrimSpace(lines[number-1])
	if ext := path.Ext(file); ext == ".py" || ext == ".rb" {
		return bytes.HasPrefix(line, []byte("#"))
	}
	return bytes.HasPrefix(line, []byte("//")) || bytes.HasPrefix(line, []byte("/*")) || bytes.HasPrefix(line, []byte("* "))
}

const (
	// largeFile is the size from which only the lines near a change are scanned first.
	largeFile = 256 << 10
	// changeContext is the number of lines to keep around a changed line. Most private keys have fewer lines.
	changeContext = 100
	// gap is the text of a line that is left out. It shows a match that runs across such a line.
	gap = "\x01"
)

// newMatches scans a changed file. It returns the matches, the content that they are from, and the secrets that the file
// held before. A scan of a large generated file takes many seconds, so it scans the lines near the change first. That
// result is final when each match is complete and the old file does not have its text. Otherwise a full scan decides.
func newMatches(ctx context.Context, ruleset *engine.Ruleset, change Change) (matches []engine.Match, content []byte, before map[string]bool, err error) {
	if near := nearChanges(change); near != nil {
		matches, err = ruleset.ScanContext(ctx, change.Path, near)
		unsure := func(m engine.Match) bool {
			return m.Encoded || strings.Contains(m.Match, gap) || bytes.Contains(change.Before, []byte(m.Secret))
		}
		if err == nil && !slices.ContainsFunc(matches, unsure) {
			return matches, near, nil, nil
		}
	}

	matches, err = ruleset.ScanContext(ctx, change.Path, change.After)
	if err != nil {
		return nil, nil, nil, err
	}
	return matches, change.After, knownSecrets(ctx, ruleset, change, len(matches) > 0), nil
}

// nearChanges returns a large text file with only the lines near a change. A line is changed when the old file does not
// have it after the same line, so a deletion counts too. The other lines hold no text, so the line numbers stay the same.
// It returns nil for a file that needs a full scan, such as one in which most of the text is near a change.
func nearChanges(change Change) []byte {
	if len(change.After) < largeFile || len(change.Before) == 0 || bytes.IndexByte(change.After, 0) >= 0 {
		return nil
	}
	old := make(map[string]struct{})
	previous := ""
	for line := range bytes.SplitSeq(change.Before, []byte("\n")) {
		old[previous+"\n"+string(line)] = struct{}{}
		previous = string(line)
	}

	lines := bytes.Split(change.After, []byte("\n"))
	keep := make([]bool, len(lines))
	next, size := 0, 0
	previous = ""
	for i, line := range lines {
		_, same := old[previous+"\n"+string(line)]
		previous = string(line)
		if same {
			continue
		}
		for next = max(next, i-changeContext); next < min(len(lines), i+changeContext+1); next++ {
			keep[next] = true
			size += len(lines[next])
		}
	}
	if size > len(change.After)/2 {
		return nil
	}

	for i := range lines {
		if !keep[i] {
			lines[i] = []byte(gap)
		}
	}
	return bytes.Join(lines, []byte("\n"))
}

// knownSecrets returns the secrets that the file held before the change. The commit that added them is the one to report.
// When the old content cannot be scanned, it returns none, and the check reports every match.
func knownSecrets(ctx context.Context, ruleset *engine.Ruleset, change Change, needed bool) map[string]bool {
	if !needed || len(change.Before) == 0 {
		return nil
	}
	matches, err := ruleset.ScanContext(ctx, change.Path, change.Before)
	if err != nil {
		return nil
	}
	known := make(map[string]bool, len(matches))
	for _, match := range matches {
		if !match.TypeScriptReference && !knownPublic(change.Path, change.Before, match) {
			known[match.Secret] = true
		}
	}
	return known
}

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
	file := filepath.Join(home, ".nullify", "push-evidence.key")
	var key []byte
	err = statefile.WithLock(file, func() error {
		data, readErr := statefile.Read(file, 32)
		if errors.Is(readErr, os.ErrNotExist) {
			data = make([]byte, 32)
			_, _ = rand.Read(data)
			if err := statefile.Replace(file, data, 32); err != nil {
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

// SecretCheck scans every outgoing object supplied by the history walker. It asks classify only about variable
// references, because its answer does not change any other finding.
func SecretCheck(scope string, classify Classifier) Check {
	return func(ctx context.Context, changes []Change) ([]Finding, error) {
		ruleset, err := compileCredentials()
		if err != nil {
			return nil, errSecretCoverage
		}
		var key []byte
		var candidates []Evidence
		occurrences := make(map[string][]Finding)
		var confirmed, reported, possible, references []Finding
		for i, change := range changes {
			if err := ctx.Err(); err != nil {
				return slices.Concat(confirmed, reported, possible), errSecretCoverage
			}
			if change.NewOID == "" {
				continue
			}
			matches, content, before, err := newMatches(ctx, ruleset, change)
			if err != nil {
				return slices.Concat(confirmed, reported, possible), errSecretCoverage
			}
			for _, match := range matches {
				if match.TypeScriptReference {
					if len(references) < maxCandidates {
						references = append(references, Finding{Rule: referenceAudit, Message: fmt.Sprintf("likely TypeScript reference in commit %.12s, %s, line %d", change.Commit, change.Path, match.StartLine)})
					}
					continue
				}
				if before[match.Secret] || knownPublic(change.Path, content, match) {
					continue
				}
				ev := evidenceFor(key, scope, match)
				location := change.Path
				if location == "" {
					location = fmt.Sprintf("object %d", i+1)
				}
				place := fmt.Sprintf("%s credential in commit %.12s, %s, line %d", ev.Family, change.Commit, location, match.StartLine)
				f := Finding{Rule: "secrets", Message: place}
				if match.Confidence != engine.ConfidenceHigh && ev.Checksum != "pass" {
					f = Finding{Rule: possibleSecret, Message: "possible " + place}
				}
				if ev.Checksum == "pass" || ev.Family == "private-key" {
					confirmed = append(confirmed, f)
					if len(confirmed) >= maxCandidates {
						return confirmed, nil
					}
					continue
				}
				if !ev.Template && f.Rule == possibleSecret {
					if len(possible) < maxCandidates {
						possible = append(possible, f)
					}
					continue
				}
				if !ev.Template {
					reported = append(reported, f)
					if len(reported) >= maxCandidates {
						return slices.Concat(confirmed, reported, possible), nil
					}
					continue
				}
				if key == nil {
					key, err = evidenceKey()
					if err != nil {
						return slices.Concat(confirmed, reported, possible, []Finding{f}), errSecretCoverage
					}
				}
				ev = evidenceFor(key, scope, match)
				if _, ok := occurrences[ev.ID]; !ok {
					if len(candidates) == maxCandidates {
						return slices.Concat(confirmed, reported, possible, []Finding{f}), errSecretCoverage
					}
					candidates = append(candidates, ev)
				}
				if len(occurrences[ev.ID]) < 8 {
					occurrences[ev.ID] = append(occurrences[ev.ID], f)
				}
			}
		}
		reported = slices.Concat(reported, possible, references)
		if len(confirmed) > 0 {
			return append(confirmed, possible...), nil
		}
		if len(candidates) == 0 {
			return reported, nil
		}
		work, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		findings := reported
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
	case errors.Is(ctx.Err(), context.Canceled), errors.Is(err, context.Canceled):
		return "Secret triage was canceled."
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

// CheckLocalSecrets reports the secrets that the updates add. It uses the rules on this computer and no policy.
func CheckLocalSecrets(ctx context.Context, dir string, updates []Update) Decision {
	return localSecretsPolicy.Evaluate(ctx, dir, "", updates, SecretCheck("", nil), nil)
}

// CheckLocalMessage reports the secrets in a commit message. It uses the rules on this computer and no policy.
func CheckLocalMessage(ctx context.Context, message []byte) Decision {
	return localSecretsPolicy.EvaluateCommitMessage(ctx, message, SecretCheck("", nil))
}

// CheckLocalStaged reports the secrets in the staged changes. It uses the rules on this computer and no policy.
func CheckLocalStaged(ctx context.Context, dir string) Decision {
	return localSecretsPolicy.EvaluateStaged(ctx, dir, SecretCheck("", nil), nil)
}

var localSecretsPolicy = Policy{Secrets: Block}.ForPersonalDevice()
