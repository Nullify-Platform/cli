// Package scanfile detects secrets in local files and editor buffers.
package scanfile

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

const (
	detectorClassSecret       = "Secret"
	cweHardcodedCredentials   = "CWE-798"
	severityHigh              = "high"
	messagePrefix             = "Hardcoded secret detected: "
	maxFindingsPerFileDefault = 200
)

// NormalizedFinding describes a secret without its value. Lines and UTF-16
// columns are 1-based. EndColumn includes the last character of the secret.
type NormalizedFinding struct {
	DetectorClass string `json:"detectorClass"`
	Severity      string `json:"severity"`
	File          string `json:"file"`
	StartLine     int    `json:"startLine"`
	EndLine       int    `json:"endLine"`
	StartColumn   int    `json:"startColumn"`
	EndColumn     int    `json:"endColumn"`
	CWE           string `json:"cwe"`
	Message       string `json:"message"`
	Fingerprint   string `json:"fingerprint"`
	// ValueHash is the hash of the secret value, to tell two secrets apart. It is never printed.
	ValueHash [sha256.Size]byte `json:"-"`
}

// ScanContent scans a file or buffer for secrets without network access.
// filePath labels each finding and selects path exclusions. repository is
// part of the fingerprint. Rule names can differ from platform secret types,
// so fingerprints do not guarantee correlation with platform findings.
func ScanContent(content []byte, filePath string, repository string) []NormalizedFinding {
	findings := make([]NormalizedFinding, 0)
	if isLockfilePath(filePath) {
		return findings
	}

	text := string(content)
	lineOffsets := lineStarts(text)
	for _, m := range find(text, lineOffsets, maxFindingsPerFileDefault) {
		startLine := lineOf(lineOffsets, m.start)
		endLine := lineOf(lineOffsets, m.end-1)
		findings = append(findings, NormalizedFinding{
			DetectorClass: detectorClassSecret,
			Severity:      severityHigh,
			File:          filePath,
			StartLine:     startLine + 1,
			EndLine:       endLine + 1,
			StartColumn:   utf16Length(text[lineOffsets[startLine]:m.start]) + 1,
			EndColumn:     utf16Length(text[lineOffsets[endLine]:m.end]),
			CWE:           cweHardcodedCredentials,
			Message:       messagePrefix + m.rule.Title(),
			Fingerprint:   fingerprint(repository, filePath, startLine+1, m.rule.Title()),
			ValueHash:     sha256.Sum256([]byte(text[m.start:m.end])),
		})
	}

	sort.SliceStable(findings, func(i, j int) bool {
		return findings[i].StartLine < findings[j].StartLine
	})
	if len(findings) > maxFindingsPerFileDefault {
		findings = findings[:maxFindingsPerFileDefault]
	}
	return findings
}

func utf16Length(s string) int {
	length := 0
	for _, r := range s {
		length += utf16.RuneLen(r)
	}
	return length
}

func secretSpan(match []int) (start, end int) {
	for i := 2; i+1 < len(match); i += 2 {
		if match[i] >= 0 && match[i+1] >= 0 {
			return match[i], match[i+1]
		}
	}
	return match[0], match[1]
}

func keywordsPresent(lowerLine string, keywords []string) bool {
	if len(keywords) == 0 {
		return true
	}
	for _, kw := range keywords {
		if strings.Contains(lowerLine, strings.ToLower(kw)) {
			return true
		}
	}
	return false
}

func fingerprint(repository, file string, startLine int, secretType string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{
		"secret",
		repository,
		file,
		strconv.Itoa(startLine),
		secretType,
	}, "\x00")))
	return hex.EncodeToString(sum[:])
}
