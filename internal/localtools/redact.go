package localtools

import (
	"fmt"
	"strings"

	"github.com/nullify-platform/cli/internal/scanfile"
)

// maxWithheldNotes is the most secret locations that the note of a result names.
const maxWithheldNotes = 10

// sendableOutput bounds output, which goes to Nullify, and replaces each secret in it with
// "[secret withheld: <rule-id>]". It adds one note line that names the lines of output where secrets were withheld.
// The note comes after the bound, so it is always sent.
func sendableOutput(output string) string {
	redacted, matches := scanfile.Redact(output)
	if len(matches) == 0 {
		return boundOutput(output)
	}

	locations := make([]string, 0, min(len(matches), maxWithheldNotes))
	for _, m := range matches[:min(len(matches), maxWithheldNotes)] {
		locations = append(locations, fmt.Sprintf("%s at output line %d", m.RuleID, m.Line))
	}
	if more := len(matches) - len(locations); more > 0 {
		locations = append(locations, fmt.Sprintf("%d more", more))
	}
	return appendNote(boundOutput(redacted), fmt.Sprintf("[Nullify withheld %s from this output on the user's computer: %s.]",
		plural(len(matches), "secret", "secrets"), strings.Join(locations, ", ")))
}
