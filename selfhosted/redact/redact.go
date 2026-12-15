// Package redact removes credentials from the output of the selfhosted
// commands before a person or a tool reads it.
package redact

import "github.com/nullify-platform/cli/selfhosted/internal/redact"

// Text returns text with its structured and labelled credentials masked.
// JSON text stays JSON: the values of credential fields are masked.
func Text(text string) string {
	return redact.Text(text)
}
