package localtools

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

type readInput struct {
	FilePath string `json:"file_path"`
	Offset   *int   `json:"offset"`
	Limit    *int   `json:"limit"`
}

type writeInput struct {
	FilePath string `json:"file_path"`
	Content  string `json:"content"`
	Append   bool   `json:"append"`
}

type editInput struct {
	FilePath   string `json:"file_path"`
	OldString  string `json:"old_string"`
	NewString  string `json:"new_string"`
	ReplaceAll bool   `json:"replace_all"`
}

type globInput struct {
	Pattern string `json:"pattern"`
	Path    string `json:"path"`
}

type grepInput struct {
	Pattern     string `json:"pattern"`
	Path        string `json:"path"`
	Glob        string `json:"glob"`
	Type        string `json:"type"`
	OutputMode  string `json:"output_mode"`
	After       *int   `json:"-A"`
	Before      *int   `json:"-B"`
	Context     *int   `json:"-C"`
	LineNumbers *bool  `json:"-n"`
	IgnoreCase  bool   `json:"-i"`
	Multiline   bool   `json:"multiline"`
	HeadLimit   *int   `json:"head_limit"`
	Offset      int    `json:"offset"`
}

type shellInput struct {
	Command     string `json:"command"`
	Description string `json:"description"`
	Timeout     *int   `json:"timeout"`
}

// decodeInput checks that every required field is present and not null, then decodes raw into v and refuses
// unknown fields.
func decodeInput(raw json.RawMessage, required []string, v any) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return fmt.Errorf("%w: the input must be a JSON object", ErrInvalidInput)
	}
	for _, name := range required {
		value, ok := fields[name]
		if !ok || string(value) == "null" {
			return fmt.Errorf("%w: %s is required", ErrInvalidInput, name)
		}
	}
	for name, value := range fields {
		if string(value) == "null" {
			return fmt.Errorf("%w: %s must not be null", ErrInvalidInput, name)
		}
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: %s", ErrInvalidInput, describeDecodeError(err))
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: extra data after the input object", ErrInvalidInput)
	}
	return nil
}

func describeDecodeError(err error) string {
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &typeErr) {
		return fmt.Sprintf("%s must be of type %s", typeErr.Field, jsonTypeName(typeErr.Type.Kind().String()))
	}
	msg := err.Error()
	if field, ok := strings.CutPrefix(msg, "json: unknown field "); ok {
		return "unknown field " + field
	}
	return msg
}

func jsonTypeName(kind string) string {
	switch kind {
	case "int", "int64":
		return "integer"
	case "bool":
		return "boolean"
	default:
		return kind
	}
}

// checkRange returns an error when an optional integer is outside [lo, hi].
func checkRange(name string, v *int, lo, hi int) error {
	if v == nil || (*v >= lo && *v <= hi) {
		return nil
	}
	return fmt.Errorf("%w: %s must be from %d to %d, got %d", ErrInvalidInput, name, lo, hi, *v)
}

// checkSize returns an error when a string is over max bytes.
func checkSize(name, v string, max int) error {
	if len(v) <= max {
		return nil
	}
	return fmt.Errorf("%w: %s is %d bytes; the limit is %d bytes", ErrInvalidInput, name, len(v), max)
}

// checkPath returns an error for an empty path or a path with a NUL byte.
func checkPath(name, p string, required bool) error {
	switch {
	case p == "" && required:
		return fmt.Errorf("%w: %s must not be empty", ErrInvalidInput, name)
	case strings.ContainsRune(p, 0):
		return fmt.Errorf("%w: %s must not contain a NUL byte", ErrInvalidInput, name)
	}
	return checkSize(name, p, maxPathBytes)
}
