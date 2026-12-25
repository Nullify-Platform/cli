// Package settings reads and changes the settings of an organization, one section at a time.
//
// A change starts from the stored values, so a setting that a person did not name keeps its value.
package settings

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/nullify-platform/cli/internal/api"
)

var (
	// ErrUnknownSection reports a section name that does not exist.
	ErrUnknownSection = errors.New("unknown settings section")

	// ErrUnknownSetting reports a setting that the section does not have.
	ErrUnknownSetting = errors.New("unknown setting")

	// ErrInvalidValue reports a value that the setting does not take.
	ErrInvalidValue = errors.New("invalid value")

	// ErrLocked reports a setting that the organization cannot change.
	ErrLocked = errors.New("setting is locked")

	// ErrUnreadable reports a settings response without the expected content.
	ErrUnreadable = errors.New("unreadable settings response")
)

// Kind is the type of value that a setting takes.
type Kind string

// The kinds of a setting value.
const (
	Bool   Kind = "true or false"
	Int    Kind = "whole number"
	Number Kind = "number"
	Text   Kind = "text"
	List   Kind = "comma-separated list"
	JSON   Kind = "JSON"
)

// Setting is one setting and its stored value.
type Setting struct {
	Section    string   `json:"section"`
	Key        string   `json:"key"`
	Value      any      `json:"value"`
	Kind       Kind     `json:"kind"`
	Choices    []string `json:"choices,omitempty"`
	Help       string   `json:"help"`
	Locked     bool     `json:"locked,omitempty"`
	LockReason string   `json:"lockReason,omitempty"`

	clearable bool
	writeOnly bool
	secret    bool
	source    string
}

// Assignment is a new value for a setting, as a person wrote it.
type Assignment struct {
	Key   string
	Value string
}

// Change is one setting before and after a write.
type Change struct {
	Key    string `json:"key"`
	Before any    `json:"before"`
	After  any    `json:"after"`

	value any
}

// Request is one API call of a plan.
type Request struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	Body   any    `json:"body"`
}

// Plan is the set of changes and the API calls that make them. A plan with no
// changes has no requests.
type Plan struct {
	Section  string    `json:"section"`
	Changes  []Change  `json:"changes"`
	Requests []Request `json:"requests"`

	// Secret reports that a request holds a value that must not be shown.
	Secret bool `json:"-"`
}

// Snapshot holds the settings of a section as they were read.
type Snapshot struct {
	Section  Section
	Settings []Setting

	document map[string]any
}

// Lookup returns the section with this name.
func Lookup(name string) (Section, error) {
	for _, s := range Sections {
		if normalized(s.Name) == normalized(name) {
			return s, nil
		}
	}
	return Section{}, fmt.Errorf("%w %q, expected one of: %s", ErrUnknownSection, name, strings.Join(Names(), ", "))
}

// Names returns the name of every section.
func Names() []string {
	names := make([]string, len(Sections))
	for i, s := range Sections {
		names[i] = s.Name
	}
	return names
}

// Read gets the stored settings of a section.
func Read(ctx context.Context, c *api.Client, s Section) (Snapshot, error) {
	var raw json.RawMessage
	if err := c.DoJSON(ctx, http.MethodGet, s.readPath, nil, nil, &raw); err != nil {
		return Snapshot{}, fmt.Errorf("read %s settings: %w", s.Name, err)
	}

	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var document map[string]any
	if err := decoder.Decode(&document); err != nil {
		return Snapshot{}, fmt.Errorf("%w: %s", ErrUnreadable, s.Name)
	}

	settings, err := s.settings(document)
	if err != nil {
		return Snapshot{}, fmt.Errorf("read %s settings: %w", s.Name, err)
	}
	for i := range settings {
		settings[i].Section = s.Name
	}
	return Snapshot{Section: s, Settings: settings, document: document}, nil
}

// Get returns one setting of the snapshot.
func (s Snapshot) Get(key string) (Setting, error) {
	keys := make([]string, len(s.Settings))
	for i, setting := range s.Settings {
		if normalized(setting.Key) == normalized(key) {
			return setting, nil
		}
		keys[i] = setting.Key
	}
	return Setting{}, fmt.Errorf("%w %q in section %s, expected one of: %s", ErrUnknownSetting, key, s.Section.Name, strings.Join(keys, ", "))
}

// Plan works out the API calls that give the settings their new values.
func (s Snapshot) Plan(assignments []Assignment) (Plan, error) {
	plan := Plan{Section: s.Section.Name, Changes: []Change{}, Requests: []Request{}}
	seen := map[string]bool{}
	for _, a := range assignments {
		setting, err := s.Get(a.Key)
		if err != nil {
			return Plan{}, err
		}
		if seen[setting.Key] {
			return Plan{}, fmt.Errorf("%w: %s is set twice", ErrInvalidValue, setting.Key)
		}
		seen[setting.Key] = true

		value, err := setting.parse(a.Value)
		if err != nil {
			return Plan{}, err
		}
		if !setting.writeOnly && sameValue(setting.Value, value) {
			continue
		}
		if setting.Locked {
			return Plan{}, fmt.Errorf("%w: %s: %s", ErrLocked, setting.Key, setting.LockReason)
		}
		change := Change{Key: setting.Key, Before: setting.Value, After: value, value: value}
		if setting.secret {
			change.After = "(hidden)"
			plan.Secret = true
		}
		plan.Changes = append(plan.Changes, change)
	}
	if len(plan.Changes) == 0 {
		return plan, nil
	}

	requests, err := s.Section.requests(s.document, plan.Changes)
	if err != nil {
		return Plan{}, err
	}
	plan.Requests = requests
	return plan, nil
}

// Apply sends the requests of a plan in order and stops at the first failure.
func Apply(ctx context.Context, c *api.Client, plan Plan) error {
	for i, r := range plan.Requests {
		if err := c.DoJSON(ctx, r.Method, r.Path, nil, r.Body, nil); err != nil {
			if i > 0 {
				return fmt.Errorf("save %s settings, %d of %d changes were saved: %w", plan.Section, i, len(plan.Requests), err)
			}
			return fmt.Errorf("save %s settings: %w", plan.Section, err)
		}
	}
	return nil
}

func (s Setting) parse(raw string) (any, error) {
	text := strings.TrimSpace(raw)
	if s.Kind == Text && len(s.Choices) == 0 {
		return raw, nil
	}
	if text == "" && s.clearable {
		return nil, nil
	}

	switch s.Kind {
	case Bool:
		return s.parseBool(text)
	case Int:
		n, err := strconv.Atoi(text)
		if err != nil {
			return nil, s.invalid(raw)
		}
		return json.Number(strconv.Itoa(n)), nil
	case Number:
		f, err := strconv.ParseFloat(text, 64)
		if err != nil {
			return nil, s.invalid(raw)
		}
		return json.Number(strconv.FormatFloat(f, 'f', -1, 64)), nil
	case List:
		return s.parseList(text, raw)
	case JSON:
		return s.parseJSON(text, raw)
	default:
		return s.choice(text, raw)
	}
}

func (s Setting) parseBool(text string) (any, error) {
	switch strings.ToLower(text) {
	case "true", "on", "yes":
		return true, nil
	case "false", "off", "no":
		return false, nil
	default:
		return nil, s.invalid(text)
	}
}

func (s Setting) parseList(text, raw string) (any, error) {
	items := []any{}
	for item := range strings.SplitSeq(text, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if len(s.Choices) > 0 {
			value, err := s.choice(item, raw)
			if err != nil {
				return nil, err
			}
			items = append(items, value)
			continue
		}
		items = append(items, item)
	}
	return items, nil
}

func (s Setting) parseJSON(text, raw string) (any, error) {
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil || decoder.More() {
		return nil, s.invalid(raw)
	}
	return value, nil
}

func (s Setting) choice(text, raw string) (any, error) {
	i := slices.IndexFunc(s.Choices, func(c string) bool { return strings.EqualFold(c, text) })
	if i < 0 {
		return nil, s.invalid(raw)
	}
	return s.Choices[i], nil
}

func (s Setting) invalid(raw string) error {
	expected := string(s.Kind)
	if len(s.Choices) > 0 {
		expected = strings.Join(s.Choices, ", ")
	}
	return fmt.Errorf("%w %q for %s, expected %s", ErrInvalidValue, raw, s.Key, expected)
}

// sameValue compares two decoded JSON values. An absent list and an empty one
// are the same, and so are 7 and 7.0.
func sameValue(a, b any) bool {
	if isEmpty(a) && isEmpty(b) {
		return true
	}
	x, xIsNumber := a.(json.Number)
	y, yIsNumber := b.(json.Number)
	if xIsNumber && yIsNumber {
		left, errLeft := x.Float64()
		right, errRight := y.Float64()
		return errLeft == nil && errRight == nil && left == right
	}
	return reflect.DeepEqual(a, b)
}

func isEmpty(v any) bool {
	switch v := v.(type) {
	case nil:
		return true
	case string:
		return v == ""
	case []any:
		return len(v) == 0
	default:
		return false
	}
}

func normalized(name string) string {
	return strings.ToLower(strings.NewReplacer("-", "", "_", "").Replace(strings.TrimSpace(name)))
}
