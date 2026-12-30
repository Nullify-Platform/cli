package guestcli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"unicode"

	"github.com/spf13/pflag"

	"github.com/nullify-platform/cli/internal/termsafe"
)

const maxInputBytes = 8 << 20

// property is one input of a tool, from the schema of the tool.
type property struct {
	name        string
	kind        string
	item        string
	description string
	enum        []string
	required    bool
}

type schemaNode struct {
	Type        any    `json:"type"`
	Description string `json:"description"`
	Enum        []any  `json:"enum"`
	Items       struct {
		Type any `json:"type"`
	} `json:"items"`
}

// properties returns the inputs of a tool, sorted by name.
func (t Tool) properties() ([]property, error) {
	if len(t.InputSchema) == 0 {
		return nil, nil
	}
	var schema struct {
		Properties map[string]schemaNode `json:"properties"`
		Required   []string              `json:"required"`
	}
	if err := json.Unmarshal(t.InputSchema, &schema); err != nil {
		return nil, fmt.Errorf("%w: read the input schema of %s: %w", ErrFailed, t.Name, err)
	}

	out := make([]property, 0, len(schema.Properties))
	for _, name := range slices.Sorted(maps.Keys(schema.Properties)) {
		node := schema.Properties[name]
		p := property{
			name: name, kind: kindOf(node.Type), item: kindOf(node.Items.Type),
			description: node.Description, required: slices.Contains(schema.Required, name),
		}
		for _, value := range node.Enum {
			p.enum = append(p.enum, fmt.Sprint(value))
		}
		out = append(out, p)
	}
	return out, nil
}

// kindOf returns the JSON type that a schema names, or the first one that is
// not null when it names several. It is empty when the schema names none.
func kindOf(schemaType any) string {
	switch t := schemaType.(type) {
	case string:
		return t
	case []any:
		for _, kind := range t {
			if name, ok := kind.(string); ok && name != "null" {
				return name
			}
		}
	}
	return ""
}

func (p property) usage() string {
	notes := []string{p.kind}
	if p.kind == "" {
		notes = []string{"any"}
	}
	if p.kind == "array" {
		notes = append(notes, "repeat for more")
	}
	if p.required {
		notes = append(notes, "required")
	}
	if len(p.enum) > 0 {
		notes = append(notes, "one of "+strings.Join(p.enum, " | "))
	}
	return strings.TrimSpace(termsafe.Line(p.description) + " [" + termsafe.Line(strings.Join(notes, "; ")) + "]")
}

// set puts the text of one argument into args with the type of the schema.
// A single value of a list input adds to the list.
func (p property) set(args map[string]any, text string) error {
	if p.kind == "array" && !strings.HasPrefix(strings.TrimSpace(text), "[") {
		value, err := convert(p.item, text)
		if err != nil {
			return err
		}
		list, _ := args[p.name].([]any)
		args[p.name] = append(list, value)
		return nil
	}
	value, err := convert(p.kind, text)
	if err != nil {
		return err
	}
	args[p.name] = value
	return nil
}

func convert(kind, text string) (any, error) {
	if kind == "string" {
		return text, nil
	}
	value, err := decodeJSON([]byte(text))
	if kind == "" && err != nil {
		return text, nil
	}
	if err != nil || (kind != "" && !hasKind(kind, value)) {
		return nil, fmt.Errorf("%q is not of type %s", text, kind)
	}
	return value, nil
}

func hasKind(kind string, value any) bool {
	switch v := value.(type) {
	case json.Number:
		_, err := v.Int64()
		return kind == "number" || (kind == "integer" && err == nil)
	case bool:
		return kind == "boolean"
	case map[string]any:
		return kind == "object"
	case []any:
		return kind == "array"
	}
	return false
}

// decodeJSON reads one JSON value and keeps each number as it is written.
func decodeJSON(data []byte) (any, error) {
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("more than one JSON value")
	}
	return value, nil
}

func decodeObject(flag string, data []byte) (map[string]any, error) {
	value, err := decodeJSON(data)
	if err != nil {
		return nil, fmt.Errorf("%w: %s is not valid JSON: %w", ErrInput, flag, err)
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: %s must be a JSON object", ErrInput, flag)
	}
	return object, nil
}

// readInput reads a file, or stdin when path is "-".
func readInput(path string, stdin io.Reader) ([]byte, error) {
	in := stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInput, err)
		}
		defer func() { _ = f.Close() }()
		in = f
	}
	data, err := io.ReadAll(io.LimitReader(in, maxInputBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read %s: %w", ErrInput, path, err)
	}
	if len(data) > maxInputBytes {
		return nil, fmt.Errorf("%w: %s is over %d bytes", ErrInput, path, maxInputBytes)
	}
	return data, nil
}

// applyPairs puts each name=value of --arg into args.
func applyPairs(args map[string]any, properties []property, pairs []string) error {
	for _, pair := range pairs {
		name, text, ok := strings.Cut(pair, "=")
		if !ok || name == "" {
			return fmt.Errorf("%w: --arg takes name=value, not %q", ErrInput, pair)
		}
		i := slices.IndexFunc(properties, func(p property) bool { return p.name == name })
		if i < 0 {
			return fmt.Errorf("%w: the tool has no input %q (inputs: %s)", ErrInput, name, strings.Join(names(properties), ", "))
		}
		if err := properties[i].set(args, text); err != nil {
			return fmt.Errorf("%w: --arg %s: %w", ErrInput, name, err)
		}
	}
	return nil
}

func names(properties []property) []string {
	out := make([]string, 0, len(properties))
	for _, p := range properties {
		out = append(out, p.name)
	}
	return out
}

func requireArguments(args map[string]any, properties []property) error {
	var missing []string
	for _, p := range properties {
		if _, ok := args[p.name]; p.required && !ok {
			missing = append(missing, p.name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%w: missing required input: %s", ErrInput, strings.Join(missing, ", "))
	}
	return nil
}

// argumentValue is a command flag that puts its value into the arguments of
// a tool.
type argumentValue struct {
	property property
	args     map[string]any
	text     string
}

func (v *argumentValue) String() string { return v.text }

func (v *argumentValue) Type() string {
	if v.property.kind == "" {
		return "value"
	}
	return v.property.kind
}

func (v *argumentValue) Set(text string) error {
	v.text = text
	return v.property.set(v.args, text)
}

// sharedFlags are the names that every command reads for itself.
var sharedFlags = []string{"help", "output", "quiet"}

// addArgumentFlags adds one flag for each input of a tool. An input with the
// name of a flag that exists gets the prefix "arg-".
func addArgumentFlags(flags *pflag.FlagSet, properties []property, args map[string]any) {
	for _, p := range properties {
		name := kebab(p.name)
		if slices.Contains(sharedFlags, name) || flags.Lookup(name) != nil {
			name = "arg-" + name
		}
		if flags.Lookup(name) != nil {
			continue
		}
		flag := flags.VarPF(&argumentValue{property: p, args: args}, name, "", p.usage())
		if p.kind == "boolean" {
			flag.NoOptDefVal = "true"
		}
	}
}

// kebab returns the flag spelling of an input name: channelId and channel_id
// are both channel-id.
func kebab(name string) string {
	var b strings.Builder
	lower := false
	for _, r := range name {
		if r == '_' || r == '.' || r == ' ' {
			r = '-'
		}
		if unicode.IsUpper(r) && lower {
			b.WriteByte('-')
		}
		lower = unicode.IsLower(r) || unicode.IsDigit(r)
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}
