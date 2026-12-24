package permissions

import (
	"fmt"
	"strings"
)

// String returns the rule family name used in settings files.
func (k ToolKind) String() string {
	switch k {
	case ToolRead:
		return "Read"
	case ToolEdit:
		return "Edit"
	case ToolBash:
		return "Bash"
	case ToolSelfhosted:
		return "Selfhosted"
	case ToolBrowser:
		return "Browser"
	default:
		return fmt.Sprintf("ToolKind(%d)", int(k))
	}
}

// String returns the rule as written in settings files, for example Bash(go test *).
func (r Rule) String() string {
	if r.Specifier == "" {
		return r.Tool.String()
	}
	return r.Tool.String() + "(" + r.Specifier + ")"
}

// String returns the name of the source.
func (s Source) String() string {
	switch s {
	case SourceNullify:
		return "nullify"
	case SourceUser:
		return "user"
	case SourceProject:
		return "project"
	case SourceLocal:
		return "local"
	case SourceSession:
		return "session"
	case SourceManaged:
		return "managed"
	default:
		return fmt.Sprintf("Source(%d)", int(s))
	}
}

// String returns the name of the behavior.
func (b Behavior) String() string {
	switch b {
	case Deny:
		return "deny"
	case Ask:
		return "ask"
	case Allow:
		return "allow"
	default:
		return fmt.Sprintf("Behavior(%d)", int(b))
	}
}

var toolNames = map[string]ToolKind{
	"Read":  ToolRead,
	"Edit":  ToolEdit,
	"Write": ToolEdit,
	"Bash":  ToolBash,
}

// parseRule parses Tool or Tool(specifier). Write is an alias of Edit, and the legacy Bash form "cmd:*" is the same
// as "cmd *".
func parseRule(s string) (Rule, error) {
	s = strings.TrimSpace(s)
	name, spec, hasSpec := strings.Cut(s, "(")
	if hasSpec {
		if !strings.HasSuffix(spec, ")") {
			return Rule{}, fmt.Errorf("%w: %q has no closing parenthesis", ErrInvalidRule, s)
		}
		spec = strings.TrimSpace(strings.TrimSuffix(spec, ")"))
		if spec == "" {
			return Rule{}, fmt.Errorf("%w: %q has an empty specifier", ErrInvalidRule, s)
		}
	}
	tool, ok := toolNames[name]
	if !ok {
		return Rule{}, fmt.Errorf("%w: %q: unknown tool %q (use Read, Edit or Bash)", ErrInvalidRule, s, name)
	}
	if tool == ToolBash && strings.HasSuffix(spec, ":*") {
		spec = strings.TrimSuffix(spec, ":*") + " *"
	}
	r := Rule{Tool: tool, Specifier: spec}
	if err := validateRule(r); err != nil {
		return Rule{}, err
	}
	return r, nil
}

// validateRule checks that the specifier of r compiles.
func validateRule(r Rule) error {
	switch r.Tool {
	case ToolBash:
		if r.Specifier == "" {
			return nil
		}
		if _, err := compileBashPattern(r.Specifier); err != nil {
			return fmt.Errorf("%w: %q: %w", ErrInvalidRule, r.String(), err)
		}
		return nil
	case ToolRead, ToolEdit:
		if err := validatePathSpec(r.Specifier); err != nil {
			return fmt.Errorf("%w: %q: %w", ErrInvalidRule, r.String(), err)
		}
		return nil
	default:
		return fmt.Errorf("%w: unknown tool kind %d", ErrInvalidRule, int(r.Tool))
	}
}
