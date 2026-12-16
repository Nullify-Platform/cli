// Package workflows loads the roles and ordered steps for interactive chat.
package workflows

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/nullify-platform/cli/internal/statefile"
)

const (
	maxFileBytes        = 64 << 10
	maxDefinitions      = 64
	maxInstructionBytes = 4 << 10
	maxSteps            = 6
)

var validName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

// Catalog maps agent names to instructions and workflow names to ordered agent names.
type Catalog struct {
	Agents    map[string]string
	Workflows map[string][]string
}

func builtins() Catalog {
	return Catalog{
		Agents: map[string]string{
			"explorer": "Identify the relevant components, their behavior and dependencies. Cite the evidence and list any gaps.",
			"planner":  "Propose an ordered implementation plan. Identify dependencies, trade-offs, risks and acceptance criteria.",
			"reviewer": "Review the evidence for correctness, regressions and missing safeguards. Prioritize concrete findings and suggest fixes.",
			"tester":   "Design tests for the task and the risks found. Give inputs, expected results and edge cases. Distinguish proposed tests from observed results.",
		},
		Workflows: map[string][]string{
			"plan":   {"explorer", "planner"},
			"review": {"explorer", "reviewer", "tester"},
		},
	}
}

// Load reads workflows.json from the user's state directory. An empty directory
// name or a missing file selects the built-in catalog.
func Load(stateDir string) (Catalog, error) {
	if stateDir == "" {
		return builtins(), nil
	}
	path := filepath.Join(stateDir, "workflows.json")
	data, err := statefile.Read(path, maxFileBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return builtins(), nil
	}
	if err != nil {
		return Catalog{}, fmt.Errorf("read workflow definitions: %w", err)
	}

	c := builtins()
	if err := c.addDefinitions(data); err != nil {
		return Catalog{}, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

func (c Catalog) addDefinitions(data []byte) error {
	if !utf8.Valid(data) {
		return fmt.Errorf("expected UTF-8 JSON")
	}
	fields, err := object[json.RawMessage](data)
	if err != nil {
		return err
	}
	for field := range fields {
		if field != "agents" && field != "workflows" {
			return fmt.Errorf("unknown field %q", field)
		}
	}

	if raw, ok := fields["agents"]; ok {
		agents, err := object[string](raw)
		if err != nil {
			return fmt.Errorf("agents: %w", err)
		}
		for name, instruction := range agents {
			if !validName.MatchString(name) {
				return fmt.Errorf("invalid agent name %q", name)
			}
			if _, exists := c.Agents[name]; exists {
				return fmt.Errorf("cannot replace built-in agent %q", name)
			}
			if strings.TrimSpace(instruction) == "" || len(instruction) > maxInstructionBytes {
				return fmt.Errorf("agent %q needs instructions of 1 to %d bytes", name, maxInstructionBytes)
			}
			for _, r := range instruction {
				if unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t' {
					return fmt.Errorf("agent %q contains a control character", name)
				}
			}
			c.Agents[name] = instruction
		}
	}

	if raw, ok := fields["workflows"]; ok {
		workflows, err := object[[]string](raw)
		if err != nil {
			return fmt.Errorf("workflows: %w", err)
		}
		for name, steps := range workflows {
			if !validName.MatchString(name) {
				return fmt.Errorf("invalid workflow name %q", name)
			}
			if _, exists := c.Workflows[name]; exists {
				return fmt.Errorf("cannot replace built-in workflow %q", name)
			}
			if len(steps) == 0 || len(steps) > maxSteps {
				return fmt.Errorf("workflow %q needs 1 to %d steps", name, maxSteps)
			}
			for _, role := range steps {
				if _, exists := c.Agents[role]; !exists {
					return fmt.Errorf("workflow %q refers to unknown agent %q", name, role)
				}
			}
			c.Workflows[name] = steps
		}
	}
	return nil
}

func object[T any](data []byte) (map[string]T, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, fmt.Errorf("expected a JSON object")
	}
	values := make(map[string]T)
	for dec.More() {
		if len(values) >= maxDefinitions {
			return nil, fmt.Errorf("more than %d definitions", maxDefinitions)
		}
		key, err := dec.Token()
		if err != nil {
			return nil, err
		}
		name, ok := key.(string)
		if !ok {
			return nil, fmt.Errorf("expected a JSON object key")
		}
		if _, exists := values[name]; exists {
			return nil, fmt.Errorf("duplicate key %q", name)
		}
		var value T
		if err := dec.Decode(&value); err != nil {
			return nil, fmt.Errorf("%q: %w", name, err)
		}
		values[name] = value
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("unexpected data after the JSON object")
	}
	return values, nil
}
