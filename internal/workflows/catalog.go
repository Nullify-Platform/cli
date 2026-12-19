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
	"slices"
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

// Stage is one execution stage in a workflow. When Parallel is true, all Roles in
// the stage run concurrently before the workflow advances to the next stage.
type Stage struct {
	Roles    []string `json:"roles"`
	Parallel bool     `json:"parallel,omitempty"`
}

// Catalog maps agent names to instructions and workflow names to ordered agent names and stages.
type Catalog struct {
	Agents    map[string]string
	Workflows map[string][]string
	Stages    map[string][]Stage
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
			"audit":  {"explorer", "reviewer", "tester"},
		},
		Stages: map[string][]Stage{
			"plan": {
				{Roles: []string{"explorer"}},
				{Roles: []string{"planner"}},
			},
			"review": {
				{Roles: []string{"explorer"}},
				{Roles: []string{"reviewer"}},
				{Roles: []string{"tester"}},
			},
			"audit": {
				{Roles: []string{"explorer", "reviewer", "tester"}, Parallel: true},
			},
		},
	}
}

// WorkflowStages returns the ordered execution stages for name.
func (c Catalog) WorkflowStages(name string) ([]Stage, bool) {
	if stages, ok := c.Stages[name]; ok && len(stages) > 0 {
		out := make([]Stage, len(stages))
		for i, s := range stages {
			out[i] = Stage{Roles: slices.Clone(s.Roles), Parallel: s.Parallel}
		}
		return out, true
	}
	roles, ok := c.Workflows[name]
	if !ok || len(roles) == 0 {
		return nil, false
	}
	stages := make([]Stage, len(roles))
	for i, role := range roles {
		stages[i] = Stage{Roles: []string{role}}
	}
	return stages, true
}

// WorkflowSummary formats the stages of name for display, using "∥" for parallel fan-out and "→" for sequential steps.
func (c Catalog) WorkflowSummary(name string) string {
	stages, ok := c.WorkflowStages(name)
	if !ok {
		return ""
	}
	return FormatStages(stages)
}

// FormatStages formats stages for display, using "∥" for parallel fan-out and "→" for sequential steps.
func FormatStages(stages []Stage) string {
	if len(stages) == 0 {
		return ""
	}
	parts := make([]string, len(stages))
	for i, st := range stages {
		if st.Parallel && len(st.Roles) > 1 {
			joined := strings.Join(st.Roles, " ∥ ")
			if len(stages) > 1 {
				joined = "[" + joined + "]"
			}
			parts[i] = joined
		} else {
			parts[i] = strings.Join(st.Roles, " → ")
		}
	}
	return strings.Join(parts, " → ")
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

func (c *Catalog) addDefinitions(data []byte) error {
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
		wfRaw, err := object[json.RawMessage](raw)
		if err != nil {
			return fmt.Errorf("workflows: %w", err)
		}
		for name, def := range wfRaw {
			if !validName.MatchString(name) {
				return fmt.Errorf("invalid workflow name %q", name)
			}
			if _, exists := c.Workflows[name]; exists {
				return fmt.Errorf("cannot replace built-in workflow %q", name)
			}
			stages, flat, err := parseWorkflowDef(name, def, c.Agents)
			if err != nil {
				return err
			}
			c.Workflows[name] = flat
			c.Stages[name] = stages
		}
	}
	return nil
}

func parseWorkflowDef(name string, raw json.RawMessage, agents map[string]string) ([]Stage, []string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil, fmt.Errorf("workflow %q needs 1 to %d steps", name, maxSteps)
	}

	var stages []Stage
	switch trimmed[0] {
	case '[':
		var items []json.RawMessage
		if err := json.Unmarshal(trimmed, &items); err != nil {
			return nil, nil, fmt.Errorf("workflow %q: %w", name, err)
		}
		for _, item := range items {
			it := bytes.TrimSpace(item)
			if len(it) == 0 {
				return nil, nil, fmt.Errorf("workflow %q contains an empty step", name)
			}
			if it[0] == '"' {
				var role string
				if err := json.Unmarshal(it, &role); err != nil {
					return nil, nil, fmt.Errorf("workflow %q: %w", name, err)
				}
				stages = append(stages, Stage{Roles: []string{role}})
				continue
			}
			stage, err := parseStageObject(name, it)
			if err != nil {
				return nil, nil, err
			}
			stages = append(stages, stage)
		}
	case '{':
		fields, err := object[json.RawMessage](trimmed)
		if err != nil {
			return nil, nil, fmt.Errorf("workflow %q: %w", name, err)
		}
		for k := range fields {
			if k != "stages" && k != "steps" && k != "roles" && k != "parallel" {
				return nil, nil, fmt.Errorf("workflow %q: unknown field %q", name, k)
			}
		}
		var parallel bool
		if rawPar, ok := fields["parallel"]; ok {
			if err := json.Unmarshal(rawPar, &parallel); err != nil {
				return nil, nil, fmt.Errorf("workflow %q: parallel: %w", name, err)
			}
		}
		if rawStages, ok := fields["stages"]; ok {
			if _, hasSteps := fields["steps"]; hasSteps {
				return nil, nil, fmt.Errorf("workflow %q: cannot combine stages and steps", name)
			}
			if _, hasRoles := fields["roles"]; hasRoles {
				return nil, nil, fmt.Errorf("workflow %q: cannot combine stages and roles", name)
			}
			var rawList []json.RawMessage
			if err := json.Unmarshal(rawStages, &rawList); err != nil {
				return nil, nil, fmt.Errorf("workflow %q: stages: %w", name, err)
			}
			for _, item := range rawList {
				it := bytes.TrimSpace(item)
				if len(it) > 0 && it[0] == '"' {
					var role string
					if err := json.Unmarshal(it, &role); err != nil {
						return nil, nil, fmt.Errorf("workflow %q: %w", name, err)
					}
					stages = append(stages, Stage{Roles: []string{role}, Parallel: parallel})
					continue
				}
				st, err := parseStageObject(name, it)
				if err != nil {
					return nil, nil, err
				}
				if parallel {
					st.Parallel = true
				}
				stages = append(stages, st)
			}
		} else {
			stepsKey := "steps"
			rawSteps, ok := fields["steps"]
			if !ok {
				stepsKey = "roles"
				rawSteps = fields["roles"]
			}
			if len(rawSteps) == 0 {
				return nil, nil, fmt.Errorf("workflow %q needs 1 to %d steps", name, maxSteps)
			}
			var roles []string
			if err := json.Unmarshal(rawSteps, &roles); err != nil {
				return nil, nil, fmt.Errorf("workflow %q: %s: %w", name, stepsKey, err)
			}
			if parallel {
				stages = []Stage{{Roles: roles, Parallel: true}}
			} else {
				for _, r := range roles {
					stages = append(stages, Stage{Roles: []string{r}})
				}
			}
		}
	default:
		return nil, nil, fmt.Errorf("workflow %q: expected an array of steps or a workflow object", name)
	}

	var flat []string
	for _, st := range stages {
		if len(st.Roles) == 0 {
			return nil, nil, fmt.Errorf("workflow %q contains an empty stage", name)
		}
		for _, role := range st.Roles {
			if _, exists := agents[role]; !exists {
				return nil, nil, fmt.Errorf("workflow %q refers to unknown agent %q", name, role)
			}
			flat = append(flat, role)
		}
	}
	if len(flat) == 0 || len(flat) > maxSteps {
		return nil, nil, fmt.Errorf("workflow %q needs 1 to %d steps", name, maxSteps)
	}
	return stages, flat, nil
}

func parseStageObject(workflowName string, raw []byte) (Stage, error) {
	fields, err := object[json.RawMessage](raw)
	if err != nil {
		return Stage{}, fmt.Errorf("workflow %q stage: %w", workflowName, err)
	}
	for k := range fields {
		if k != "roles" && k != "steps" && k != "parallel" {
			return Stage{}, fmt.Errorf("workflow %q stage: unknown field %q", workflowName, k)
		}
	}
	var st Stage
	if rawPar, ok := fields["parallel"]; ok {
		if err := json.Unmarshal(rawPar, &st.Parallel); err != nil {
			return Stage{}, fmt.Errorf("workflow %q stage parallel: %w", workflowName, err)
		}
	}
	rawRoles, ok := fields["roles"]
	if !ok {
		rawRoles = fields["steps"]
	}
	if len(rawRoles) == 0 {
		return Stage{}, fmt.Errorf("workflow %q stage needs roles", workflowName)
	}
	if err := json.Unmarshal(rawRoles, &st.Roles); err != nil {
		return Stage{}, fmt.Errorf("workflow %q stage roles: %w", workflowName, err)
	}
	return st, nil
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
