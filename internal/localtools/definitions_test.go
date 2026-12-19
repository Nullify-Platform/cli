package localtools

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/charmbracelet/x/exp/golden"
	"github.com/stretchr/testify/require"
)

var goldenEnv = Env{Root: "/home/dev/project", Cwd: "/home/dev/project", Home: "/home/dev", OS: "linux", Arch: "amd64"}

func TestDefinitionsGolden(t *testing.T) {
	data, err := json.MarshalIndent(Definitions(goldenEnv), "", "  ")
	require.NoError(t, err)

	golden.RequireEqual(t, append(data, '\n'))
}

func TestDefinitionsNames(t *testing.T) {
	tests := []struct {
		os   string
		want []string
	}{
		{os: "linux", want: []string{"read", "write", "edit", "glob", "grep", "shell"}},
		{os: "darwin", want: []string{"read", "write", "edit", "glob", "grep", "shell"}},
		{os: "windows", want: []string{"read", "write", "edit", "glob", "grep"}},
	}
	for _, tt := range tests {
		t.Run(tt.os, func(t *testing.T) {
			env := goldenEnv
			env.OS = tt.os
			var names []string
			for _, d := range Definitions(env) {
				names = append(names, d.Name)
			}

			require.Equal(t, tt.want, names)
		})
	}
}

// The server accepts at most 16 tools, names matching ^[a-z][a-z0-9_]{0,39}$, descriptions up to 2048 bytes,
// schemas up to 8 KiB, 32 KiB in total, and only these schema keywords. The CLI uses a narrower keyword set.
var (
	serverToolName    = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)
	allowedSchemaKeys = map[string]bool{
		"type": true, "description": true, "enum": true, "properties": true, "required": true, "items": true,
		"additionalProperties": true,
	}
)

func TestDefinitionsFitServerLimits(t *testing.T) {
	envs := []Env{
		goldenEnv,
		{Root: "/a", Cwd: "/a/very/long/working/directory/path/that/users/may/have/on/their/machine/for/a/large/checkout", Home: "/home/u", OS: "darwin", Arch: "arm64"},
		{Root: "/w", Cwd: "/w/" + strings.Repeat("deep-monorepo-folder/", 200), Home: "/home/u", OS: "linux", Arch: "amd64"},
	}
	for _, env := range envs {
		t.Run(env.OS, func(t *testing.T) {
			defs := Definitions(env)
			whole, err := json.Marshal(defs)
			require.NoError(t, err)

			require.LessOrEqual(t, len(defs), 16)
			require.LessOrEqual(t, len(whole), 32<<10)
			for _, d := range defs {
				require.Regexp(t, serverToolName, d.Name)
				require.LessOrEqual(t, len(d.Description), 2048, d.Name)
				require.LessOrEqual(t, len(d.InputSchema), 8<<10, d.Name)
				var schema any
				require.NoError(t, json.Unmarshal(d.InputSchema, &schema))
				require.Equal(t, []string(nil), schemaProblems(schema, "", false), d.Name)
			}
		})
	}
}

// schemaProblems lists keywords outside the allowed set and values of the wrong kind. Inside "properties" the keys
// are property names, not keywords.
func schemaProblems(node any, at string, inProperties bool) []string {
	obj, ok := node.(map[string]any)
	if !ok {
		return []string{at + ": not an object"}
	}
	var problems []string
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := obj[k]
		path := at + "/" + k
		if inProperties {
			problems = append(problems, schemaProblems(v, path, false)...)
			continue
		}
		if !allowedSchemaKeys[k] {
			problems = append(problems, path+": keyword not allowed")
			continue
		}
		problems = append(problems, keywordProblems(k, v, path)...)
	}
	return problems
}

func keywordProblems(k string, v any, path string) []string {
	switch k {
	case "type", "description":
		if _, ok := v.(string); !ok {
			return []string{path + ": must be a string"}
		}
	case "enum", "required":
		list, ok := v.([]any)
		if !ok {
			return []string{path + ": must be a list"}
		}
		for i, item := range list {
			if _, ok := item.(string); !ok {
				return []string{fmt.Sprintf("%s/%d: must be a string", path, i)}
			}
		}
	case "additionalProperties":
		if _, ok := v.(bool); !ok {
			return []string{path + ": must be a boolean"}
		}
	case "properties":
		return schemaProblems(v, path, true)
	case "items":
		return schemaProblems(v, path, false)
	}
	return nil
}

func TestSchemaProblemsCatchesForbiddenKeywords(t *testing.T) {
	tests := []struct {
		name   string
		schema string
		want   []string
	}{
		{name: "allowed", schema: `{"type":"object","properties":{"a":{"type":"string","enum":["x"]}},"required":["a"],"additionalProperties":false}`},
		{name: "range keyword", schema: `{"type":"object","properties":{"a":{"type":"integer","minimum":1}}}`,
			want: []string{"/properties/a/minimum: keyword not allowed"}},
		{name: "ref keyword", schema: `{"$ref":"#/x"}`, want: []string{"/$ref: keyword not allowed"}},
		{name: "type list", schema: `{"type":["string","null"]}`, want: []string{"/type: must be a string"}},
		{name: "schema for additional properties", schema: `{"additionalProperties":{}}`,
			want: []string{"/additionalProperties: must be a boolean"}},
		{name: "enum of numbers", schema: `{"enum":[1]}`, want: []string{"/enum/0: must be a string"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var schema any
			require.NoError(t, json.Unmarshal([]byte(tt.schema), &schema))

			require.Equal(t, tt.want, schemaProblems(schema, "", false))
		})
	}
}

func TestDefinitionsWithPrefixBareNames(t *testing.T) {
	defs := DefinitionsWithPrefix(goldenEnv, "")
	require.Len(t, defs, 6)
	for _, d := range defs {
		require.NotContains(t, d.Description, "local_", "bare definitions for %s must not reference local_* names", d.Name)
	}
	require.Contains(t, defs[0].Description, "edit's old_string")
	require.Contains(t, defs[0].Description, "Use glob to list files.")
	require.Contains(t, defs[1].Description, "read all of it with read")
	require.Contains(t, defs[2].Description, "Read the file with read")
	require.Contains(t, defs[3].Description, "Use grep to search file contents.")
	require.Contains(t, defs[4].Description, "Do not run grep or rg with shell.")
	require.Contains(t, defs[5].Description, "read, not cat")
}
