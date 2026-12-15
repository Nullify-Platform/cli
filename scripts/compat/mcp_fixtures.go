package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"slices"

	"github.com/google/jsonschema-go/jsonschema"
	mcpgo "github.com/mark3labs/mcp-go/mcp"

	climcp "github.com/nullify-platform/cli/internal/mcp"
)

type mcpReadFixtures map[string]map[string]any

func loadMCPReadFixtures(path string) (mcpReadFixtures, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot open MCP read fixtures")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err != nil || len(data) > 1<<20 {
		return nil, errors.New("invalid MCP read fixtures JSON")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	var fixtures mcpReadFixtures
	if err := dec.Decode(&fixtures); err != nil || fixtures == nil {
		return nil, errors.New("invalid MCP read fixtures JSON")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("invalid MCP read fixtures JSON")
	}
	return fixtures, nil
}

func validateMCPReadFixtures(fixtures mcpReadFixtures, snapshot []climcp.ToolEntry, served map[string]mcpgo.Tool) error {
	annotations := make(map[string]string, len(snapshot))
	for _, entry := range snapshot {
		annotations[entry.Name] = entry.Annotation
	}
	for _, name := range slices.Sorted(maps.Keys(fixtures)) {
		args := fixtures[name]
		tool, ok := served[name]
		if !ok || annotations[name] != "read-only" || tool.Annotations.ReadOnlyHint == nil || !*tool.Annotations.ReadOnlyHint || (tool.Annotations.DestructiveHint != nil && *tool.Annotations.DestructiveHint) {
			return errors.New("MCP read fixtures must name tools marked read-only in both snapshot and server")
		}
		data, err := json.Marshal(tool.InputSchema)
		if tool.RawInputSchema != nil {
			data = tool.RawInputSchema
		}
		if err != nil {
			return errors.New("invalid MCP fixture input schema")
		}
		var schema jsonschema.Schema
		if err := json.Unmarshal(data, &schema); err != nil {
			return errors.New("invalid MCP fixture input schema")
		}
		if args == nil {
			return errors.New("MCP fixture arguments must be an object")
		}
		for key := range args {
			if _, ok := schema.Properties[key]; !ok {
				return errors.New("unknown MCP fixture argument")
			}
		}

		resolved, err := schema.Resolve(nil)
		if err != nil {
			return errors.New("invalid MCP fixture input schema")
		}
		if err := resolved.Validate(args); err != nil {
			return errors.New("MCP fixture arguments do not match the tool input schema")
		}
	}
	return nil
}
