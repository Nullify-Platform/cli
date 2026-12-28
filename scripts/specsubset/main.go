// specsubset copies selected OpenAPI paths and the schemas they use.
//
// Usage: go run ./scripts/specsubset --prefix /manager/agent-sessions < openapi.yml > subset.yaml
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

const schemaRefPrefix = "#/components/schemas/"

var (
	errNoPaths       = errors.New("the spec has no matching path")
	errMissingSchema = errors.New("the spec has no schema of this name")
	errNotSpec       = errors.New("the input is not an OpenAPI spec")
)

func main() {
	prefix := flag.String("prefix", "", "path prefix to keep")
	schema := flag.String("schema", "", "comma-separated schemas whose dependencies are in the bundle")
	var paths []string
	flag.Func("path", "exact path to keep (repeatable)", func(value string) error {
		paths = append(paths, value)
		return nil
	})
	flag.Parse()

	if err := subsetSpec(*prefix, *schema, paths, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func subsetSpec(prefix, schema string, paths []string, in io.Reader, out io.Writer) error {
	raw, err := io.ReadAll(in)
	if err != nil {
		return err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("%w: %w", errNotSpec, err)
	}
	if len(doc.Content) == 0 {
		return errNotSpec
	}

	root := doc.Content[0]
	var subset *yaml.Node
	if schema != "" {
		schemas := child(child(root, "components"), "schemas")
		selected := mapping()
		for _, name := range strings.Split(schema, ",") {
			item := child(schemas, name)
			if item.Kind == 0 {
				return fmt.Errorf("%w: %s", errMissingSchema, name)
			}
			selected.Content = append(selected.Content, mapping(name, item).Content...)
		}
		subset = mapping("openapi", child(root, "openapi"), "components", mapping("schemas", selected))
	} else {
		available := child(root, "paths")
		for _, path := range paths {
			if child(available, path).Kind == 0 {
				return fmt.Errorf("%w: %q", errNoPaths, path)
			}
		}

		subset, err = extract(root, func(path string) bool {
			if len(paths) > 0 {
				return slices.Contains(paths, path)
			}
			return strings.HasPrefix(path, prefix)
		})
		if err != nil {
			return err
		}
	}
	encoder := yaml.NewEncoder(out)
	encoder.SetIndent(2)
	if err := encoder.Encode(subset); err != nil {
		return err
	}
	return encoder.Close()
}

func extract(root *yaml.Node, keep func(string) bool) (*yaml.Node, error) {
	paths := filter(child(root, "paths"), keep)
	if len(paths.Content) == 0 {
		return nil, errNoPaths
	}

	all := child(child(root, "components"), "schemas")
	used := map[string]bool{}
	if err := collect(paths, all, used); err != nil {
		return nil, err
	}
	schemas := filter(all, func(name string) bool { return used[name] })

	return mapping("openapi", child(root, "openapi"), "paths", paths, "components", mapping("schemas", schemas)), nil
}

func collect(node, schemas *yaml.Node, used map[string]bool) error {
	if node.Kind == yaml.MappingNode {
		if ref := child(node, "$ref"); ref.Kind == yaml.ScalarNode {
			name := strings.TrimPrefix(ref.Value, schemaRefPrefix)
			if used[name] {
				return nil
			}
			schema := child(schemas, name)
			if schema.Kind == 0 {
				return fmt.Errorf("%w: %s", errMissingSchema, name)
			}
			used[name] = true
			return collect(schema, schemas, used)
		}
	}
	for _, c := range node.Content {
		if err := collect(c, schemas, used); err != nil {
			return err
		}
	}
	return nil
}

func child(node *yaml.Node, key string) *yaml.Node {
	if node.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(node.Content); i += 2 {
			if node.Content[i].Value == key {
				return node.Content[i+1]
			}
		}
	}
	return &yaml.Node{}
}

func filter(node *yaml.Node, keep func(key string) bool) *yaml.Node {
	kept := &yaml.Node{Kind: yaml.MappingNode}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if keep(node.Content[i].Value) {
			kept.Content = append(kept.Content, node.Content[i], node.Content[i+1])
		}
	}
	return kept
}

func mapping(pairs ...any) *yaml.Node {
	node := &yaml.Node{Kind: yaml.MappingNode}
	for i := 0; i+1 < len(pairs); i += 2 {
		key := &yaml.Node{Kind: yaml.ScalarNode, Value: pairs[i].(string)}
		node.Content = append(node.Content, key, pairs[i+1].(*yaml.Node))
	}
	return node
}
