package cmd

import (
	"encoding/json"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/nullify-platform/cli/internal/output"
	"github.com/nullify-platform/cli/internal/termsafe"
)

func resolvedOutputFormat(cmd *cobra.Command, jsonAlias bool) string {
	if jsonAlias {
		return "json"
	}
	return output.Format(cmd)
}

// printStructuredData writes v as YAML or as indented JSON that is safe to write to a terminal.
func printStructuredData(cmd *cobra.Command, format string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if format != "yaml" {
		_, err = cmd.OutOrStdout().Write(append(termsafe.JSON(raw), '\n'))
		return err
	}

	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return err
	}
	var node yaml.Node
	if err := node.Encode(doc); err != nil {
		return err
	}
	quoteHidden(&node)
	out, err := yaml.Marshal(&node)
	if err != nil {
		return err
	}
	_, err = cmd.OutOrStdout().Write(termsafe.YAML(out))
	return err
}

// quoteHidden puts each text with a character that a terminal does not show in double quotes, where YAML takes an escape.
func quoteHidden(node *yaml.Node) {
	if node.Kind == yaml.ScalarNode && termsafe.Hides(node.Value) {
		node.Style = yaml.DoubleQuotedStyle
	}
	for _, child := range node.Content {
		quoteHidden(child)
	}
}
