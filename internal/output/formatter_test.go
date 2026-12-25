package output

import (
	"bytes"
	"io"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestIsArray(t *testing.T) {
	tests := []struct {
		name string
		data string
		want bool
	}{
		{"array", `[{"id": 1}]`, true},
		{"object", `{"id": 1}`, false},
		{"empty array", `[]`, true},
		{"empty object", `{}`, false},
		{"invalid", `not json`, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isArray([]byte(tt.data)); got != tt.want {
				t.Errorf("isArray(%q) = %v, want %v", tt.data, got, tt.want)
			}
		})
	}
}

func TestFormatValue(t *testing.T) {
	tests := []struct {
		name string
		val  any
		want string
	}{
		{"nil", nil, ""},
		{"string", "hello", "hello"},
		{"int float", float64(42), "42"},
		{"float", float64(3.14), "3.14"},
		{"bool true", true, "true"},
		{"bool false", false, "false"},
		{"array", []any{1, 2, 3}, "[3 items]"},
		{"object", map[string]any{"a": 1}, "{1 keys}"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := formatValue(tt.val); got != tt.want {
				t.Errorf("formatValue(%v) = %q, want %q", tt.val, got, tt.want)
			}
		})
	}
}

func TestPrintPicksTheFormat(t *testing.T) {
	data := `{"items":[{"id":"a","name":"x"}],"total":1}`
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "no flag on a pipe is json", args: nil, want: "{\n  \"items\": [\n    {\n      \"id\": \"a\",\n      \"name\": \"x\"\n    }\n  ],\n  \"total\": 1\n}\n"},
		{name: "explicit json", args: []string{"-o", "json"}, want: "{\n  \"items\": [\n    {\n      \"id\": \"a\",\n      \"name\": \"x\"\n    }\n  ],\n  \"total\": 1\n}\n"},
		{name: "explicit table", args: []string{"-o", "table"}, want: "ID  NAME\na   x\n"},
		{name: "explicit yaml", args: []string{"-o", "yaml"}, want: "items:\n    - id: a\n      name: x\ntotal: 1\n"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			cmd := &cobra.Command{
				Use:  "test",
				RunE: func(cmd *cobra.Command, _ []string) error { return Print(cmd, []byte(data)) },
			}
			cmd.Flags().StringP("output", "o", "", "")
			cmd.SetOut(&buf)
			cmd.SetArgs(tt.args)

			require.ErrorIs(t, cmd.Execute(), nil)
			require.Equal(t, tt.want, buf.String())
		})
	}
}

func TestFormatUsesTableOnATerminalUnlessOverridden(t *testing.T) {
	orig := isTerminal
	t.Cleanup(func() { isTerminal = orig })

	tests := []struct {
		name string
		tty  bool
		args []string
		want string
	}{
		{name: "terminal without -o picks table", tty: true, args: []string{"list"}, want: "table"},
		{name: "terminal with -o json picks json", tty: true, args: []string{"list", "-o", "json"}, want: "json"},
		{name: "terminal with -o yaml picks yaml", tty: true, args: []string{"list", "-o", "yaml"}, want: "yaml"},
		{name: "pipe without -o picks json", tty: false, args: []string{"list"}, want: "json"},
		{name: "pipe with -o table picks table", tty: false, args: []string{"list", "-o", "table"}, want: "table"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isTerminal = func(io.Writer) bool { return tt.tty }

			var got string
			root := &cobra.Command{Use: "nullify"}
			root.PersistentFlags().StringP("output", "o", "", "")
			child := &cobra.Command{
				Use: "list",
				RunE: func(cmd *cobra.Command, _ []string) error {
					got = Format(cmd)
					return nil
				},
			}
			root.AddCommand(child)
			root.SetArgs(tt.args)

			require.NoError(t, root.Execute())
			require.Equal(t, tt.want, got)
		})
	}
}
