package cmd

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestPrintStructuredDataKeepsTheValue(t *testing.T) {
	values := map[string]string{
		"override": "a\u202eb", "hidden": "a\u200b\U000e0041b", "emoji": "ok \u2764\ufe0f \U0001f469\u200d\U0001f4bb",
		"lines": "one\n\ttwo\u202e\n", "escape": "a\x1b[2Kb", "plain": "caf\u00e9",
	}
	for format, decode := range map[string]func([]byte, any) error{"json": json.Unmarshal, "yaml": func(raw []byte, v any) error { return yaml.Unmarshal(raw, v) }} {
		t.Run(format, func(t *testing.T) {
			var out bytes.Buffer
			cmd := &cobra.Command{}
			cmd.SetOut(&out)

			require.NoError(t, printStructuredData(cmd, format, values))

			require.NotRegexp(t, "[\x1b\u200b\u202e\ufe0f\U000e0041]", out.String())
			got := map[string]string{}
			require.NoError(t, decode(out.Bytes(), &got))
			require.Equal(t, values, got)
		})
	}
}
