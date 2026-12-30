package integrate

import (
	_ "embed"
	"strings"
)

// openCodeSource is the OpenCode plugin that runs the hook commands of the CLI. OpenCode has no command hooks.
//
//go:embed opencode/nullify.js
var openCodeSource string

// openCodePlugin returns the plugin with the path of the CLI.
func openCodePlugin(cli string) string {
	return strings.Replace(openCodeSource, `"nullify" /* CLI */`, strings.TrimSuffix(jsonText(cli), "\n"), 1)
}
