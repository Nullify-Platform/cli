package integrate

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// openCodeHost loads the plugin as OpenCode does, with a CLI that answers from its arguments, and prints what each
// hook changed.
const openCodeHost = `
import plugin from "./nullify.js"
const hooks = {}
const on = async (name, fn) => { hooks[name] = fn }
const sent = []
await plugin.setup({
  location: { directory: process.cwd() }, tool: { hook: on },
  session: { hook: on, synthetic: async (input) => sent.push(input.text) },
})
const before = (tool, input) => hooks["execute.before"]({ tool, input, sessionID: "s" }).then(() => "runs", (e) => e.message)
const after = { tool: "write", input: { path: "a", content: "x" }, status: "completed", sessionID: "s", result: { output: 1, content: "ok" } }
await hooks["execute.after"](after)
const step = { sessionID: "s", first: true, messages: [] }
await hooks["experimental.step"](step)
await hooks["experimental.step"](step)
await hooks["experimental.idle"]({ sessionID: "s", background: [] })
console.log(JSON.stringify({
  deny: await before("shell", { command: "npm i evil" }), ask: await before("shell", { command: "npm i git" }),
  allow: await before("shell", { command: "npm i left-pad" }), other: await before("read", { path: "evil" }),
  after: after.result, messages: step.messages, sent,
}))
`

const openCodeCLI = `#!/bin/sh
input=$(cat)
case "$* $input" in
"packages check --hook opencode "*evil*) echo '{"decision":"deny","reason":"policy"}' ;;
"packages check --hook opencode "*git*) echo '{"decision":"ask","reason":"not checked."}' ;;
"packages check --hook opencode "*pad*) echo '{"decision":"allow","reason":"left-pad was not checked"}' ;;
"packages check"*|"git check-hook"*) echo '{"decision":"allow"}' ;;
"secrets scan-file --hook opencode "*) echo '{"decision":"deny","reason":"a secret"}' ;;
"hooks session-start --hook opencode "*) echo 'the context' ;;
"hooks stop --hook opencode "*) echo '{"decision":"block","reason":"repair it"}' ;;
esac
`

func TestOpenCodePlugin(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	const failed = `{"deny": "runs", "ask": "runs", "allow": "runs", "other": "runs", "after": {"output": 1, "content": "ok"}, "messages": [], "sent": []}`
	tests := []struct {
		name string
		cli  string
		want string
		warn string
	}{
		{name: "each answer reaches OpenCode", cli: openCodeCLI, warn: "left-pad was not checked", want: `{"deny": "policy",
			"ask": "not checked. Nullify needs the user to approve this. Ask the user to run it.", "allow": "runs", "other": "runs",
			"after": {"output": 1, "content": "The file was written.\na secret"}, "messages": [{"text": "the context"}], "sent": ["repair it"]}`},
		{name: "a check that is killed warns", cli: "#!/bin/sh\nkill -9 $$\n", warn: "the check was stopped (SIGKILL)", want: failed},
		{name: "a failed check that prints text warns", cli: "#!/bin/sh\necho broken\nexit 3\n", warn: "exit code 3", want: failed},
		{name: "an answer that is not JSON warns", cli: "#!/bin/sh\nif [ \"$2\" = session-start ]; then exit 0; fi\necho hello\n", warn: "is not JSON", want: failed},
		{name: "a CLI that fails lets the agent work", cli: "#!/bin/sh\nexit 3\n", warn: "exit code 3", want: failed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			cli := filepath.Join(dir, "it's nullify")
			require.NoError(t, os.WriteFile(cli, []byte(tt.cli), 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "nullify.js"), []byte(openCodePlugin(cli)), 0o600))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"type":"module"}`), 0o600))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "host.js"), []byte(openCodeHost), 0o600))
			cmd := exec.CommandContext(t.Context(), node, "host.js")
			cmd.Dir = dir
			var warnings bytes.Buffer
			cmd.Stderr = &warnings

			out, err := cmd.Output()

			require.NoError(t, err)
			require.JSONEq(t, tt.want, string(out))
			require.Contains(t, warnings.String(), tt.warn)
		})
	}
}
