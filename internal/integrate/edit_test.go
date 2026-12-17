package integrate

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSetServer(t *testing.T) {
	entry := serverEntry{Type: "stdio", Command: "nullify", Args: []string{"mcp", "serve"}}
	ours := `"nullify": {
      "type": "stdio",
      "command": "nullify",
      "args": [
        "mcp",
        "serve"
      ]
    }`

	tests := []struct {
		name    string
		before  string
		want    string
		wantErr error
	}{
		{
			name:   "a new file",
			before: "",
			want:   "{\n  \"mcpServers\": {\n    " + ours + "\n  }\n}\n",
		},
		{
			name:   "other keys keep their text and order",
			before: "{\n  \"zeta\": 1,\n  \"mcpServers\": {\n    \"other\": {\"command\": \"x\"}\n  },\n  \"alpha\": [1,2]\n}\n",
			want:   "{\n  \"zeta\": 1,\n  \"mcpServers\": {\n    \"other\": {\"command\": \"x\"},\n    " + ours + "\n  },\n  \"alpha\": [1,2]\n}\n",
		},
		{
			name:   "a file with no server object gets one at the end",
			before: `{"theme": "dark"}`,
			want:   "{\n  \"theme\": \"dark\",\n  \"mcpServers\": {\n    " + ours + "\n  }\n}\n",
		},
		{
			name:   "the same entry in another layout changes nothing",
			before: `{"mcpServers": {"nullify": {"args": ["mcp", "serve"], "command": "nullify", "type": "stdio"}}}`,
			want:   `{"mcpServers": {"nullify": {"args": ["mcp", "serve"], "command": "nullify", "type": "stdio"}}}`,
		},
		{
			name:   "another nullify entry is replaced in place",
			before: `{"mcpServers": {"a": {}, "nullify": {"command": "old"}, "b": {}}}`,
			want:   "{\n  \"mcpServers\": {\n    \"a\": {},\n    " + ours + ",\n    \"b\": {}\n  }\n}\n",
		},
		{name: "comments are refused", before: "{\n  // servers\n  \"mcpServers\": {}\n}", wantErr: ErrUnreadableConfig},
		{name: "a top-level array is refused", before: `[1]`, wantErr: ErrUnreadableConfig},
		{name: "a server list that is not an object is refused", before: `{"mcpServers": []}`, wantErr: ErrUnreadableConfig},
		{name: "text after the object is refused", before: `{} {}`, wantErr: ErrUnreadableConfig},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := setServer([]byte(tt.before), "mcpServers", "nullify", entry)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, string(got))
		})
	}
}

func TestSetCodexServer(t *testing.T) {
	ours := "[mcp_servers.nullify]\ncommand = \"nullify\"\nargs = [\"mcp\", \"serve\"]\n"

	hosted := "[mcp_servers.nullify]\nurl = \"https://api.nullify.ai/mcp\"\n"

	tests := []struct {
		name    string
		url     string
		before  string
		want    string
		wantErr error
	}{
		{name: "a new file", before: "", want: ours},
		{name: "a new file with the hosted server", url: "https://api.nullify.ai/mcp", before: "", want: hosted},
		{
			name: "the hosted server replaces the command and args of the local one", url: "https://api.nullify.ai/mcp",
			before: "[mcp_servers.nullify]\ncommand = \"nullify\"\nargs = [\n  \"mcp\",\n  \"serve\",\n]\nstartup_timeout_sec = 20\n",
			want:   "[mcp_servers.nullify]\nurl = \"https://api.nullify.ai/mcp\"\nstartup_timeout_sec = 20\n",
		},
		{
			name:   "the local server replaces the url of the hosted one",
			before: hosted + "bearer_token_env_var = \"T\"\n",
			want:   ours,
		},
		{
			name:   "a table is added after the comments and tables there",
			before: "# my config\nmodel = \"o3\"\n\n[mcp_servers.other]\ncommand = \"x\"",
			want:   "# my config\nmodel = \"o3\"\n\n[mcp_servers.other]\ncommand = \"x\"\n\n" + ours,
		},
		{
			name:   "the same table changes nothing",
			before: "model = \"o3\"\n\n" + ours,
			want:   "model = \"o3\"\n\n" + ours,
		},
		{
			name:   "an old table keeps its other keys, its comments and the tables after it",
			before: "[mcp_servers.nullify] # ours\ncommand = \"/opt/nullify\"\nargs = [\n  \"mcp\",\n  \"serve\", # long\n]\nstartup_timeout_sec = 20\n\n[mcp_servers.nullify.env]\nNULLIFY_ORG = \"acme\"\n",
			want:   "[mcp_servers.nullify] # ours\ncommand = \"nullify\"\nargs = [\"mcp\", \"serve\"]\nstartup_timeout_sec = 20\n\n[mcp_servers.nullify.env]\nNULLIFY_ORG = \"acme\"\n",
		},
		{
			name:   "missing keys go after the header",
			before: "[mcp_servers.nullify]\nenabled = true\n",
			want:   "[mcp_servers.nullify]\ncommand = \"nullify\"\nargs = [\"mcp\", \"serve\"]\nenabled = true\n",
		},
		{name: "an inline server is refused", before: "[mcp_servers]\nnullify = { command = \"nullify\" }\n", wantErr: ErrUnreadableConfig},
		{name: "a dotted server key is refused", before: "mcp_servers.nullify.command = \"nullify\"\n", wantErr: ErrUnreadableConfig},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := setCodexServer(tt.before, codexServerFor(tt.url, mcpCommand))

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestSetMarkedBlock(t *testing.T) {
	block := blockStart + "\nnew\n" + blockEnd + "\n"

	tests := []struct {
		name   string
		before string
		want   string
	}{
		{name: "a new file", before: "", want: block},
		{name: "a file without the block", before: "# Rules\n\nBe kind.", want: "# Rules\n\nBe kind.\n\n" + block},
		{name: "an old block is replaced in place", before: "# Rules\n" + blockStart + "\nold\n" + blockEnd + "\nAfter.\n", want: "# Rules\n" + block + "After.\n"},
		{name: "the same block changes nothing", before: "# Rules\n\n" + block, want: "# Rules\n\n" + block},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, setMarkedBlock(tt.before, "new\n"))
		})
	}
}
