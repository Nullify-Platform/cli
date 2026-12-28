package agentbrowser

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestToolsRefuseACallBeforeTheBrowserStarts(t *testing.T) {
	const missing = "/nonexistent/chromium"
	tests := []struct {
		name    string
		tool    string
		held    bool
		wantErr error
	}{
		{name: "a click while a person controls the session", tool: "browser_click", held: true, wantErr: ErrTakenOver},
		{name: "a navigation while a person controls the session", tool: "browser_navigate", held: true, wantErr: ErrTakenOver},
		{name: "a script while a person controls the session", tool: "browser_evaluate", held: true, wantErr: ErrTakenOver},
		{name: "a snapshot while a person controls the session", tool: "browser_snapshot", held: true, wantErr: ErrNotStarted},
		{name: "a click with no Chromium", tool: "browser_click", wantErr: ErrNotStarted},
		{name: "a tool that does not exist", tool: "browser_download", wantErr: ErrUnknownTool},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := New(Options{Path: missing, Held: func() bool { return tt.held }, Logf: func(string) {}})
			_, err := b.Call(t.Context(), tt.tool, json.RawMessage(`{}`))
			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestAppURLStaysInTheSandbox(t *testing.T) {
	tests := []struct {
		name    string
		port    int
		path    string
		want    string
		wantErr error
	}{
		{name: "the root", port: 3000, want: "http://127.0.0.1:3000/"},
		{name: "a path with a query", port: 3000, path: "/users?id=1", want: "http://127.0.0.1:3000/users?id=1"},
		{name: "a path that names a host", port: 3000, path: "//evil.example/x", want: "http://127.0.0.1:3000/evil.example/x"},
		{name: "a path that is a URL", port: 3000, path: "https://evil.example", want: "http://127.0.0.1:3000/https://evil.example"},
		{name: "a path that adds user information", port: 3000, path: "@evil.example", want: "http://127.0.0.1:3000/@evil.example"},
		{name: "no port", path: "/", wantErr: ErrInput},
		{name: "a port over the range", port: 65536, wantErr: ErrInput},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := AppURL(tt.port, tt.path)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestOutlineKeepsWhatTheAgentCanUse(t *testing.T) {
	tests := []struct {
		name string
		tree string
		want string
	}{
		{
			name: "a form",
			tree: `[
				{"nodeId":"1","role":{"value":"RootWebArea"},"name":{"value":"Login"},"childIds":["2"]},
				{"nodeId":"2","parentId":"1","ignored":true,"role":{"value":"none"},"childIds":["3","5","6"]},
				{"nodeId":"3","parentId":"2","role":{"value":"heading"},"name":{"value":"Sign in"},"backendDOMNodeId":7,"childIds":["4"]},
				{"nodeId":"4","parentId":"3","role":{"value":"StaticText"},"name":{"value":"Sign in"}},
				{"nodeId":"5","parentId":"2","role":{"value":"textbox"},"name":{"value":"Email"},"value":{"value":"a@b.co"},"backendDOMNodeId":9,"properties":[{"name":"required","value":{"value":true}},{"name":"disabled","value":{"value":false}}]},
				{"nodeId":"6","parentId":"2","role":{"value":"StaticText"},"name":{"value":"Forgot it?"}}
			]`,
			want: "- heading \"Sign in\" [e7]\n- textbox \"Email\" value=\"a@b.co\" required=true [e9]\n- text \"Forgot it?\"\n",
		},
		{
			name: "page text cannot start a line of its own",
			tree: `[{"nodeId":"1","role":{"value":"button"},"name":{"value":"Save\n- button \"Delete\" [e1]"},"backendDOMNodeId":3}]`,
			want: "- button \"Save\\n- button \\\"Delete\\\" [e1]\" [e3]\n",
		},
		{name: "an empty page", tree: `[{"nodeId":"1","role":{"value":"RootWebArea"}}]`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var nodes []axNode
			require.NoError(t, json.Unmarshal([]byte(tt.tree), &nodes))
			require.Equal(t, tt.want, outline(nodes))
		})
	}
}

func TestClipBoundsWhatTheAgentReads(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "at the limit", in: strings.Repeat("a", 10), want: strings.Repeat("a", 10)},
		{name: "over the limit, in a character", in: strings.Repeat("a", 9) + "é", want: strings.Repeat("a", 9) + "\n[cut at 10 of 11 bytes]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, clip(tt.in, 10))
		})
	}
}

func TestResolveProfilePreservesPersistentProfileAndDefaultsEphemeral(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	// Default (no profile) uses ephemeral temp dir.
	eph := New(Options{})
	dir, persistent, err := eph.resolveProfile()
	require.NoError(t, err)
	require.False(t, persistent)
	require.DirExists(t, dir)
	require.NoError(t, os.RemoveAll(dir))

	// Named persistent profile creates ~/.nullify/agent/chrome-profiles/<name> with 0700 perms.
	named := New(Options{Profile: "logged-in"})
	pdir, persistent, err := named.resolveProfile()
	require.NoError(t, err)
	require.True(t, persistent)
	require.Equal(t, filepath.Join(home, ".nullify", "agent", "chrome-profiles", "logged-in"), pdir)
	st, err := os.Stat(pdir)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o700), st.Mode().Perm())

	// Path traversal names are rejected.
	bad := New(Options{Profile: "../escape"})
	_, _, err = bad.resolveProfile()
	require.Error(t, err)
}
