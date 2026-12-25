//go:build !windows

package daemon

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/scanfile"
)

// linkTree makes a folder with a real folder, links to it and to a folder
// in it, a link whose target does not exist yet, and links that go up a
// folder: from deep, ".." is real, while the text says the top folder.
func linkTree(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.ErrorIs(t, err, nil)
	require.ErrorIs(t, os.Mkdir(filepath.Join(dir, "real"), 0o700), nil)
	require.ErrorIs(t, os.WriteFile(filepath.Join(dir, "real", "notes.txt"), []byte("notes\n"), 0o600), nil)
	require.ErrorIs(t, os.Symlink(filepath.Join(dir, "real"), filepath.Join(dir, "linkdir")), nil)
	require.ErrorIs(t, os.Symlink(filepath.Join(dir, "real", "missing.txt"), filepath.Join(dir, "dangling")), nil)
	require.ErrorIs(t, os.Symlink("../notes.txt", filepath.Join(dir, "real", "up")), nil)
	require.ErrorIs(t, os.Mkdir(filepath.Join(dir, "real", "sub"), 0o700), nil)
	require.ErrorIs(t, os.Symlink(filepath.Join(dir, "real", "sub"), filepath.Join(dir, "deep")), nil)
	require.ErrorIs(t, os.Symlink(filepath.Join(dir, "deep")+"/../new.txt", filepath.Join(dir, "upabs")), nil)
	return dir
}

func TestLinkNoteSaysWhereAWriteLands(t *testing.T) {
	dir := linkTree(t)
	tests := []struct {
		name      string
		path      string
		wantReal  string
		wantNote  string
		wantKnown bool
	}{
		{name: "a new file in a plain folder", path: filepath.Join(dir, "new.txt"), wantKnown: true},
		{name: "a link whose target does not exist yet", path: filepath.Join(dir, "dangling"),
			wantReal: filepath.Join(dir, "real", "missing.txt"), wantKnown: true,
			wantNote: filepath.Join(dir, "dangling") + " is a link: this changes " + filepath.Join(dir, "real", "missing.txt") + "."},
		{name: "new folders under a linked folder", path: filepath.Join(dir, "linkdir", "new", "sub", "f.txt"),
			wantReal: filepath.Join(dir, "real", "new", "sub", "f.txt"), wantKnown: true,
			wantNote: filepath.Join(dir, "linkdir", "new", "sub", "f.txt") + " is a link: this changes " + filepath.Join(dir, "real", "new", "sub", "f.txt") + "."},
		{name: "a link that goes up a folder", path: filepath.Join(dir, "real", "up"),
			wantNote: "This request cannot tell where the change to " + filepath.Join(dir, "real", "up") + " lands, so it offers only Deny."},
		{name: "a link to an absolute path that goes up a folder", path: filepath.Join(dir, "upabs"),
			wantNote: "This request cannot tell where the change to " + filepath.Join(dir, "upabs") + " lands, so it offers only Deny."},
		{name: "a path that goes up from a linked folder", path: filepath.Join(dir, "deep") + "/../x.txt",
			wantNote: "This request cannot tell where the change to " + filepath.Join(dir, "deep") + "/../x.txt lands, so it offers only Deny."},
		{name: "a relative path", path: "notes.txt",
			wantNote: "This request cannot tell where the change to notes.txt lands, so it offers only Deny."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			real, note, known := linkNote(tt.path)
			require.Equal(t, tt.wantReal, real)
			require.Equal(t, tt.wantNote, note)
			require.Equal(t, tt.wantKnown, known)
		})
	}
}

func TestLinkMovedRefusesAWriteThatNoLongerLandsWhereShown(t *testing.T) {
	dir := linkTree(t)
	tests := []struct {
		name    string
		path    string
		shown   string
		wantErr error
	}{
		{name: "a linked path that still lands where shown", path: filepath.Join(dir, "linkdir", "notes.txt"), shown: filepath.Join(dir, "real", "notes.txt")},
		{name: "a path that became a link", path: filepath.Join(dir, "dangling"), wantErr: ErrInvalidAction},
		{name: "a path that no longer resolves", path: filepath.Join(dir, "real", "up"), wantErr: ErrInvalidAction},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.ErrorIs(t, linkMoved(tt.path, tt.shown), tt.wantErr)
		})
	}
}

// TestClaudeAllowChecksTheLinkAgain swaps a file for a link after the
// request showed it: an Allow is refused, and a Deny still passes.
func TestClaudeAllowChecksTheLinkAgain(t *testing.T) {
	tests := []struct {
		name    string
		option  string
		wantErr error
	}{
		{name: "allow", option: agentlink.OptionAllowOnce, wantErr: ErrInvalidAction},
		{name: "deny", option: agentlink.OptionRejectOnce},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := linkTree(t)
			target := filepath.Join(dir, "a.txt")
			require.ErrorIs(t, os.WriteFile(target, []byte("a\n"), 0o600), nil)
			input, err := json.Marshal(map[string]string{"file_path": target, "content": "b\n"})
			require.ErrorIs(t, err, nil)

			rep := &fakeReport{answerers: map[string]Answerer{}}
			o := testObserver(t, false)
			o.attach(rep)
			o.ask(json.RawMessage(`{"tool_name":"Write","tool_input":`+string(input)+`}`), &fakeCall{})

			require.ErrorIs(t, os.Remove(target), nil)
			require.ErrorIs(t, os.Symlink(filepath.Join(dir, "real", "notes.txt"), target), nil)
			require.ErrorIs(t, rep.answerers["claude_ask_1"](t.Context(), agentlink.AnswerValue{OptionID: tt.option}), tt.wantErr)
		})
	}
}

func TestCodexFileApprovalCarriesTheFullChange(t *testing.T) {
	recorded := []codexFileChange{{Path: "/work/demo/hello.txt", Kind: json.RawMessage(`{"type":"add"}`), Diff: "hi\n"}}
	params := json.RawMessage(`{"threadId":"01a29183-c6a6-7f43-b8ba-0828c95817ef","turnId":"01a29183-c9da-77c3-a158-4dc726c51eb3","itemId":"exec-8511ec50-fc53-4a14-a4f9-31a384652656","startedAtMs":1797737669925,"reason":null,"grantRoot":null}`)
	links, err := filepath.Abs("testdata/links")
	require.ErrorIs(t, err, nil)
	real, err := filepath.EvalSymlinks(filepath.Join(links, "real"))
	require.ErrorIs(t, err, nil)
	huge := []codexFileChange{
		{Path: "/work/demo/a.txt", Kind: json.RawMessage(`{"type":"add"}`), Diff: strings.Repeat("x", approvalMaxBytes)},
		{Path: "/work/demo/b.txt", Kind: json.RawMessage(`{"type":"update"}`), Diff: "-old\n+new\n"},
	}
	tests := []struct {
		name        string
		changes     []codexFileChange
		seen        bool
		wantChanges string
		wantNote    string
		wantPartial bool
	}{
		{name: "the recorded change of codex 0.179.0", changes: recorded, seen: true,
			wantChanges: `[{"path":"/work/demo/hello.txt","kind":{"type":"add"},"diff":"hi\n"}]`},
		{name: "a change over the limit keeps every path and says so", changes: huge, seen: true,
			wantChanges: `[{"path":"/work/demo/a.txt","kind":{"type":"add"}},{"path":"/work/demo/b.txt","kind":{"type":"update"}}]`,
			wantNote:    "The change is 1048712 bytes, over the 1048576 byte limit of an approval, so this request leaves it out and offers only Deny.", wantPartial: true},
		{name: "a change that codex did not report", seen: false, wantChanges: "",
			wantNote: "Codex did not report the change before it asked, so this request cannot show it and offers only Deny.", wantPartial: true},
		{name: "a change through a linked folder shows where it lands", seen: true,
			changes:     []codexFileChange{{Path: filepath.Join(links, "docs", "notes.txt"), Kind: json.RawMessage(`{"type":"update"}`), Diff: "-notes\n+more\n"}},
			wantChanges: `[{"path":"` + filepath.Join(links, "docs", "notes.txt") + `","kind":{"type":"update"},"diff":"-notes\n+more\n","real_path":"` + filepath.Join(real, "notes.txt") + `"}]`,
			wantNote:    filepath.Join(links, "docs", "notes.txt") + " is a link: this changes " + filepath.Join(real, "notes.txt") + "."},
		{name: "a new file in a linked folder shows where it lands", seen: true,
			changes:     []codexFileChange{{Path: filepath.Join(links, "docs", "new.txt"), Kind: json.RawMessage(`{"type":"add"}`), Diff: "new\n"}},
			wantChanges: `[{"path":"` + filepath.Join(links, "docs", "new.txt") + `","kind":{"type":"add"},"diff":"new\n","real_path":"` + filepath.Join(real, "new.txt") + `"}]`,
			wantNote:    filepath.Join(links, "docs", "new.txt") + " is a link: this changes " + filepath.Join(real, "new.txt") + "."},
		{name: "a move into a linked folder shows where it lands", seen: true,
			changes:     []codexFileChange{{Path: "/work/demo/b.txt", Kind: json.RawMessage(`{"type":"update","move_path":"` + filepath.Join(links, "docs", "b.txt") + `"}`), Diff: ""}},
			wantChanges: `[{"path":"/work/demo/b.txt","kind":{"type":"update","move_path":"` + filepath.Join(links, "docs", "b.txt") + `"},"diff":"","move_real_path":"` + filepath.Join(real, "b.txt") + `"}]`,
			wantNote:    filepath.Join(links, "docs", "b.txt") + " is a link: this changes " + filepath.Join(real, "b.txt") + "."},
		{name: "a relative path offers only Deny", seen: true,
			changes:     []codexFileChange{{Path: "notes.txt", Kind: json.RawMessage(`{"type":"add"}`), Diff: "new\n"}},
			wantChanges: `[{"path":"notes.txt","kind":{"type":"add"},"diff":"new\n"}]`,
			wantNote:    "This request cannot tell where the change to notes.txt lands, so it offers only Deny.", wantPartial: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			call, note, partial := codexFileApprovalCall(params, tt.changes, tt.seen)

			var got map[string]json.RawMessage
			require.ErrorIs(t, json.Unmarshal(call, &got), nil)
			require.Equal(t, tt.wantChanges, string(got["changes"]))
			require.Equal(t, `"exec-8511ec50-fc53-4a14-a4f9-31a384652656"`, string(got["itemId"]))
			require.Equal(t, tt.wantNote, note)
			require.Equal(t, tt.wantPartial, partial)
		})
	}
}

func TestRequestHidesSecretsAndNothingElse(t *testing.T) {
	secret := "ghp_1234567890abcdef1234567890abcdef1234"
	withheld, _ := scanfile.Redact(secret)
	tests := []struct {
		name         string
		question     string
		call         string
		wantQuestion string
		wantCall     string
	}{
		{name: "a secret in a command", question: "use " + secret, call: `{"tool_input":{"command":"use ` + secret + `"}}`,
			wantQuestion: "use " + withheld, wantCall: `{"tool_input":{"command":"use ` + withheld + `"}}`},
		{name: "a large number stays exact", question: "Allow?", call: `{"tool_input":{"id":12345678901234567890}}`,
			wantQuestion: "Allow?", wantCall: `{"tool_input":{"id":12345678901234567890}}`},
		{name: "no tool call", question: "Allow?", wantQuestion: "Allow?"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := redactRequest(agentwire.Request{Question: tt.question, ToolCall: json.RawMessage(tt.call)})
			require.Equal(t, tt.wantQuestion, got.Question)
			require.Equal(t, tt.wantCall, string(got.ToolCall))
		})
	}
}
