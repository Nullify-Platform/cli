//go:build !windows

package daemon

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentlink"
)

// linkTree makes a folder with a real folder, a link to it, a link whose
// target does not exist yet, and a link that goes up a folder.
func linkTree(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.ErrorIs(t, err, nil)
	require.ErrorIs(t, os.Mkdir(filepath.Join(dir, "real"), 0o700), nil)
	require.ErrorIs(t, os.WriteFile(filepath.Join(dir, "real", "notes.txt"), []byte("notes\n"), 0o600), nil)
	require.ErrorIs(t, os.Symlink(filepath.Join(dir, "real"), filepath.Join(dir, "linkdir")), nil)
	require.ErrorIs(t, os.Symlink(filepath.Join(dir, "real", "missing.txt"), filepath.Join(dir, "dangling")), nil)
	require.ErrorIs(t, os.Symlink("../notes.txt", filepath.Join(dir, "real", "up")), nil)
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
			o := newClaudeObserver(nil, "s1")
			o.attach(rep)
			o.relayUp(&fakeRelay{}, claudeChannelHello{Ready: true})
			o.hook("PreToolUse", json.RawMessage(`{"tool_name":"Write","tool_use_id":"toolu_w","tool_input":`+string(input)+`}`))
			o.permission(claudePermission{RequestID: "r1", ToolName: "Write", Description: "write a file", InputPreview: string(input)})

			require.ErrorIs(t, os.Remove(target), nil)
			require.ErrorIs(t, os.Symlink(filepath.Join(dir, "real", "notes.txt"), target), nil)
			require.ErrorIs(t, rep.answerers["ch_r1"](t.Context(), agentlink.AnswerValue{OptionID: tt.option}), tt.wantErr)
		})
	}
}
