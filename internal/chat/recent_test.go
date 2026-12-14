package chat

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"
)

func TestRecentChats(t *testing.T) {
	type use struct{ folder, chatID string }
	many := make([]use, 0, recentPerFolder+1)
	for i := range recentPerFolder + 1 {
		many = append(many, use{"/a", fmt.Sprintf("c%02d", i)})
	}
	tests := []struct {
		name   string
		file   string
		uses   []use
		folder string
		want   []string
	}{
		{name: "no file", folder: "/a"},
		{name: "the most recent chat comes first", uses: []use{{"/a", "c1"}, {"/b", "c2"}, {"/a", "c3"}}, folder: "/a", want: []string{"c3", "c1"}},
		{name: "a chat used again moves to the front", uses: []use{{"/a", "c1"}, {"/a", "c2"}, {"/a", "c1"}}, folder: "/a", want: []string{"c1", "c2"}},
		{name: "a folder keeps its last 20 chats", uses: many, folder: "/a", want: []string{
			"c20", "c19", "c18", "c17", "c16", "c15", "c14", "c13", "c12", "c11", "c10", "c09", "c08", "c07", "c06", "c05", "c04", "c03", "c02", "c01",
		}},
		{name: "ids that are not chat ids are dropped", file: `{"folders":{"/a":{"chats":["../x","c1"]}}}`, folder: "/a", want: []string{"c1"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home := t.TempDir()
			if tt.file != "" {
				require.NoError(t, os.MkdirAll(filepath.Join(home, ".nullify"), 0o700))
				require.NoError(t, os.WriteFile(filepath.Join(home, ".nullify", "chats.json"), []byte(tt.file), 0o600))
			}
			at := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
			recent := NewRecentChats(home, func() time.Time { at = at.Add(time.Second); return at })
			for _, u := range tt.uses {
				require.NoError(t, recent.Record(u.folder, u.chatID))
			}

			got, err := recent.In(tt.folder)

			require.ErrorIs(t, err, nil)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestConcurrentRecentChats(t *testing.T) {
	home := t.TempDir()
	var group errgroup.Group
	var want []string
	for i := range recentPerFolder {
		id := fmt.Sprintf("chat%d", i)
		want = append(want, id)
		group.Go(func() error {
			return NewRecentChats(home, time.Now).Record("/work", id)
		})
	}
	require.NoError(t, group.Wait())

	got, err := NewRecentChats(home, time.Now).In("/work")
	require.NoError(t, err)
	require.ElementsMatch(t, want, got)
}

func TestRecentChatsKeepsCurrentFolderAfterClockChange(t *testing.T) {
	r := NewRecentChats(t.TempDir(), func() time.Time { return time.Unix(1, 0) })
	store := recentStore{Folders: make(map[string]recentFolder)}
	for i := range recentFolders {
		store.Folders[fmt.Sprintf("dir%d", i)] = recentFolder{Chats: []string{"first"}, UsedAt: time.Unix(2, 0)}
	}
	require.NoError(t, os.MkdirAll(filepath.Dir(r.path), 0o700))
	require.NoError(t, r.write(store))
	require.NoError(t, r.Record("/work", "current"))

	got, err := r.In("/work")
	require.NoError(t, err)
	require.Equal(t, []string{"current"}, got)
	store, err = r.read()
	require.NoError(t, err)
	require.Len(t, store.Folders, recentFolders)
}
