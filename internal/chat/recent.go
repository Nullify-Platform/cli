package chat

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"sort"
	"time"

	"github.com/nullify-platform/cli/internal/statefile"
)

const (
	// recentPerFolder is how many chats RecentChats keeps for each folder.
	recentPerFolder = 20
	// recentFolders is how many folders RecentChats keeps.
	recentFolders  = 200
	maxRecentBytes = 4 << 20
)

// RecentChats records which chats the CLI used in each folder, in ~/.nullify/chats.json, so that --continue and
// /resume can find them. It holds chat ids and folder paths only.
type RecentChats struct {
	path string
	now  func() time.Time
}

// NewRecentChats returns the recent chats of the user with home folder home.
func NewRecentChats(home string, now func() time.Time) *RecentChats {
	return &RecentChats{path: filepath.Join(home, ".nullify", "chats.json"), now: now}
}

type recentStore struct {
	Folders map[string]recentFolder `json:"folders"`
}

type recentFolder struct {
	Chats  []string  `json:"chats"`
	UsedAt time.Time `json:"usedAt"`
}

// In returns the chats used in folder, the most recent first. A nil RecentChats has none.
func (r *RecentChats) In(folder string) ([]string, error) {
	if r == nil {
		return nil, nil
	}
	store, err := r.read()
	if err != nil {
		return nil, err
	}
	return store.Folders[folder].Chats, nil
}

// Record records that the CLI used chatID in folder now.
func (r *RecentChats) Record(folder, chatID string) error {
	if err := CheckChatID(chatID); err != nil {
		return err
	}
	return statefile.WithLock(r.path, func() error { return r.record(folder, chatID) })
}

func (r *RecentChats) record(folder, chatID string) error {
	store, err := r.read()
	if err != nil {
		return err
	}

	entry := store.Folders[folder]
	chats := []string{chatID}
	for _, id := range entry.Chats {
		if id != chatID && len(chats) < recentPerFolder {
			chats = append(chats, id)
		}
	}
	store.Folders[folder] = recentFolder{Chats: chats, UsedAt: r.now().UTC()}

	if len(store.Folders) > recentFolders {
		names := make([]string, 0, len(store.Folders))
		for name := range store.Folders {
			if name != folder {
				names = append(names, name)
			}
		}
		sort.Slice(names, func(i, j int) bool {
			a, b := store.Folders[names[i]].UsedAt, store.Folders[names[j]].UsedAt
			if a.Equal(b) {
				return names[i] < names[j]
			}
			return a.After(b)
		})
		for _, name := range names[recentFolders-1:] {
			delete(store.Folders, name)
		}
	}
	return r.write(store)
}

func (r *RecentChats) read() (recentStore, error) {
	store := recentStore{Folders: map[string]recentFolder{}}
	data, err := statefile.Read(r.path, maxRecentBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return store, nil
	}
	if err != nil {
		return store, fmt.Errorf("read recent chats: %w", err)
	}
	if err := json.Unmarshal(data, &store); err != nil {
		return recentStore{Folders: map[string]recentFolder{}}, fmt.Errorf("read recent chats %s: %w", r.path, err)
	}
	if store.Folders == nil {
		store.Folders = map[string]recentFolder{}
	}
	for name, entry := range store.Folders {
		entry.Chats = slices.DeleteFunc(entry.Chats, func(id string) bool { return CheckChatID(id) != nil })
		entry.Chats = entry.Chats[:min(len(entry.Chats), recentPerFolder)]
		store.Folders[name] = entry
	}
	return store, nil
}

func (r *RecentChats) write(store recentStore) error {
	data, err := json.Marshal(store)
	if err != nil {
		return fmt.Errorf("encode recent chats: %w", err)
	}
	if err := statefile.Replace(r.path, append(data, '\n'), maxRecentBytes); err != nil {
		return fmt.Errorf("save recent chats: %w", err)
	}
	return nil
}
