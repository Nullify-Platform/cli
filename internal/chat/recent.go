package chat

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"time"
)

const (
	// recentPerFolder is how many chats RecentChats keeps for each folder.
	recentPerFolder = 20
	// recentFolders is how many folders RecentChats keeps.
	recentFolders = 200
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
			names = append(names, name)
		}
		sort.Slice(names, func(i, j int) bool { return store.Folders[names[i]].UsedAt.After(store.Folders[names[j]].UsedAt) })
		for _, name := range names[recentFolders:] {
			delete(store.Folders, name)
		}
	}
	return r.write(store)
}

func (r *RecentChats) read() (recentStore, error) {
	store := recentStore{Folders: map[string]recentFolder{}}
	data, err := os.ReadFile(r.path)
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
		store.Folders[name] = entry
	}
	return store, nil
}

// write replaces the file in one step, so a reader never sees half of it.
func (r *RecentChats) write(store recentStore) error {
	data, err := json.MarshalIndent(store, "", "  ")
	if err != nil {
		return fmt.Errorf("encode recent chats: %w", err)
	}
	dir := filepath.Dir(r.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("save recent chats: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".chats-*.json")
	if err != nil {
		return fmt.Errorf("save recent chats: %w", err)
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("save recent chats: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("save recent chats: %w", err)
	}
	if err := os.Rename(tmp.Name(), r.path); err != nil {
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("save recent chats: %w", err)
	}
	return nil
}
