package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/statefile"
)

// CachedProfile stores the last observed caller access metadata for one host and organization.
type CachedProfile struct {
	UserType    string    `json:"userType,omitempty"`
	LeadTeamIDs []string  `json:"leadTeamIds,omitempty"`
	Role        string    `json:"role,omitempty"`
	UserID      string    `json:"userId,omitempty"`
	FetchedAt   time.Time `json:"fetchedAt,omitempty"`
}

type profileCache map[string]CachedProfile

func profileCachePath() (string, error) {
	dir, err := configDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "profile-cache.json"), nil
}

func profileCacheKey(host, orgID string) string {
	h := CredentialKey(strings.TrimSpace(host))
	if h == "" {
		return ""
	}
	return h + "|" + strings.TrimSpace(orgID)
}

func readProfileCache(path string) (profileCache, error) {
	data, err := statefile.Read(path, maxAuthBytes)
	if errors.Is(err, os.ErrNotExist) {
		return profileCache{}, nil
	}
	if err != nil {
		return nil, err
	}
	var cache profileCache
	if err := json.Unmarshal(data, &cache); err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}
	if cache == nil {
		cache = profileCache{}
	}
	return cache, nil
}

// LoadCachedProfile reads the cached caller profile for (host, orgID) from ~/.nullify/profile-cache.json.
// It returns (nil, false, nil) when no cached entry exists.
func LoadCachedProfile(host, orgID string) (*CachedProfile, bool, error) {
	key := profileCacheKey(host, orgID)
	if key == "" {
		return nil, false, nil
	}
	path, err := profileCachePath()
	if err != nil {
		return nil, false, err
	}
	cache, err := readProfileCache(path)
	if err != nil {
		return nil, false, err
	}
	entry, ok := cache[key]
	if !ok {
		return nil, false, nil
	}
	clone := entry
	clone.LeadTeamIDs = slices.Clone(entry.LeadTeamIDs)
	return &clone, true, nil
}

// SaveCachedProfile writes the cached caller profile for (host, orgID) to ~/.nullify/profile-cache.json.
func SaveCachedProfile(host, orgID string, profile CachedProfile) error {
	key := profileCacheKey(host, orgID)
	if key == "" {
		return nil
	}
	if profile.FetchedAt.IsZero() {
		profile.FetchedAt = time.Now().UTC()
	}
	profile.LeadTeamIDs = slices.Clone(profile.LeadTeamIDs)

	return withStoreLock(func() error {
		path, err := profileCachePath()
		if err != nil {
			return err
		}
		cache, err := readProfileCache(path)
		if err != nil {
			return err
		}
		cache[key] = profile
		return saveAuthFiles(authFile{profileCachePath, cache})
	})
}

// ClearCachedProfile removes cached caller profile entries for (host, orgID) from ~/.nullify/profile-cache.json.
// When orgID is empty, all cached entries for host are removed. When both host and orgID are empty, all entries are cleared.
func ClearCachedProfile(host, orgID string) error {
	return withStoreLock(func() error {
		path, err := profileCachePath()
		if err != nil {
			return err
		}
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			return nil
		}
		cache, err := readProfileCache(path)
		if err != nil {
			return err
		}
		if len(cache) == 0 {
			return nil
		}

		changed := false
		normHost := CredentialKey(strings.TrimSpace(host))
		normOrg := strings.TrimSpace(orgID)
		switch {
		case normHost == "" && normOrg == "":
			cache = profileCache{}
			changed = true
		case normHost != "" && normOrg == "":
			prefix := normHost + "|"
			for k := range cache {
				if strings.HasPrefix(k, prefix) {
					delete(cache, k)
					changed = true
				}
			}
		default:
			key := profileCacheKey(normHost, normOrg)
			if _, ok := cache[key]; ok {
				delete(cache, key)
				changed = true
			}
		}
		if !changed {
			return nil
		}
		return saveAuthFiles(authFile{profileCachePath, cache})
	})
}

func clearCachedProfilesForLogout(host, authHost, dataHost string, hosts Hosts) {
	seen := map[string]struct{}{}
	clearHost := func(h string) {
		key := CredentialKey(strings.TrimSpace(h))
		if key == "" {
			return
		}
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		_ = ClearCachedProfile(key, "")
	}
	clearHost(host)
	clearHost(authHost)
	clearHost(dataHost)
	if IsRouterHost(authHost) {
		authKey := CredentialKey(authHost)
		for h, hc := range hosts {
			if CredentialKey(hc.AuthHost) == authKey {
				clearHost(h)
			}
		}
	}
}
