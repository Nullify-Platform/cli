package hooks

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// approvalStore is the format of ~/.nullify/hook-approvals.json.
type approvalStore struct {
	Approved map[string]approval `json:"approved"`
}

type approval struct {
	Root       string    `json:"root"`
	Event      Event     `json:"event"`
	Command    string    `json:"command"`
	ApprovedAt time.Time `json:"approvedAt"`
}

func approvalsPath(home string) string {
	return filepath.Join(home, ".nullify", "hook-approvals.json")
}

// approvalKey is the hash of the project folder, the event, the matcher and the command. A change to any of them
// needs a new approval.
func approvalKey(root string, h Hook) string {
	sum := sha256.Sum256([]byte(root + "\x00" + string(h.Event) + "\x00" + h.Matcher + "\x00" + h.Command))
	return hex.EncodeToString(sum[:])
}

func readApprovals(home string) (map[string]bool, error) {
	data, err := os.ReadFile(approvalsPath(home))
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]bool{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the hook approvals: %w", err)
	}
	var s approvalStore
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrInvalidSettings, approvalsPath(home), err)
	}
	out := map[string]bool{}
	for k := range s.Approved {
		out[k] = true
	}
	return out, nil
}

func saveApproval(home, root string, h Hook) error {
	file := approvalsPath(home)
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	var s approvalStore
	data, err := os.ReadFile(file)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return fmt.Errorf("read the hook approvals: %w", err)
	default:
		if err := json.Unmarshal(data, &s); err != nil {
			return fmt.Errorf("%w: %s: %w", ErrInvalidSettings, file, err)
		}
	}
	if s.Approved == nil {
		s.Approved = map[string]approval{}
	}
	s.Approved[approvalKey(root, h)] = approval{Root: root, Event: h.Event, Command: h.Command, ApprovedAt: time.Now().UTC()}
	out, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}

	var suffix [6]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return err
	}
	tmp := file + "." + hex.EncodeToString(suffix[:])
	if err := os.WriteFile(tmp, append(out, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, file); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
