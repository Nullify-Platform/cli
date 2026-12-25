package daemon

import (
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"time"
)

// oldestClaude is the oldest Claude Code that takes messages from Nullify.
var oldestClaude = []int{2, 1, 280}

// claudeVersionTimeout is how long Claude Code has to print its version.
const claudeVersionTimeout = 10 * time.Second

var claudeVersion = regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)`)

// claudeVersionNote says that messages can fail to reach a Claude Code whose
// version output is older than the oldest supported one, or is not a version.
// It returns "" for a supported version.
func claudeVersionNote(output string) string {
	found := claudeVersion.FindStringSubmatch(output)
	if found == nil {
		return "Nullify could not read the version of Claude Code. Messages can fail to reach it. " + supportedClaude()
	}
	version := make([]int, 0, len(oldestClaude))
	for _, part := range found[1:] {
		n, _ := strconv.Atoi(part)
		version = append(version, n)
	}
	if slices.Compare(version, oldestClaude) >= 0 {
		return ""
	}
	return fmt.Sprintf("Claude Code %s is not supported: messages can fail to reach it. %s Run 'claude update'.", found[0], supportedClaude())
}

func supportedClaude() string {
	return fmt.Sprintf("Nullify supports Claude Code %d.%d.%d and later.", oldestClaude[0], oldestClaude[1], oldestClaude[2])
}

// checkClaudeVersion says in the session id when its Claude Code is not a
// supported version.
func (s *Server) checkClaudeVersion(id string, env []string) {
	ctx, cancel := context.WithTimeout(context.Background(), claudeVersionTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "claude", "--version")
	cmd.Env = env
	output, err := cmd.Output()
	if err != nil {
		s.logf("read the claude-code version for %s: %v", id, err)
	}
	if note := claudeVersionNote(string(output)); note != "" {
		s.noteSession(id, note)
	}
}
