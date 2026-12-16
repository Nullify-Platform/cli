package cmd

import (
	"slices"
	"strings"
	"testing"

	"github.com/nullify-platform/cli/internal/toolchain"
)

func TestManagedShellLaunchRules(t *testing.T) {
	p := toolchain.Policy{Mode: "locked", Tools: []toolchain.Rule{{Name: "npm"}, {Name: "docker"}}}
	for _, s := range []string{"npm ci && npm test", "npm ci\nnode", "/tmp/npm ci", "env npm ci", "docker build .", "npm $(pwd)", "pip install foo", "npm ci > file"} {
		if _, err := managedShellArgs(p, s); err == nil {
			t.Errorf("allowed %q", s)
		}
	}
	if got, err := managedShellArgs(p, "npm ci --ignore-scripts"); err != nil || !slices.Equal(got, []string{"tools", "run", "--", "npm", "ci", "--ignore-scripts"}) {
		t.Fatalf("launch %v %v", got, err)
	}
	p.Mode = "managed"
	if got, err := managedShellArgs(p, "git status"); err != nil || got != nil {
		t.Error("expected regular shell in managed mode")
	}
	summary := formatToolchainStatus(toolchain.Response{Revision: 9, ManagedTools: p}, []toolchain.Status{{Name: "npm", Version: "10.1.0", Selected: true, Path: "/private"}})
	if strings.Contains(summary, "/private") || !strings.Contains(summary, "npm@10.1.0") || !strings.Contains(summary, "nullify tools sync") {
		t.Error(summary)
	}
}
