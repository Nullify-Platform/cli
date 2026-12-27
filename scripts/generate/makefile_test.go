package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// TestGenerateReadsOnlyFetchedSpecs checks that make fetch-spec refreshes
// every spec that make generate-api merges.
func TestGenerateReadsOnlyFetchedSpecs(t *testing.T) {
	fetched := map[string]bool{}
	for _, match := range regexp.MustCompile(`(?:> |mv -- "\$\w+" ")([^"\s]+)`).FindAllStringSubmatch(dryRun(t, "fetch-spec"), -1) {
		fetched[match[1]] = true
	}

	inputs := regexp.MustCompile(`--(?:extra-)?spec (\S+)`).FindAllStringSubmatch(dryRun(t, "generate-api"), -1)
	if len(inputs) == 0 {
		t.Fatal("make generate-api names no spec")
	}

	for _, input := range inputs {
		if !fetched[input[1]] {
			t.Errorf("make generate-api reads %s, which make fetch-spec does not refresh", input[1])
		}
	}
}

func TestFetchDeployedSpecKeepsExistingFileOnDownloadFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("make fetch-deployed-spec requires a POSIX shell")
	}
	dir := t.TempDir()
	gh := filepath.Join(dir, "gh")
	if err := os.WriteFile(gh, []byte("#!/bin/sh\ncat spec/deployed-api-routes.yaml\nexit 18\n"), 0700); err != nil {
		t.Fatal(err)
	}

	destination := filepath.Join(dir, "deployed.yaml")
	const original = "existing vendored spec"
	if err := os.WriteFile(destination, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	cmd := makeCommand(t, "fetch-deployed-spec", "DEPLOYED_SPEC_LOCAL="+destination)
	output, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(output), "Error 18") {
		t.Fatalf("expected the download failure, got %v\n%s", err, output)
	}
	got, err := os.ReadFile(destination)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != original {
		t.Error("failed download replaced the vendored spec")
	}
}

func dryRun(t *testing.T, target string) string {
	t.Helper()

	out, err := makeCommand(t, "-n", target).Output()
	if err != nil {
		t.Fatalf("make -n %s: %v", target, err)
	}
	return string(out)
}

func makeCommand(t *testing.T, args ...string) *exec.Cmd {
	t.Helper()

	makePath, err := exec.LookPath("make")
	if err != nil {
		t.Skip("make is not installed")
	}

	cmd := exec.Command(makePath, append([]string{"--no-print-directory"}, args...)...)
	cmd.Dir = "../.."
	for _, variable := range os.Environ() {
		if !strings.HasPrefix(variable, "MAKE") && !strings.HasPrefix(variable, "MFLAGS=") {
			cmd.Env = append(cmd.Env, variable)
		}
	}

	return cmd
}
