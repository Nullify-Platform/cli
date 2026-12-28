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

func TestGenerateReadsFetchedSpecsAndVendoredAgentSessions(t *testing.T) {
	const sessionSpec = "spec/agent-sessions-openapi-public.yaml"
	const sharedRef = "1111111111111111111111111111111111111111"
	const sessionRef = "2222222222222222222222222222222222222222"

	fetch := dryRun(t, "fetch-spec", "SPEC_REF="+sharedRef)
	if strings.Contains(fetch, sessionSpec) || strings.Contains(fetch, "manager/api/openapi-public.yml") {
		t.Fatalf("shared spec fetch must preserve the vendored agent-session spec:\n%s", fetch)
	}

	fetched := map[string]bool{}
	for _, match := range regexp.MustCompile(`(?:> |mv -- "\$\w+" ")([^"\s]+)`).FindAllStringSubmatch(fetch, -1) {
		fetched[match[1]] = true
	}

	generate := dryRun(t, "generate-api")
	if !strings.Contains(generate, "--extra-spec "+sessionSpec) {
		t.Fatalf("generation must include %s", sessionSpec)
	}
	for _, input := range regexp.MustCompile(`--(?:extra-)?spec (\S+)`).FindAllStringSubmatch(generate, -1) {
		if input[1] != sessionSpec && !fetched[input[1]] {
			t.Errorf("make generate-api reads %s, which make fetch-spec does not refresh", input[1])
		}
	}

	refresh := dryRun(t, "fetch-agent-sessions-spec", "SPEC_REF="+sharedRef, "AGENT_SESSIONS_SPEC_REF="+sessionRef)
	if !strings.Contains(refresh, "manager/api/openapi-public.yml?ref="+sessionRef) ||
		strings.Contains(refresh, sharedRef) ||
		!strings.Contains(refresh, `mv -- "$subset" "`+sessionSpec+`"`) {
		t.Fatalf("session spec refresh must use its own commit and replace the snapshot:\n%s", refresh)
	}
}

func TestSpecDriftWatchesOnlyFetchedSpecs(t *testing.T) {
	workflow, err := os.ReadFile("../../.github/workflows/spec-drift.yml")
	if err != nil {
		t.Fatal(err)
	}

	watched := regexp.MustCompile(`(?m)^  \w*SPEC_PATH: (\S+)$`).FindAllStringSubmatch(string(workflow), -1)
	if len(watched) == 0 {
		t.Fatal("the spec-drift workflow watches no spec")
	}

	const sharedRef = "1111111111111111111111111111111111111111"
	fetch := dryRun(t, "fetch-spec", "SPEC_REF="+sharedRef)
	for _, path := range watched {
		if !strings.Contains(fetch, path[1]+"?ref="+sharedRef) {
			t.Errorf("the spec-drift workflow watches %s, which make fetch-spec does not refresh at SPEC_REF", path[1])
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

func dryRun(t *testing.T, target string, variables ...string) string {
	t.Helper()

	out, err := makeCommand(t, append([]string{"-n", target}, variables...)...).Output()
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
