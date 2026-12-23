package main

import (
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// TestGenerateReadsOnlyFetchedSpecs keeps every spec that make generate-api
// merges at the same SPEC_REF. A spec that make fetch-spec does not refresh
// goes stale, and its schemas then conflict with the next bundle.
func TestGenerateReadsOnlyFetchedSpecs(t *testing.T) {
	fetched := map[string]bool{}
	for _, match := range regexp.MustCompile(`> (\S+)`).FindAllStringSubmatch(dryRun(t, "fetch-spec"), -1) {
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

func dryRun(t *testing.T, target string) string {
	t.Helper()

	makePath, err := exec.LookPath("make")
	if err != nil {
		t.Skip("make is not installed")
	}

	cmd := exec.Command(makePath, "--no-print-directory", "-n", target)
	cmd.Dir = "../.."
	for _, variable := range os.Environ() {
		if !strings.HasPrefix(variable, "MAKE") && !strings.HasPrefix(variable, "MFLAGS=") {
			cmd.Env = append(cmd.Env, variable)
		}
	}

	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("make -n %s: %v", target, err)
	}
	return string(out)
}
