package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/managed"
	"github.com/nullify-platform/cli/internal/toolchain"
)

var plainToolCommand = regexp.MustCompile(`^[a-z][a-z0-9-]*( [a-zA-Z0-9@%_+.,:/=-]+)*$`)

func managedShellLaunch(ctx context.Context, command string) (string, []string, error) {
	response, err := toolchain.Fetch(ctx, managedGateway())
	if err != nil {
		return "", nil, err
	}
	args, err := managedShellArgs(response.ManagedTools, command)
	if err != nil || args == nil {
		return "", nil, err
	}
	path, err := os.Executable()
	if err != nil {
		return "", nil, err
	}
	if err := managed.VerifyPackageExecutable(path); err != nil {
		return "", nil, err
	}
	return path, args, nil
}

func managedShellArgs(policy toolchain.Policy, command string) ([]string, error) {
	line := strings.TrimSpace(command)
	name, _, _ := strings.Cut(line, " ")
	if !plainToolCommand.MatchString(line) || !slices.Contains(toolchain.Names(), name) {
		if policy.Mode == "locked" {
			return nil, errors.New("locked mode requires one approved tool and plain arguments. Use /toolchains to see available tools")
		}
		return nil, nil
	}
	if policy.Mode == "locked" {
		if _, ok := policy.RuleFor(name); !ok {
			return nil, errors.New("this tool is outside the locked policy")
		}
	}
	if name == "docker" && !policy.DockerEnabled {
		return nil, errors.New("the Docker command is disabled by the managed tool policy")
	}
	return append([]string{"tools", "run", "--"}, strings.Fields(line)...), nil
}

func toolchainStatus(dir string) func(context.Context, string) (string, error) {
	return func(ctx context.Context, args string) (string, error) {
		if strings.TrimSpace(args) != "" {
			return "", errors.New("use /toolchains without arguments")
		}
		m, err := managedToolManager()
		if err != nil {
			return "", err
		}
		response, rows, err := m.Inspect(ctx, dir)
		if err != nil {
			return "", err
		}
		return formatToolchainStatus(response, rows), nil
	}
}

func formatToolchainStatus(response toolchain.Response, rows []toolchain.Status) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Tool policy %d · %s mode\n", response.Revision, response.ManagedTools.Mode)
	if response.ManagedTools.DockerEnabled {
		b.WriteString("Docker permitted by policy. Check the Docker rule and builder before use.\n")
	} else {
		b.WriteString("Docker disabled by policy.\n")
	}
	if response.ManagedTools.Mode == "locked" {
		b.WriteString("Shell commands must call one approved tool with plain arguments.\n")
	}
	missing := false
	selected := 0
	for _, row := range rows {
		if !row.Selected {
			continue
		}
		selected++
		state := "verified"
		if !row.Installed {
			missing = true
			state = "missing"
		}
		fmt.Fprintf(&b, "%s@%s · %s\n", row.Name, row.Version, state)
	}
	if selected == 0 {
		b.WriteString("No tools selected for this device.\n")
	}
	if missing {
		b.WriteString("Ask IT to run nullify tools sync in a trusted folder.\n")
	}
	return b.String()
}
