package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/gitfirewall"
	"github.com/spf13/cobra"
)

type pushOptions struct {
	target string
	dryRun bool
}

func parsePushOptions(args []string) (pushOptions, error) {
	var options pushOptions
	var repo string
	end := false
	invalid := usageError("use full Git push option names and an explicit remote. Custom transports and recursive pushes are unsupported")
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "" {
			return options, invalid
		}
		if end || !strings.HasPrefix(a, "-") {
			if options.target == "" {
				options.target = a
			}
			continue
		}
		if a == "--" {
			end = true
			continue
		}
		if !strings.HasPrefix(a, "--") {
			if len(a) == 1 {
				return options, invalid
			}
			for j := 1; j < len(a); j++ {
				switch a[j] {
				case 'n':
					options.dryRun = true
				case 'u', 'd', 'q', 'v', 'f', '4', '6':
				case 'o':
					if j == len(a)-1 {
						i++
						if i == len(args) || args[i] == "" || strings.HasPrefix(args[i], "-") {
							return options, invalid
						}
					}
					j = len(a)
				default:
					return options, invalid
				}
			}
			continue
		}
		key, value, attached := strings.Cut(a, "=")
		switch key {
		case "--repo", "--push-option", "--recurse-submodules":
			if !attached {
				i++
				if i == len(args) {
					return options, invalid
				}
				value = args[i]
			}
			if value == "" || strings.HasPrefix(value, "-") {
				return options, invalid
			}
			if key == "--repo" {
				if repo != "" {
					return options, invalid
				}
				repo = value
			}
			if key == "--recurse-submodules" && value != "no" && value != "check" {
				return options, invalid
			}
		case "--force-with-lease", "--signed":
		case "--dry-run":
			if attached {
				return options, invalid
			}
			options.dryRun = true
		case "--verify", "--ipv4", "--ipv6", "--no-recurse-submodules":
			if attached {
				return options, invalid
			}
		default:
			if strings.HasPrefix("--no-verify", key) {
				return options, usageError("the Developer firewall requires pre-push verification")
			}
			if attached {
				return options, invalid
			}
			switch strings.TrimPrefix(strings.TrimPrefix(key, "--"), "no-") {
			case "verbose", "quiet", "all", "branches", "mirror", "delete", "tags", "porcelain", "force", "force-if-includes", "thin", "set-upstream", "progress", "prune", "follow-tags", "atomic":
			default:
				return options, invalid
			}
		}
	}
	if repo != "" {
		if options.target != "" {
			return options, invalid
		}
		options.target = repo
	}
	if strings.ContainsAny(options.target, "\r\n\x00") || len(options.target) > 4096 {
		return options, invalid
	}
	return options, nil
}

func gitScopeArgs() ([]string, error) {
	selectedHost, selectedOrg := host, orgFlag
	if selectedHost == "" {
		selectedHost = os.Getenv("NULLIFY_HOST")
	}
	if selectedOrg == "" {
		selectedOrg = os.Getenv("NULLIFY_ORG")
	}
	bundle, _, err := enteredCABundle()
	if err != nil {
		return nil, err
	}
	var args []string
	for _, flag := range []struct{ name, value string }{{"host", selectedHost}, {"org", selectedOrg}, {"ca-bundle", bundle}} {
		if flag.value != "" {
			args = append(args, "--"+flag.name+"="+flag.value)
		}
	}
	return args, nil
}

func preflightGitPush(ctx context.Context, cmd *cobra.Command, self, dir, target string, single bool, overrideReason string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	args, err := gitScopeArgs()
	if err != nil {
		return err
	}
	args = append(args, "git")
	if gitNoCache(cmd) {
		args = append(args, "--no-cache")
	}
	if overrideReason != "" {
		args = append(args, "--override-reason="+overrideReason)
	}
	args = append(args, "check-destination")
	if single {
		args = append(args, "--one")
	}
	check := exec.CommandContext(ctx, self, args...)
	check.Dir, check.Env = dir, gitChildEnv()
	check.Stdin = strings.NewReader(target)
	check.Stdout, check.Stderr = cmd.ErrOrStderr(), cmd.ErrOrStderr()
	if err := check.Run(); err != nil {
		return withExitCode(ExitFindings, errors.New("the Developer firewall stopped the push before contacting the destination"))
	}
	return nil
}

func checkGitDestination(ctx context.Context, cmd *cobra.Command, single bool) error {
	raw, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), 4097))
	if err != nil || len(raw) > 4096 || bytes.ContainsAny(raw, "\r\n\x00") {
		return usageError("invalid Git destination")
	}
	if managedPush() && (managedSettings.Org == "" || managedSettings.Host == "") {
		return errors.New("the managed Developer firewall requires a workspace host and organisation")
	}
	if gitNoCache(cmd) {
		ctx = gitfirewall.WithNoCache(ctx)
	}
	target := string(raw)
	local := !single && !managedPush() && gitfirewall.LocalDestination(ctx, ".", target)
	personal := !single && (local || !managedSettings.Present())
	timeout := pushPolicyTimeout
	if personal {
		timeout = personalPolicyTimeout
	}
	authCtx, p, err := gitPolicyWithin(ctx, timeout)
	if err != nil && personal {
		return nil
	}
	if err != nil {
		return err
	}
	client := authCtx.APIClient()
	decision := p.CheckDestinations(ctx, ".", target, single)
	for _, f := range decision.Findings {
		fmt.Fprintf(cmd.ErrOrStderr(), "Developer firewall [destination] %s\n", f.Message)
	}
	repo := gitfirewall.Repository(target)
	if repo == "" {
		repo = currentGitRepoCanonical(ctx)
	}
	if repo == "" {
		repo = target
	}
	overrideReason := ""
	if !single {
		overrideReason = gitOverrideReason(cmd)
	}
	overridden, evErr := gitfirewall.ReportDecisionEvents(ctx, client, p, "push", repo, nil, decision, overrideReason)
	if evErr != nil {
		return withExitCode(ExitFindings, evErr)
	}
	if overridden {
		printGitOverrideRecorded(cmd.ErrOrStderr(), p.OverrideNotifySecurity)
		return nil
	}
	if decision.Blocked {
		if !single && decision.OverridableOnly {
			printGitOverrideHint(cmd.ErrOrStderr(), "push", p.OverrideNotifySecurity)
		}
		return withExitCode(ExitFindings, errors.New("blocked Git push destination"))
	}
	return nil
}
