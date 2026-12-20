package pkgpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nullify-platform/cli/internal/managed"
)

type devicePackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type deviceReply struct {
	Ecosystem       string       `json:"ecosystem"`
	Name            string       `json:"name"`
	Version         string       `json:"version"`
	Action          string       `json:"action"`
	Rule            string       `json:"rule"`
	Reason          string       `json:"reason"`
	RetryAfter      *time.Time   `json:"retry_after"`
	Requestable     bool         `json:"requestable"`
	Overridable     bool         `json:"overridable,omitempty"`
	EnforcementTier string       `json:"enforcement_tier,omitempty"`
	OpenRequest     *OpenRequest `json:"open_request"`
}

func (c *Checker) deviceChecks(ctx context.Context, pkgs []Package, manager string) []Verdict {
	verdicts := make([]Verdict, len(pkgs))
	byEco := map[Ecosystem][]int{}
	for i, p := range pkgs {
		if p.Problem != "" || !p.Ecosystem.Covered() {
			verdicts[i] = c.checkOne(ctx, p)
			continue
		}
		byEco[p.Ecosystem] = append(byEco[p.Ecosystem], i)
	}
	var checks sync.WaitGroup
	for eco, indexes := range byEco {
		checks.Go(func() {
			input := make([]devicePackage, len(indexes))
			for j, i := range indexes {
				input[j] = devicePackage{pkgs[i].Name, pkgs[i].Version}
			}
			replies, err := deviceDecisions(ctx, c.gateway, eco, manager, input)
			for j, i := range indexes {
				v := Verdict{Package: pkgs[i]}
				if err != nil {
					v.Status, v.Problem = StatusUnchecked, "cannot verify the managed gateway. Ask IT to check nullify-pkg status, enrollment and outbound network rules"
					verdicts[i] = v
					continue
				}
				d := replies[j]
				var tier EnforcementTier
				if d.EnforcementTier != "" {
					if parsed, ok := ParseEnforcementTier(d.EnforcementTier); ok {
						tier = parsed
					}
				}
				verdict := VerdictFromDecision(pkgs[i], Decision{
					Action:          d.Action,
					Rule:            d.Rule,
					Reason:          d.Reason,
					RetryAfter:      d.RetryAfter,
					Requestable:     d.Requestable,
					Overridable:     d.Overridable,
					EnforcementTier: tier,
					OpenRequest:     d.OpenRequest,
				})
				if v.Package.Version == "" {
					verdict.Resolved = "the gateway checks the selected version at download"
				}
				verdicts[i] = verdict
			}
		})
	}
	checks.Wait()
	return verdicts
}

func gateArgs(host string, eco Ecosystem, manager string) []string {
	args := []string{"gate", "--gateway", host, "--ecosystem", string(eco)}
	if eco == EcosystemPyPI && (manager == "pdm" || manager == "poetry" || manager == "pipenv") || eco == EcosystemConda && manager == "pixi" {
		args = append(args, "--manager", manager)
	}
	return args
}

func deviceDecisions(ctx context.Context, host string, eco Ecosystem, manager string, input []devicePackage) ([]deviceReply, error) {
	path, err := managed.PackageHelper()
	if err != nil {
		return nil, err
	}
	if input == nil {
		input = []devicePackage{}
	}
	data, err := json.Marshal(input)
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, path, gateArgs(host, eco, manager)...)
	cmd.Stdin = bytes.NewReader(data)
	cmd.Env = []string{}
	for _, entry := range os.Environ() {
		k, _, _ := strings.Cut(entry, "=")
		switch strings.ToUpper(k) {
		case "HOME", "SYSTEMROOT", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME", "ZDOTDIR":
		default:
			if !slices.ContainsFunc([]string{"PIP_", "UV_", "NPM_CONFIG_", "PNPM_CONFIG_", "YARN_", "CONDA", "BUN_"}, func(prefix string) bool { return strings.HasPrefix(strings.ToUpper(k), prefix) }) {
				continue
			}
		}
		cmd.Env = append(cmd.Env, entry)
	}
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%w: machine gate unavailable", ErrFirewall)
	}
	return parseDeviceReply(eco, input, out)
}

func parseDeviceReply(eco Ecosystem, input []devicePackage, out []byte) ([]deviceReply, error) {
	var replies []deviceReply
	if json.Unmarshal(out, &replies) != nil || replies == nil || len(replies) != len(input) {
		return nil, ErrFirewall
	}
	for i, d := range replies {
		switch d.Action {
		case "block", "hide", "allow", "audit", "warn", "block_with_override":
		default:
			return nil, ErrFirewall
		}
		if d.Ecosystem != string(eco) || d.Name != input[i].Name || d.Version != input[i].Version {
			return nil, ErrFirewall
		}
	}
	return replies, nil
}

// CheckGateway verifies the device before a native command with no named package.
func CheckGateway(ctx context.Context, host string, eco Ecosystem) error {
	return CheckManagerGateway(ctx, host, eco, "")
}

// CheckManagerGateway verifies the device and the launcher's required files.
func CheckManagerGateway(ctx context.Context, host string, eco Ecosystem, manager string) error {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	_, err := deviceDecisions(ctx, host, eco, manager, nil)
	return err
}
