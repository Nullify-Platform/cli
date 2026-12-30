package providerhome

import (
	"context"
	"encoding/json"
	"math"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/agentwire"
)

// Capacity contains no account identity or provider login data.
type Capacity = agentwire.SubscriptionCapacity

type usageCLIKey struct{}

// WithUsageCLI sets the host owner's usage helper for one capacity check.
func WithUsageCLI(ctx context.Context, path string) context.Context {
	return context.WithValue(ctx, usageCLIKey{}, path)
}

type usageReport struct {
	Profile string `json:"profile"`
	Error   string `json:"error"`
	Windows []struct {
		Window string   `json:"window"`
		Used   *float64 `json:"used_percent"`
	} `json:"windows"`
}

func capacityFromReport(agent, name string, data []byte, now time.Time) Capacity {
	row := Capacity{AgentBackend: agent, Profile: name, State: "unknown", CheckedAt: now.Unix()}
	var reports []usageReport
	if json.Unmarshal(data, &reports) != nil || len(reports) != 1 || reports[0].Profile != name {
		return row
	}
	report := reports[0]
	if report.Error != "" {
		if strings.Contains(report.Error, "signed out") || strings.Contains(report.Error, "not logged in") {
			row.State = "signed_out"
		}
		return row
	}
	remaining := 100
	weekly := false
	for _, window := range report.Windows {
		switch window.Window {
		case "Current week", "Current week (all models)":
			weekly = true
		case "Current session":
		default:
			continue
		}
		if window.Used == nil || *window.Used < 0 || *window.Used > 100 {
			return row
		}
		remaining = min(remaining, int(math.Floor(100-*window.Used)))
	}
	if !weekly && remaining > 0 {
		return row
	}
	row.RemainingPercent = &remaining
	row.State = "available"
	if remaining == 0 {
		row.State = "limited"
	}
	return row
}

// LoadCapacity checks only configured aliases. It discards provider details and raw errors.
func LoadCapacity(ctx context.Context, agent string, names []string) []Capacity {
	if len(names) > 16 || ValidatePoolNames(agent, names) != nil {
		return nil
	}
	helper, _ := ctx.Value(usageCLIKey{}).(string)
	if !filepath.IsAbs(helper) {
		return nil
	}
	provider := agent
	if agent == "claude-code" {
		provider = "claude"
	}
	rows := make([]Capacity, len(names))
	for i, name := range names {
		rows[i] = capacityFromReport(agent, name, nil, time.Now())
		if ctx.Err() != nil {
			continue
		}
		check, cancel := context.WithTimeout(ctx, 35*time.Second)
		cmd := exec.CommandContext(check, helper, "subscription", "usage", provider, name, "--json")
		cmd.WaitDelay = time.Second
		data, err := cmd.Output()
		if check.Err() == nil {
			row := capacityFromReport(agent, name, data, time.Now())
			if err == nil || row.State == "signed_out" {
				rows[i] = row
			}
		}
		cancel()
	}
	return rows
}
