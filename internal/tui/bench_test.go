package tui

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/tui/transcript"
)

func BenchmarkKeystrokeToView(b *testing.B) {
	opts := Options{
		Org:         "acme",
		Host:        "acme.nullify.ai",
		Version:     "1.2.3",
		Cwd:         "/work/payments",
		PersonaMode: auth.ModeDev,
		Now:         func() time.Time { return viewNow },
	}
	m := newModel(context.Background(), opts, &backgroundWork{})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	m = next.(model)
	key := tea.KeyPressMsg{Code: 'a', Text: "a"}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if i%32 == 0 {
			m.input.Reset()
		}
		updated, _ := m.Update(key)
		m = updated.(model)
		_ = m.View()
	}
}

func BenchmarkStreamingMarkdownChunk(b *testing.B) {
	opts := Options{
		Org:     "acme",
		Host:    "acme.nullify.ai",
		Version: "1.2.3",
		Cwd:     "/work/payments",
		Color:   true,
		Now:     func() time.Time { return viewNow },
	}
	m := newModel(context.Background(), opts, &backgroundWork{})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 110, Height: 34})
	m = next.(model)

	base := strings.Repeat("## Analysis\n\nChecking `auth/middleware.go` for SQL injection and missing authz checks.\n\n", 40)
	m.state.Turn = &transcript.Turn{
		RequestID: "bench-req",
		Started:   viewNow,
		Stream:    base,
	}
	// Warm the cache for steady-state spinner ticks vs chunk appends.
	_ = m.View()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if i%4 == 0 {
			m.state.Turn.Stream = base + fmt.Sprintf("chunk-%d", i)
		} else {
			m.spinner++
		}
		_ = m.View()
	}
}

func BenchmarkWindowResize(b *testing.B) {
	opts := Options{
		Org:     "acme",
		Host:    "acme.nullify.ai",
		Version: "1.2.3",
		Cwd:     "/work/payments",
		Color:   true,
		Now:     func() time.Time { return viewNow },
	}
	m := newModel(context.Background(), opts, &backgroundWork{})
	m.width, m.height = 100, 32

	for i := range 2000 {
		m.scrollback.append(outputMsg{
			item: transcript.AnswerItem{
				Markdown: fmt.Sprintf("### Finding %d\n\nDetected issue in `service/handler_%d.go`: sanitize user input.", i, i),
			},
		}, m.render, m.width)
	}

	widths := []int{80, 100, 120, 140}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		w := widths[i%len(widths)]
		updated, _ := m.Update(tea.WindowSizeMsg{Width: w, Height: 32})
		m = updated.(model)
		_ = m.View()
	}
}

func BenchmarkMultiAgentFleetRender(b *testing.B) {
	opts := Options{
		Org:         "acme",
		Host:        "acme.nullify.ai",
		Version:     "1.2.3",
		Cwd:         "/work/payments",
		PersonaMode: auth.ModeSec,
		Color:       true,
		Now:         func() time.Time { return viewNow },
	}
	m := newModel(context.Background(), opts, &backgroundWork{})
	m.width, m.height = 140, 38
	m.fleet.railOpen = true

	statuses := []FleetStatus{
		FleetStatusNeedsApproval,
		FleetStatusRunning,
		FleetStatusPaused,
		FleetStatusCompleted,
		FleetStatusFailed,
		FleetStatusStopped,
	}
	targets := []FleetTarget{FleetTargetLocal, FleetTargetDaemon, FleetTargetSandbox, FleetTargetWorkflow}
	remote := make([]FleetAgent, 16)
	for i := range 16 {
		st := statuses[i%len(statuses)]
		a := FleetAgent{
			ID:                fmt.Sprintf("agent-%02d", i),
			Name:              fmt.Sprintf("worker-%02d", i),
			Target:            targets[i%len(targets)],
			Host:              "office2",
			Backend:           "claude-code",
			Model:             "sonnet",
			Status:            st,
			StartedAt:         viewNow.Add(-time.Duration(i+1) * time.Minute),
			UpdatedAt:         viewNow.Add(-time.Duration(i) * time.Second),
			LiveLine:          fmt.Sprintf("Running stage %d checks", i),
			ProgressPct:       (i * 7) % 100,
			SpentMicrocredits: int64(250_000 * (i + 1)),
		}
		if st == FleetStatusNeedsApproval {
			a.PendingApproval = &FleetApproval{ID: fmt.Sprintf("ap-%d", i), Summary: "Apply security patch"}
		}
		remote[i] = a
	}
	m.fleet.remote = remote

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = m.View()
	}
}

func BenchmarkModelInit(b *testing.B) {
	opts := Options{
		Org:         "acme",
		TenantID:    "t-123",
		Host:        "acme.nullify.ai",
		Version:     "1.2.3",
		Cwd:         "/work/payments",
		PersonaMode: auth.ModeDev,
		Repo:        chat.Repo{Root: "/work/payments", Remote: "github.com/acme/payments", Branch: "main"},
		Now:         func() time.Time { return viewNow },
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m := newModel(context.Background(), opts, &backgroundWork{})
		_ = m.Init()
	}
}

func BenchmarkFleet16LocalAgents(b *testing.B) {
	opts := Options{
		Org:         "acme",
		Host:        "acme.nullify.ai",
		Version:     "1.2.3",
		Cwd:         "/work/payments",
		PersonaMode: auth.ModeSec,
		Color:       true,
		Now:         func() time.Time { return viewNow },
	}
	m := newModel(context.Background(), opts, &backgroundWork{})
	m.width, m.height = 140, 40
	m.fleet.railOpen = true

	report := strings.Repeat("### Security Finding\nChecked SQL query builders and auth guards across handler paths.\n\n", 12)
	for i := range 16 {
		m.agentJobs = append(m.agentJobs, &agentJob{
			id:        i + 1,
			name:      fmt.Sprintf("audit-%02d", i+1),
			task:      "Audit payments service endpoints",
			target:    FleetTargetLocal,
			provider:  "gateway",
			roles:     []string{"explorer", "reviewer", "tester"},
			results:   []string{report, report, ""},
			completed: []bool{true, true, false},
			state:     "running",
			startedAt: viewNow.Add(-time.Duration(i+1) * time.Minute),
			updatedAt: viewNow.Add(-time.Duration(i) * time.Second),
			liveLine:  fmt.Sprintf("Step 3/3 tester (%d)", i+1),
		})
	}
	m.bumpFleetVersion()
	_ = m.View()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = m.View()
	}
}

func BenchmarkStreaming64KBChunk(b *testing.B) {
	opts := Options{
		Org:     "acme",
		Host:    "acme.nullify.ai",
		Version: "1.2.3",
		Cwd:     "/work/payments",
		Color:   true,
		Now:     func() time.Time { return viewNow },
	}
	m := newModel(context.Background(), opts, &backgroundWork{})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	m = next.(model)

	base := strings.Repeat("## Analysis\n\nChecking `auth/middleware.go` for SQL injection, CSRF, and missing authz checks in handler pipelines.\n\n", 560)
	m.state.Turn = &transcript.Turn{
		RequestID:     "bench-64k",
		Started:       viewNow,
		Stream:        base,
		StreamVersion: 1,
	}
	_ = m.View()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if i%4 == 0 {
			m.state.Turn.Stream = base + fmt.Sprintf("\nchunk-%d", i)
			m.state.Turn.StreamVersion++
		} else {
			m.spinner++
		}
		_ = m.View()
	}
}
