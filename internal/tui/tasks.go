package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/localtools"
	"github.com/nullify-platform/cli/internal/tui/transcript"
)

// shellTask is a command that the user typed after "!" and moved to the background with ctrl+b.
type shellTask struct {
	id      int
	command string
	cancel  context.CancelFunc
	started time.Time
	ended   time.Time
	done    bool
	stopped bool
	result  localtools.Result
}

// state returns the state of the task in a word.
func (t *shellTask) state() string {
	switch {
	case !t.done && t.stopped:
		return "stopping"
	case !t.done:
		return "running"
	case t.stopped:
		return "stopped"
	case t.result.Outcome == localtools.OutcomeOK:
		return "done"
	default:
		return "failed"
	}
}

// background moves the running "!" command to the background. Without one, ctrl+b moves the cursor back, as in
// readline.
func (m model) background() (model, bool) {
	if m.userRun == nil {
		return m, false
	}
	run := m.userRun
	m.userRun = nil
	m.tasks = append(m.tasks, &shellTask{id: run.id, command: run.command, cancel: run.cancel, started: m.now()})
	m.setHint("The command runs in the background. Type /tasks to see it.")
	return m, true
}

func (m model) findTask(id int) *shellTask {
	for _, task := range m.tasks {
		if task.id == id {
			return task
		}
	}
	return nil
}

// backgroundDone records the result of a background command and says that it ended. Its output is not sent to
// Nullify; /tasks shows it.
func (m model) backgroundDone(task *shellTask, result localtools.Result) (tea.Model, tea.Cmd) {
	task.done, task.ended, task.result = true, m.now(), result
	kind := transcript.NoticeDim
	if task.state() == "failed" {
		kind = transcript.NoticeError
	}
	text := fmt.Sprintf("Background command %s: ! %s. Type /tasks to see its output.", task.state(), chat.SafeLine(task.command))
	return m, m.notice(kind, text)
}

// runTasks lists the background commands. Enter shows the output of one and x stops it.
func runTasks(m model, _ string) (model, tea.Cmd) {
	if len(m.tasks) == 0 {
		m.setHint("No commands run in the background. Press ctrl+b while a ! command runs to move it there.")
		return m, nil
	}
	p := &infoPanel{kind: infoList, title: "Background commands", help: "Enter to see the output · x to stop · esc to close",
		onPick: showTaskOutput, onKey: stopTask}
	p.items = m.taskRows()
	p.selected = len(p.items) - 1
	return m.openInfo(p), nil
}

func (m model) taskRows() []string {
	rows := make([]string, len(m.tasks))
	for i, task := range m.tasks {
		end := m.now()
		if task.done {
			end = task.ended
		}
		took := transcript.FormatElapsed(end.Sub(task.started))
		rows[i] = fmt.Sprintf("#%d  %-8s %6s  ! %s", task.id, task.state(), took, ansi.Truncate(chat.SafeLine(task.command), 80, "…"))
	}
	return rows
}

func showTaskOutput(m model, i int) (model, tea.Cmd) {
	task := m.tasks[i]
	lines := []string{m.theme.Muted.Render("It still runs. Its output shows here when it ends.")}
	if task.done {
		lines = strings.Split(strings.TrimRight(chat.SafeText(task.result.Output), "\n"), "\n")
		if summary := chat.SafeLine(task.result.Summary); summary != "" {
			lines = append(lines, "", m.theme.Muted.Render(summary))
		}
	}
	return m.openInfo(newPager(fmt.Sprintf("#%d %s: ! %s", task.id, task.state(), chat.SafeLine(task.command)), lines)), nil
}

func stopTask(m model, key string, i int) (model, tea.Cmd) {
	if key != "x" {
		return m, nil
	}
	task := m.tasks[i]
	if !task.done && !task.stopped {
		task.stopped = true
		task.cancel()
	}
	m.info.items = m.taskRows()
	return m, nil
}

// toggleChecklist shows or hides the subtasks of the current reply.
func (m model) toggleChecklist() model {
	m.showChecklist = !m.showChecklist
	return m
}

// checklistView returns the subtasks of the current reply, for ctrl+t.
func (m model) checklistView() string {
	if !m.showChecklist {
		return ""
	}
	lines := []string{m.theme.Bold.Render("  Subtasks of this reply") + m.theme.Muted.Render(" (ctrl+t to hide)")}
	if len(m.checklist) == 0 {
		lines = append(lines, m.theme.Muted.Render("  None yet. Nullify lists them here when it splits a reply into subtasks."))
	}
	for _, item := range m.checklist {
		mark := m.theme.Accent.Render("  ◻ ")
		if item.done {
			mark = m.theme.Success.Render("  ✔ ")
		}
		lines = append(lines, mark+item.description)
	}
	width := m.mainWidth()
	for i := range lines {
		lines[i] = ansi.Truncate(lines[i], width, "…")
	}
	return strings.Join(lines, "\n")
}
