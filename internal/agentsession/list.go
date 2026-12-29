package agentsession

import (
	"cmp"
	"fmt"
	"io"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/output"
)

// WriteCompactSessions prints session identifiers and status on narrow terminals.
func WriteCompactSessions(w io.Writer, sessions []models.EndpointsAgentSession, width int) error {
	cell := func(s string) string { return output.Cell(s, width) }
	line := func(s string) error {
		_, err := fmt.Fprintln(w, ansi.Truncate(s, width, "…"))
		return err
	}
	for _, session := range sessions {
		id := output.Cell(session.ID, len(session.ID))
		status := cell(cmp.Or(session.Display.Status, string(session.Status)))
		if session.NeedsMe {
			status = "Needs you · " + status
		}
		if ansi.StringWidth(id+"  "+status) > width {
			if _, err := fmt.Fprintln(w, id); err != nil {
				return err
			}
		} else {
			status = id + "  " + status
		}
		for _, extra := range []string{deref(session.RepoName), session.Owner.Name} {
			if extra != "" && ansi.StringWidth(status+" · "+cell(extra)) <= width {
				status += " · " + cell(extra)
			}
		}
		if err := line(status); err != nil {
			return err
		}
		title := cell(cmp.Or(session.Display.Title, deref(session.Title), deref(session.RepoName)))
		host := cell(cmp.Or(deref(session.HostLabel), session.HostKind))
		detail := strings.TrimSpace(cell(session.AgentBackend) + " " + host)
		if title != "" && detail != "" {
			detail = ansi.Truncate(detail, width/2, "…") + " · "
		}
		if err := line(detail + title); err != nil {
			return err
		}
	}
	return nil
}
