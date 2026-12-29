package agentsession

import (
	"bytes"
	"strconv"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/api/models"
)

func TestCompactAgentSessions(t *testing.T) {
	const id = "01JFQ3Y0A1B2C3D4E5F6G7H8J9"
	repo := "acme/api"
	session := models.EndpointsAgentSession{
		ID: id, NeedsMe: true, AgentBackend: "codex", HostKind: "sandbox", RepoName: &repo,
		Display: models.EndpointsAgentSessionDisplay{Status: "Waiting", Title: "\x1b[2JFix\n" + strings.Repeat("界", 60)},
	}
	for _, width := range []int{32, 48, 80, 119} {
		t.Run(strconv.Itoa(width), func(t *testing.T) {
			var out bytes.Buffer
			require.NoError(t, WriteCompactSessions(&out, []models.EndpointsAgentSession{session}, width))
			text := out.String()
			require.Contains(t, text, id)
			require.Contains(t, text, "Needs you · Waiting")
			require.Contains(t, text, "codex sandbox · Fix")
			require.NotContains(t, text, "\x1b")
			lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
			if width >= 80 {
				require.Len(t, lines, 2)
				require.Contains(t, text, repo)
			}
			for _, line := range lines {
				require.LessOrEqual(t, ansi.StringWidth(line), width)
			}
		})
	}
}
