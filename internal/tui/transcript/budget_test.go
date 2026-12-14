package transcript

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestChatErrorText(t *testing.T) {
	zone := time.FixedZone("AEDT", 11*60*60)
	msg := "This workspace has reached its daily AI budget. Try again after 14 Dec 2026, 05:21:40 UTC. You can still use the action item's controls directly."
	require.Equal(t, "This workspace has reached its daily AI budget. Retry after 14 Dec 2026, 16:21:40 AEDT.", chatErrorText(msg, zone))
	renderer := Renderer{Theme: NewTheme(false)}
	for _, item := range []Item{NoticeItem{Kind: NoticeError, Text: msg}, AnswerItem{Markdown: msg}} {
		text := renderer.Render(item, 160)
		require.Contains(t, text, "Retry after")
		require.NotContains(t, text, "action item")
	}
	require.Equal(t, "Unknown failure", chatErrorText("Unknown failure", zone))
}
