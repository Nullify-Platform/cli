package cmd

import (
	"bytes"
	"github.com/stretchr/testify/require"
	"strings"
	"testing"
)

func TestMeetingRequiresInteractiveConsent(t *testing.T) {
	t.Setenv("ATTENDEE_API_KEY", "synthetic")
	t.Setenv("NULLIFY_MEETING_ORIGIN", "wss://example.org")
	t.Setenv("NULLIFY_TOKEN", "")
	c := newMeetingCmd()
	var out bytes.Buffer
	c.SetOut(&out)
	c.SetErr(&out)
	c.SetIn(strings.NewReader("https://zoom.us/j/123456789?pwd=private\njoin\n"))
	c.SetArgs([]string{"join"})
	require.ErrorContains(t, c.Execute(), "interactive terminal")
	c.SetArgs([]string{"join", "https://zoom.us/j/123456789?pwd=private"})
	require.ErrorContains(t, c.Execute(), "private prompt")
	require.NotContains(t, out.String(), "pwd=")
}
