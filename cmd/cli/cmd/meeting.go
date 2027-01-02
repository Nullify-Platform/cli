package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/nullify-platform/cli/internal/meeting"
)

func init() {
	rootCmd.AddCommand(newMeetingCmd())
}

func newMeetingCmd() *cobra.Command {
	parent := &cobra.Command{Use: "meeting", Short: "Invite Nullify Assistant into a live call"}
	var port int
	join := &cobra.Command{
		Use: "join", Short: "Join a Google Meet or Zoom call with a voice-only Assistant",
		Long: "Invite Nullify Assistant after everyone on the call agrees. Set ATTENDEE_API_KEY and NULLIFY_MEETING_ORIGIN (a public wss:// host forwarding /nullify/audio/ to 127.0.0.1 on the selected port). Sign in with a personal account on a voice-enabled instance. Paste the private link at the prompt. Ctrl+C ends the call for Nullify.",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) != 0 {
				return usageError("enter the meeting link at the private prompt instead of passing arguments")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if usesMachineToken() {
				return errors.New("sign in with your personal account to use meeting voice")
			}
			cfg := meeting.Config{Key: os.Getenv("ATTENDEE_API_KEY"), Origin: os.Getenv("NULLIFY_MEETING_ORIGIN"), Port: port}
			if err := cfg.Validate(); err != nil {
				return err
			}
			in, ok := cmd.InOrStdin().(*os.File)
			if !ok || !term.IsTerminal(int(in.Fd())) {
				return errors.New("run meeting join in an interactive terminal to confirm consent")
			}
			out := cmd.ErrOrStderr()
			link, err := confirmInvitation(in, out)
			if err != nil {
				return err
			}
			ctx, stop := withStopSignals(cmd.Context())
			defer stop()
			tokens, err := resolveGatewayTokenManager(ctx)
			if err != nil {
				return err
			}
			return cfg.Join(ctx, link, tokens, out)
		},
	}
	join.Flags().IntVar(&port, "port", 18749, "Loopback port for the WebSocket forwarder")
	parent.AddCommand(join)
	return parent
}

func confirmInvitation(in *os.File, out io.Writer) (string, error) {
	fd := int(in.Fd())
	state, err := term.MakeRaw(fd)
	if err != nil {
		return "", err
	}
	defer func() { _ = term.Restore(fd, state) }()
	terminal := term.NewTerminal(struct {
		io.Reader
		io.Writer
	}{in, out}, "")
	link, err := terminal.ReadPassword("Google Meet or Zoom link (hidden) › ")
	if err != nil {
		return "", errors.New("meeting invitation cancelled")
	}
	link = strings.TrimSpace(link)
	provider, err := meeting.Provider(link)
	if err != nil {
		return "", err
	}
	fmt.Fprintf(terminal, "Invite Nullify Assistant to %s?\nAttendee receives the link. Attendee, your forwarder and Nullify process live call audio.\nEveryone can hear replies. Workspace tools are off. Usage charges may apply.\n", provider)
	terminal.SetPrompt("If everyone agrees, type join › ")
	answer, err := terminal.ReadLine()
	if err != nil || answer != "join" {
		return "", errors.New("meeting invitation cancelled")
	}
	return link, nil
}
