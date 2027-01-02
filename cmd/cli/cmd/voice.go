package cmd

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/topagent"
	"github.com/nullify-platform/cli/internal/tui"
	"github.com/nullify-platform/cli/internal/voice"
)

func (r *chatAssistantRunner) RunVoice(ctx context.Context, opts voice.Options) error {
	if r.authCtx == nil || usesMachineToken() {
		return errors.New("sign in with your personal account to use voice")
	}
	audio, err := voice.SystemAudio()
	if err != nil {
		return err
	}

	tokens, err := tokenManagerForAuth(ctx, r.authCtx, r.query)
	if err != nil {
		return err
	}
	token, err := tokens.Token(ctx)
	if err != nil {
		return errors.New("could not start voice, check your login and AI gateway access")
	}

	opts.Tools = topagent.BuildTools(topagent.ToolDeps{API: r.clientFn, Daemon: defaultTopAgentDaemon, WorkDir: r.cwd})
	if opts.Confirm != nil {
		opts.Tools.Register(localControlTool(chatFleetProviderWithHosts(defaultLocalDaemonClient, nil, nil)))
	}
	return voice.Run(ctx, token, audio, opts)
}

func runLiveTalk(cmd *cobra.Command) error {
	in, inputOK := cmd.InOrStdin().(*os.File)
	out, outputOK := cmd.OutOrStdout().(*os.File)
	if !inputOK || !outputOK || !term.IsTerminal(int(in.Fd())) || !term.IsTerminal(int(out.Fd())) {
		return usageError("run --live in an interactive terminal")
	}
	fmt.Fprint(out, "Send microphone audio to Nullify and play replies aloud? Agent tools are read-only. Usage charges may apply. Type start to continue, Ctrl+C to stop › ")
	answer, err := bufio.NewReader(in).ReadString('\n')
	if err != nil || strings.TrimSpace(answer) != "start" {
		return errors.New("voice cancelled")
	}

	ctx, stop := withStopSignals(cmd.Context())
	defer stop()
	authCtx, err := resolveCommandAuth(ctx)
	if err != nil {
		return err
	}
	runner := chatAssistantRunner{authCtx: authCtx, query: authCtx.QueryParams, clientFn: func(ctx context.Context) (*api.Client, error) {
		return orgAPIClient(ctx, authCtx, authCtx.QueryParams)
	}}
	err = runner.RunVoice(ctx, voice.Options{
		Transcript: func(speaker, text string) { fmt.Fprintln(out, speaker, chat.SafeLine(text)) },
		Status:     func(status string) { fmt.Fprintln(out, status) },
	})
	if ctx.Err() != nil {
		return nil
	}
	return err
}

func localControlTool(fleet tui.FleetProvider) topagent.Tool {
	return topagent.Tool{Spec: topagent.ToolSpec{
		Name:        "control_local_session",
		Description: "Pause, resume, stop or steer a session from list_local_sessions on this machine. Supply a message to steer.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"session_id":{"type":"string"},"action":{"type":"string","enum":["pause","resume","stop","steer"]},"message":{"type":"string"}},"required":["session_id","action"],"additionalProperties":false}`),
	}, Handler: func(ctx context.Context, data json.RawMessage) (string, error) {
		var in struct {
			ID              string `json:"session_id"`
			Action, Message string
		}
		if err := json.Unmarshal(data, &in); err != nil || strings.TrimSpace(in.ID) == "" {
			return "", errors.New("invalid local session")
		}
		id := fleetDaemonPrefix + in.ID
		var err error
		switch in.Action {
		case "pause":
			err = fleet.Pause(ctx, id)
		case "resume":
			err = fleet.Resume(ctx, id)
		case "stop":
			err = fleet.Stop(ctx, id)
		case "steer":
			if strings.TrimSpace(in.Message) == "" {
				return "", errors.New("missing steering message")
			}
			err = fleet.Steer(ctx, id, in.Message)
		default:
			return "", errors.New("invalid local action")
		}
		if err != nil {
			return "", err
		}
		return `{"sent":true}`, nil
	}}
}
