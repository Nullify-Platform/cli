package cmd

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/client"
	"github.com/nullify-platform/cli/internal/instance"
	"github.com/nullify-platform/cli/internal/logger"
	"github.com/nullify-platform/cli/internal/topagent"
	"github.com/nullify-platform/cli/internal/tui"
)

func init() {
	rootCmd.AddCommand(newTalkCmd())
}

// talkRuntime holds the active agent and optional voice I/O for nullify talk.
type talkRuntime struct {
	agent    *topagent.Agent
	speaker  talkSpeaker
	listener talkListener
}

type talkSpeaker interface {
	Backend() string
	Speak(ctx context.Context, text string) error
	Stop()
	Speaking() bool
	Wait(ctx context.Context) error
}

type talkListener interface {
	Listen(ctx context.Context) (string, error)
}

type talkOptions struct {
	live     bool
	voice    bool
	ttsVoice string
	ttsRate  int
	sttCmd   string
	model    string
	asJSON   bool
}

var talkRuntimeFactory = resolveTalkRuntime

func newTalkCmd() *cobra.Command {
	var opts talkOptions

	cmd := &cobra.Command{
		Use:     "talk [prompt]",
		Aliases: []string{"assistant"},
		Short:   "Ask Assistant about your agents or give them instructions",
		Long: "Start an interactive stateless conversation with the Nullify top-level client agent directly over the AI Gateway.\n\n" +
			"The conversation stays in memory only (use /clear to reset instantly). Pass a prompt argument for a single turn, " +
			"or use --voice for spoken replies. With --stt-cmd, press Enter on an empty line to dictate and send one message.",
		Example: "  nullify talk\n" +
			"  nullify talk --voice\n" +
			"  nullify talk --live\n" +
			"  nullify talk \"list my running agent sessions\"\n" +
			"  nullify talk \"check open action items\" --json",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if opts.live {
				if len(args) != 0 || cmd.Flags().NFlag() != 1 {
					return usageError("use --live without a prompt or other flags")
				}
				return runLiveTalk(cmd)
			}
			if opts.ttsRate < 0 {
				return usageError("--tts-rate must be zero or positive")
			}

			ctx, stop := withStopSignals(cmd.Context())
			defer stop()

			rt, err := talkRuntimeFactory(ctx, opts)
			if err != nil {
				return err
			}
			defer func() {
				if rt.speaker != nil {
					rt.speaker.Stop()
				}
			}()

			if len(args) == 1 {
				return runTalkOnce(ctx, cmd, rt, args[0], opts)
			}
			return runTalkREPL(ctx, cmd, rt, opts)
		},
	}

	cmd.Flags().BoolVar(&opts.live, "live", false, "Stream microphone audio to Nullify for a read-only conversation (requires SoX)")
	cmd.Flags().BoolVar(&opts.voice, "voice", false, "Speak replies using system text-to-speech and optional dictation")
	cmd.Flags().StringVar(&opts.ttsVoice, "tts-voice", "", "Override the system TTS voice name (for example a macOS say voice)")
	cmd.Flags().IntVar(&opts.ttsRate, "tts-rate", 0, "Speech rate in words per minute (0 uses the system default)")
	cmd.Flags().StringVar(&opts.sttCmd, "stt-cmd", "", "Trusted shell command that prints one transcript to stdout (default $NULLIFY_STT_CMD)")
	cmd.Flags().StringVar(&opts.model, "model", "auto", "Model override (default auto selects a fast model from allowedModels)")
	cmd.Flags().BoolVar(&opts.asJSON, "json", false, "Output JSON (single-turn prompt mode)")

	return cmd
}

func resolveTalkRuntime(ctx context.Context, opts talkOptions) (*talkRuntime, error) {
	authCtx, err := resolveCommandAuth(ctx)
	if err != nil {
		return nil, err
	}
	gw, err := newTopAgentGatewayClient(ctx, authCtx, authCtx.QueryParams, opts.model)
	if err != nil {
		return nil, err
	}
	cwd, _ := os.Getwd()
	tools := topagent.BuildTools(topagent.ToolDeps{
		API: func(callCtx context.Context) (*api.Client, error) {
			return orgAPIClient(callCtx, authCtx, authCtx.QueryParams)
		},
		Daemon:  defaultTopAgentDaemon,
		WorkDir: cwd,
	})
	agent, err := topagent.NewAgent(topagent.AgentConfig{
		Client: gw,
		Tools:  tools,
		Model:  opts.model,
	})
	if err != nil {
		return nil, err
	}

	rt := &talkRuntime{agent: agent}
	if opts.voice {
		rt.enableVoice(opts)
	}
	return rt, nil
}

func (rt *talkRuntime) enableVoice(opts talkOptions) {
	if rt.speaker == nil {
		if spk, err := topagent.NewSystemSpeaker(topagent.SpeakerConfig{
			Voice: opts.ttsVoice,
			Rate:  opts.ttsRate,
		}); err == nil {
			rt.speaker = spk
		}
	}
	if rt.listener == nil {
		if listener := topagent.NewCommandListener(opts.sttCmd); listener != nil {
			rt.listener = listener
		}
	}
}

func (rt *talkRuntime) describeVoice(out io.Writer) {
	if rt.speaker != nil {
		_, _ = fmt.Fprintf(out, "Spoken replies use %s. Press Enter to stop playback.\n", rt.speaker.Backend())
	} else {
		_, _ = fmt.Fprintln(out, "No system speech synthesizer found. Replies will appear as text.")
	}
	if rt.listener != nil {
		_, _ = fmt.Fprintln(out, "Press Enter on an empty line to dictate and send one message.")
	} else {
		_, _ = fmt.Fprintf(out, "Type a message or configure --stt-cmd or $%s for dictation.\n", topagent.EnvSTTCommand)
	}
}

func newTopAgentGatewayClient(ctx context.Context, authCtx *commandAuthContext, query map[string]string, model string) (*topagent.GatewayClient, error) {
	authHost := cmp.Or(strings.TrimSpace(authCtx.AuthHost), strings.TrimSpace(authCtx.DataHost))
	getToken, refreshToken := mcpTokenProviders(authHost)
	httpClient, err := client.NewRefreshingHTTPClientWithContext(ctx, authHost, getToken, refreshToken)
	if err != nil {
		return nil, authError("%w", err)
	}
	return topagent.NewGatewayClient(topagent.GatewayConfig{
		BaseURL:       instance.BaseURL(authHost),
		AuthToken:     getToken,
		QueryParams:   query,
		APIHTTPClient: httpClient,
		Model:         model,
		UserAgent:     "Nullify-CLI/" + logger.Version,
	})
}

func defaultTopAgentDaemon() (topagent.LocalDaemon, error) {
	return defaultLocalDaemonClient()
}

func runTalkOnce(ctx context.Context, cmd *cobra.Command, rt *talkRuntime, prompt string, opts talkOptions) error {
	statusOut := cmd.ErrOrStderr()
	showStatus := !quiet && !opts.asJSON && resolvedOutputFormat(cmd, opts.asJSON) == "table"

	res, err := rt.agent.Send(ctx, prompt, func(ev topagent.Event) {
		if !showStatus {
			return
		}
		switch ev.Kind {
		case topagent.EventThinking:
			_, _ = fmt.Fprintln(statusOut, "Thinking…")
		case topagent.EventToolStart:
			_, _ = fmt.Fprintf(statusOut, "[tool] %s...\n", ev.ToolName)
		case topagent.EventToolEnd:
			if ev.IsError {
				_, _ = fmt.Fprintf(statusOut, "[tool] %s failed (%s)\n", ev.ToolName, ev.Duration.Round(1e6))
			} else {
				_, _ = fmt.Fprintf(statusOut, "[tool] %s done (%s)\n", ev.ToolName, ev.Duration.Round(1e6))
			}
		}
	})
	if err != nil {
		return err
	}

	if format := resolvedOutputFormat(cmd, opts.asJSON); format != "table" {
		return printStructuredData(cmd, format, res)
	}
	if _, err := fmt.Fprintln(cmd.OutOrStdout(), res.Text); err != nil {
		return err
	}

	if opts.voice && rt.speaker != nil && strings.TrimSpace(res.Text) != "" {
		if err := rt.speaker.Speak(ctx, res.Text); err != nil {
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Voice playback unavailable: %v\n", err)
			return nil
		}
		waitSpeechWithBargeIn(ctx, cmd.InOrStdin(), rt.speaker)
	}
	return nil
}

func runTalkREPL(ctx context.Context, cmd *cobra.Command, rt *talkRuntime, opts talkOptions) error {
	out := cmd.OutOrStdout()
	errOut := cmd.ErrOrStderr()

	if !quiet {
		_, _ = fmt.Fprintln(out, "Nullify Talk (stateless in-memory agent). Commands: /clear, /voice [on|off], /stop, /help, /exit.")
		if opts.voice {
			rt.describeVoice(errOut)
		}
	}

	reader := bufio.NewReader(cmd.InOrStdin())
	for {
		if ctx.Err() != nil {
			return nil
		}

		if opts.voice && rt.listener != nil {
			_, _ = fmt.Fprint(out, "you (Enter=speak)> ")
		} else {
			_, _ = fmt.Fprint(out, "you> ")
		}

		line, readErr := readLineWithContext(ctx, reader)
		// Barge-in: any user input immediately cancels ongoing speech playback.
		if rt.speaker != nil && rt.speaker.Speaking() {
			rt.speaker.Stop()
		}

		if readErr != nil {
			if errors.Is(readErr, io.EOF) || errors.Is(readErr, context.Canceled) {
				_, _ = fmt.Fprintln(out)
				return nil
			}
			return readErr
		}

		input := strings.TrimSpace(line)
		if input == "" {
			if opts.voice && rt.listener != nil {
				_, _ = fmt.Fprintln(errOut, "[listening...]")
				heard, listenErr := rt.listener.Listen(ctx)
				if listenErr != nil {
					_, _ = fmt.Fprintf(errOut, "STT unavailable (%v); type your message instead.\n", listenErr)
					continue
				}
				input = strings.TrimSpace(heard)
				if input == "" {
					continue
				}
				_, _ = fmt.Fprintf(out, "heard> %s\n", input)
			} else {
				continue
			}
		} else if strings.HasPrefix(input, "/") {
			done, handled := handleTalkSlash(input, rt, &opts, out, errOut)
			if done {
				return nil
			}
			if handled {
				continue
			}
		}

		res, err := rt.agent.Send(ctx, input, func(ev topagent.Event) {
			if quiet {
				return
			}
			switch ev.Kind {
			case topagent.EventThinking:
				_, _ = fmt.Fprintln(errOut, "Thinking…")
			case topagent.EventToolStart:
				_, _ = fmt.Fprintf(errOut, "  [tool] %s...\n", ev.ToolName)
			case topagent.EventToolEnd:
				if ev.IsError {
					_, _ = fmt.Fprintf(errOut, "  [tool] %s failed (%s)\n", ev.ToolName, ev.Duration.Round(1e6))
				} else {
					_, _ = fmt.Fprintf(errOut, "  [tool] %s (%s)\n", ev.ToolName, ev.Duration.Round(1e6))
				}
			}
		})
		if err != nil {
			if errors.Is(err, context.Canceled) {
				_, _ = fmt.Fprintln(errOut, "Cancelled.")
				continue
			}
			_, _ = fmt.Fprintf(errOut, "Error: %v\n", err)
			continue
		}

		_, _ = fmt.Fprintf(out, "\n%s\n\n", res.Text)

		if opts.voice && rt.speaker != nil && strings.TrimSpace(res.Text) != "" {
			if err := rt.speaker.Speak(ctx, res.Text); err != nil {
				_, _ = fmt.Fprintf(errOut, "Voice playback unavailable: %v\n", err)
			}
		}
	}
}

func handleTalkSlash(input string, rt *talkRuntime, opts *talkOptions, out, errOut io.Writer) (done, handled bool) {
	fields := strings.Fields(input)
	if len(fields) == 0 {
		return false, false
	}
	switch strings.ToLower(fields[0]) {
	case "/exit", "/quit":
		if rt.speaker != nil {
			rt.speaker.Stop()
		}
		return true, true
	case "/clear", "/reset":
		if rt.speaker != nil {
			rt.speaker.Stop()
		}
		rt.agent.Reset()
		_, _ = fmt.Fprintln(out, "Conversation cleared.")
		return false, true
	case "/stop":
		if rt.speaker != nil {
			rt.speaker.Stop()
		}
		_, _ = fmt.Fprintln(out, "Playback stopped.")
		return false, true
	case "/voice":
		if len(fields) == 1 {
			opts.voice = !opts.voice
		} else {
			switch strings.ToLower(fields[1]) {
			case "on", "true", "1":
				opts.voice = true
			case "off", "false", "0":
				opts.voice = false
			default:
				_, _ = fmt.Fprintln(errOut, "Usage: /voice [on|off]")
				return false, true
			}
		}
		if !opts.voice && rt.speaker != nil {
			rt.speaker.Stop()
		}
		state := "off"
		if opts.voice {
			rt.enableVoice(*opts)
			if !quiet {
				rt.describeVoice(errOut)
			}
			state = "on"
		}
		_, _ = fmt.Fprintf(out, "Voice mode is %s.\n", state)
		return false, true
	case "/help":
		_, _ = fmt.Fprintln(out, "Commands: /clear (reset memory), /voice [on|off], /stop (cancel speech), /help, /exit")
		return false, true
	default:
		return false, false
	}
}

func readLineWithContext(ctx context.Context, r *bufio.Reader) (string, error) {
	type readRes struct {
		line string
		err  error
	}
	ch := make(chan readRes, 1)
	go func() {
		line, err := r.ReadString('\n')
		ch <- readRes{line: line, err: err}
	}()
	select {
	case res := <-ch:
		if res.err != nil && errors.Is(res.err, io.EOF) && strings.TrimSpace(res.line) != "" {
			return res.line, nil
		}
		return res.line, res.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// waitSpeechWithBargeIn waits for playback to complete while cancelling
// immediately on any keypress when stdin is an interactive terminal.
func waitSpeechWithBargeIn(ctx context.Context, in io.Reader, speaker talkSpeaker) {
	f, ok := in.(*os.File)
	if !ok || !term.IsTerminal(int(f.Fd())) {
		_ = speaker.Wait(ctx)
		return
	}

	oldState, err := term.MakeRaw(int(f.Fd()))
	if err != nil {
		_ = speaker.Wait(ctx)
		return
	}
	defer func() { _ = term.Restore(int(f.Fd()), oldState) }()

	waitDone := make(chan struct{})
	go func() {
		defer close(waitDone)
		_ = speaker.Wait(ctx)
	}()

	keyCh := make(chan struct{}, 1)
	go func() {
		buf := make([]byte, 1)
		if n, _ := f.Read(buf); n > 0 {
			select {
			case keyCh <- struct{}{}:
			default:
			}
		}
	}()

	select {
	case <-waitDone:
	case <-keyCh:
		speaker.Stop()
	case <-ctx.Done():
		speaker.Stop()
	}
}

// chatAssistantRunner lazily initializes a stateless top-level client agent for
// /assistant and /talk inside the interactive TUI.
type chatAssistantRunner struct {
	authCtx  *commandAuthContext
	clientFn func(context.Context) (*api.Client, error)
	query    map[string]string
	cwd      string

	mu    sync.Mutex
	gw    *topagent.GatewayClient
	agent *topagent.Agent
	uiRef *mutableUIController
}

type mutableUIController struct {
	mu   sync.RWMutex
	ctrl topagent.UIController
}

func (m *mutableUIController) set(c topagent.UIController) {
	m.mu.Lock()
	m.ctrl = c
	m.mu.Unlock()
}

func (m *mutableUIController) current() topagent.UIController {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.ctrl
}

func (m *mutableUIController) confirmAction(ctx context.Context, tool, args string) error {
	controller, ok := m.current().(interface {
		ConfirmAction(context.Context, string, string) error
	})
	if !ok {
		return errors.New("cannot review this action without the Assistant panel")
	}
	return controller.ConfirmAction(ctx, tool, args)
}

func (m *mutableUIController) ReadScreen(ctx context.Context) (topagent.ScreenSnapshot, error) {
	if c := m.current(); c != nil {
		return c.ReadScreen(ctx)
	}
	return topagent.ScreenSnapshot{}, errors.New("TUI controller is not attached")
}

func (m *mutableUIController) NavigateView(ctx context.Context, view string) (topagent.ScreenSnapshot, error) {
	if c := m.current(); c != nil {
		return c.NavigateView(ctx, view)
	}
	return topagent.ScreenSnapshot{}, errors.New("TUI controller is not attached")
}

func (m *mutableUIController) RunSlashCommand(ctx context.Context, command string) (string, error) {
	if c := m.current(); c != nil {
		return c.RunSlashCommand(ctx, command)
	}
	return "", errors.New("TUI controller is not attached")
}

func newChatAssistantRunner(authCtx *commandAuthContext, clientFn func(context.Context) (*api.Client, error), query map[string]string, cwd string) tui.AssistantRunner {
	if authCtx == nil && clientFn == nil {
		return nil
	}
	return &chatAssistantRunner{
		authCtx:  authCtx,
		clientFn: clientFn,
		query:    query,
		cwd:      cwd,
		uiRef:    &mutableUIController{},
	}
}

func (r *chatAssistantRunner) ensureAgent(ctx context.Context) (*topagent.Agent, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.agent != nil {
		return r.agent, nil
	}
	if r.authCtx == nil {
		return nil, errors.New("authentication context is unavailable for top-level assistant")
	}
	gw, err := newTopAgentGatewayClient(ctx, r.authCtx, r.query, "auto")
	if err != nil {
		return nil, err
	}
	tools := topagent.BuildTools(topagent.ToolDeps{
		UI:            r.uiRef,
		ConfirmAction: r.uiRef.confirmAction,
		API:           r.clientFn,
		Daemon:        defaultTopAgentDaemon,
		WorkDir:       r.cwd,
	})
	tools.Register(localControlTool(chatFleetProviderWithHosts(defaultLocalDaemonClient, nil, nil)))
	agent, err := topagent.NewAgent(topagent.AgentConfig{
		Client: gw,
		Tools:  tools,
	})
	if err != nil {
		return nil, err
	}
	r.gw = gw
	r.agent = agent
	return agent, nil
}

func (r *chatAssistantRunner) Run(ctx context.Context, prompt string, ui topagent.UIController, onStatus func(string)) (string, error) {
	r.uiRef.set(ui)
	agent, err := r.ensureAgent(ctx)
	if err != nil {
		return "", err
	}
	res, err := agent.Send(ctx, prompt, func(ev topagent.Event) {
		if onStatus == nil {
			return
		}
		switch ev.Kind {
		case topagent.EventThinking:
			onStatus("thinking…")
		case topagent.EventToolStart:
			onStatus("calling " + ev.ToolName + "…")
		case topagent.EventToolEnd:
			if ev.IsError {
				onStatus(ev.ToolName + " failed")
			} else {
				onStatus("finished " + ev.ToolName)
			}
		}
	})
	if err != nil {
		return "", err
	}
	return res.Text, nil
}

func (r *chatAssistantRunner) Reset() {
	r.mu.Lock()
	agent := r.agent
	r.mu.Unlock()
	if agent != nil {
		agent.Reset()
	}
}
