package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/oklog/ulid/v2"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"golang.org/x/term"

	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/client"
	"github.com/nullify-platform/cli/internal/instance"
	"github.com/nullify-platform/cli/internal/localtools"
	"github.com/nullify-platform/cli/internal/logger"
	"github.com/nullify-platform/cli/internal/permissions"
	"github.com/nullify-platform/cli/internal/terminal"
	"github.com/nullify-platform/cli/internal/tui"
	"github.com/nullify-platform/cli/internal/tui/transcript"
)

// maxPromptBytes is the largest prompt that -p reads from standard input: the largest message that Nullify accepts.
const maxPromptBytes = 64 << 10

// chatOptions are the flags of the interactive chat, on the root command and on 'nullify chat'.
type chatOptions struct {
	print          string
	resume         string
	permissionMode string
}

var chatFlags chatOptions

var errMachineTokenOrg = errors.New("interactive chat with an API token supports GitHub organisations only")

var chatCmd = &cobra.Command{
	Use:   "chat [prompt]",
	Short: "Chat with Nullify about this code and your organisation's security",
	Long: "Open an interactive chat with Nullify in this terminal. Nullify can read, search and edit files and run " +
		"commands in this folder, and asks before it changes anything. It also knows your organisation's findings, " +
		"triage, pentests, campaigns, fixes and security posture.\n\n" +
		"Running 'nullify' with no arguments in a terminal opens the same chat. Use -p to print one answer for scripts.",
	Example: "  nullify chat\n" +
		"  nullify chat \"what are my critical findings in this repo?\"\n" +
		"  nullify -p \"summarise the open pentest findings\" -o json",
	Args: cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if cmd.Flags().Changed("print") {
			return runChatPrint(cmd, chatFlags)
		}
		if !chatTerminal() {
			return usageError("'nullify chat' needs a terminal; use 'nullify -p \"<prompt>\"' in scripts")
		}
		prompt := ""
		if len(args) == 1 {
			prompt = args[0]
		}
		return runChatTUI(cmd, prompt, chatFlags)
	},
}

func init() {
	bindChatFlags(rootCmd.Flags(), &chatFlags)
	bindChatFlags(chatCmd.Flags(), &chatFlags)
	rootCmd.RunE = runRoot
	rootCmd.AddCommand(chatCmd)
}

// bindChatFlags registers the chat flags on fs.
func bindChatFlags(fs *pflag.FlagSet, opts *chatOptions) {
	fs.StringVarP(&opts.print, "print", "p", "", "Print one answer to this prompt and exit, for scripts ('-' reads the prompt from standard input)")
	fs.StringVar(&opts.resume, "resume", "", "Continue the chat with this id")
	fs.StringVar(&opts.permissionMode, "permission-mode", "", "Permission mode for local tools: default, acceptEdits or plan (default: defaultMode in your settings, else default)")
}

// runRoot opens the chat when nullify runs with no arguments in a terminal, and prints help otherwise. A CI job counts
// as no terminal, because a CI runner can give the job a terminal that nobody reads. A chat flag without a terminal
// is a usage error, because the chat cannot open.
func runRoot(cmd *cobra.Command, _ []string) error {
	if cmd.Flags().Changed("print") {
		return runChatPrint(cmd, chatFlags)
	}
	interactive := rootOpensChat(chatTerminal(), os.Getenv("CI"))
	if !interactive && (cmd.Flags().Changed("resume") || cmd.Flags().Changed("permission-mode")) {
		return usageError("the chat needs a terminal; use 'nullify -p \"<prompt>\"' with --resume or --permission-mode in scripts")
	}
	if !interactive {
		return cmd.Help()
	}
	return runChatTUI(cmd, "", chatFlags)
}

// rootOpensChat reports whether nullify with no arguments opens the chat: in a terminal, and not in a CI job, where ci
// is the CI environment variable. An empty CI, "0" or "false" in any case is not a CI job.
func rootOpensChat(terminal bool, ci string) bool {
	return terminal && (ci == "" || ci == "0" || strings.EqualFold(ci, "false"))
}

// chatMode returns the mode that the --permission-mode flag sets. It is empty when the flag is not set, so the
// defaultMode of the settings applies.
func chatMode(flag string) (permissions.Mode, error) {
	if flag == "" {
		return "", nil
	}
	mode, err := permissions.ParseMode(flag)
	if err != nil {
		return "", usageError("invalid --permission-mode %q: use default, acceptEdits or plan", flag)
	}
	return mode, nil
}

// resumeChatID returns the chat to open: the --resume flag, or the general chat.
func resumeChatID(general chat.General, resume string) (string, error) {
	if resume == "" {
		return general.ChatID, nil
	}
	if err := chat.CheckChatID(resume); err != nil {
		return "", usageError("invalid --resume: %w", err)
	}
	return resume, nil
}

// withStopSignals returns a context that ends when the process gets an interrupt, SIGTERM or SIGHUP. SIGHUP comes
// when the terminal closes. Commands run in their own session and do not get these signals, so the chat must stop
// them when its context ends.
func withStopSignals(ctx context.Context) (context.Context, context.CancelFunc) {
	return signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
}

func chatTerminal() bool {
	return terminal.IsInteractive(os.Stdin) && terminal.IsInteractive(os.Stdout) && os.Getenv("TERM") != "dumb"
}

// chatSetup is what both chat modes need: the tenant, the REST client, the chat and the session settings.
type chatSetup struct {
	auth    *commandAuthContext
	tenant  chat.Tenant
	orgName string
	rest    *chat.REST
	general chat.General
	tokens  chat.TokenFuncs
}

func (s chatSetup) sessionConfig(chatID string) chat.Config {
	cfg := chat.DefaultConfig()
	cfg.URL = chat.BroadcastURL(s.auth.DataHost, s.tenant.ID)
	if instance.IsSelfHosted(s.auth.DataHost) {
		dashboard := strings.TrimPrefix(instance.DashboardURL(s.auth.DataHost), "https://")
		authority, _, _ := strings.Cut(dashboard, "/")
		cfg.Origin = "https://" + authority
	}
	cfg.UserAgent = "Nullify-CLI/" + logger.Version
	cfg.Tenant = s.tenant
	cfg.ChatID = chatID
	cfg.Tokens = s.tokens
	return cfg
}

func prepareChat(ctx context.Context) (chatSetup, error) {
	authCtx, err := resolveCommandAuth(ctx)
	if err != nil {
		return chatSetup{}, err
	}

	query := authCtx.QueryParams
	if usesMachineToken() && len(query) == 0 {
		list, err := auth.ListOrgs(ctx, authCtx.DataHost, authCtx.DataHost, authCtx.Token)
		if err != nil {
			return chatSetup{}, authError("list organisations: %w", err)
		}
		if len(list.Orgs) != 1 {
			return chatSetup{}, usageError("%w", chat.ErrOrgRequired)
		}
		query = list.Orgs[0].Query()
	}
	tenant, err := chat.TenantFromQuery(query)
	if err != nil {
		return chatSetup{}, usageError("%w", err)
	}
	if usesMachineToken() && tenant.Owner.GitHub == nil {
		return chatSetup{}, usageError("%w", errMachineTokenOrg)
	}

	getToken, refreshToken := mcpTokenProviders(authCtx.AuthHost)
	httpClient, err := client.NewRefreshingHTTPClientWithContext(ctx, authCtx.DataHost, getToken, refreshToken)
	if err != nil {
		return chatSetup{}, authError("%w", err)
	}

	rest := &chat.REST{
		BaseURL:    instance.BaseURL(authCtx.DataHost),
		HTTPClient: httpClient,
		Query:      query,
		UserAgent:  "Nullify-CLI/" + logger.Version,
		RetryDelay: 500 * time.Millisecond,
		Retries:    3,
	}
	general, err := rest.EnsureGeneral(ctx)
	if err != nil {
		return chatSetup{}, chatExitError(err)
	}

	orgName := tenant.ID
	if authCtx.Org != nil && authCtx.Org.Name != "" {
		orgName = authCtx.Org.Name
	}
	return chatSetup{
		auth:    authCtx,
		tenant:  tenant,
		orgName: orgName,
		rest:    rest,
		general: general,
		tokens:  chat.TokenFuncs{Get: getToken, Fresh: refreshToken},
	}, nil
}

// localSetup is the local tool state of a chat.
type localSetup struct {
	executor     *localtools.Executor
	engine       *permissions.Engine
	declarations []chat.LocalToolDeclaration
	offReason    string
	trustRoot    string
	trust        func() error
}

// mode returns the permission mode of the local tools.
func (l localSetup) mode() permissions.Mode {
	if l.engine == nil {
		return permissions.ModeDefault
	}
	return l.engine.Mode()
}

// prepareLocalTools decides whether the chat offers local tools. Any reason to turn them off leaves the chat
// working without them and says why.
func prepareLocalTools(ctx context.Context, general chat.General, cwd string, mode permissions.Mode, interactive bool) localSetup {
	if usesMachineToken() {
		return localSetup{offReason: "an API token is in use, so only chat is available"}
	}
	if !general.LocalTools {
		return localSetup{offReason: "they need a newer Nullify server"}
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return localSetup{offReason: "your home folder is unknown: " + chat.SafeLine(err.Error())}
	}
	status, err := permissions.CheckTrust(home, cwd)
	if err != nil {
		return localSetup{offReason: "could not read folder trust: " + chat.SafeLine(err.Error())}
	}
	if status.Refused != "" {
		return localSetup{offReason: chat.SafeLine(status.Refused)}
	}

	engine, err := permissions.Load(ctx, permissions.Options{Root: status.Root, Cwd: cwd, Home: home, GOOS: runtime.GOOS, Mode: mode})
	if err != nil {
		return localSetup{offReason: "your permission settings could not be read: " + chat.SafeLine(err.Error())}
	}
	env := localtools.Env{Root: status.Root, Cwd: cwd, Home: home, OS: runtime.GOOS, Arch: runtime.GOARCH}

	setup := localSetup{executor: localtools.NewExecutor(engine, env), engine: engine}
	for _, d := range localtools.Definitions(env) {
		setup.declarations = append(setup.declarations, chat.LocalToolDeclaration{Name: d.Name, Description: d.Description, InputSchema: d.InputSchema})
	}
	if status.Trusted {
		return setup
	}
	if !interactive {
		return localSetup{offReason: "this folder is not trusted; run 'nullify' here once to trust it"}
	}
	setup.trustRoot = status.Root
	setup.trust = func() error { return permissions.Trust(home, cwd) }
	return setup
}

func chatLogPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".nullify", "logs", "chat.log"), nil
}

func runChatTUI(cmd *cobra.Command, prompt string, opts chatOptions) error {
	mode, err := chatMode(opts.permissionMode)
	if err != nil {
		return err
	}

	ctx, stop := withStopSignals(cmd.Context())
	defer stop()
	logPath, err := chatLogPath()
	if err != nil {
		return fmt.Errorf("find the log folder: %w", err)
	}
	level := "info"
	if debug {
		level = "debug"
	}
	if ctx, err = logger.ConfigureFileLogger(ctx, level, logPath); err != nil {
		return fmt.Errorf("open the chat log: %w", err)
	}
	cmd.SetContext(ctx)

	setup, err := prepareChat(ctx)
	if err != nil {
		return err
	}
	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("find the current folder: %w", err)
	}
	local := prepareLocalTools(ctx, setup.general, cwd, mode, true)

	chatID, err := resumeChatID(setup.general, opts.resume)
	if err != nil {
		return err
	}
	session, err := chat.Open(ctx, setup.sessionConfig(chatID))
	if err != nil {
		return chatExitError(err)
	}
	logger.L(ctx).Info("chat connected", logger.String("chatId", chatID), logger.String("tenantId", setup.tenant.ID))

	if opts.resume != "" {
		printHistory(ctx, setup.rest, chatID, !noColor)
	}

	tuiOpts := tui.Options{
		Session: session,
		Reopen: func(ctx context.Context, chatID string) (tui.ChatSession, error) {
			s, err := chat.Open(ctx, setup.sessionConfig(chatID))
			if err != nil {
				return nil, err
			}
			return s, nil
		},
		API:      setup.rest,
		Org:      setup.orgName,
		TenantID: setup.tenant.ID,
		Host:     setup.auth.DataHost,
		Version:  logger.Version,
		Cwd:      cwd,
		Repo:     chat.ReadRepo(cwd),
		OS:       runtime.GOOS,
		Arch:     runtime.GOARCH,
		LogPath:  logPath,
		Prompt:   prompt,
		Color:    !noColor,
		Local: tui.LocalTools{
			Declarations: local.declarations,
			OffReason:    local.offReason,
			TrustRoot:    local.trustRoot,
			Trust:        local.trust,
		},
	}
	if local.executor != nil {
		tuiOpts.Local.Runner = local.executor
		tuiOpts.Local.Engine = local.engine
	}
	return tui.Run(ctx, tuiOpts)
}

func printHistory(ctx context.Context, rest *chat.REST, chatID string, color bool) {
	history, err := rest.History(ctx, chatID, 20)
	if err != nil {
		fmt.Fprintln(os.Stderr, chat.Sentence(err.Error()))
		return
	}
	renderer := &transcript.Renderer{Theme: transcript.NewTheme(color)}
	width := terminalWidth()
	for _, h := range history {
		item := transcript.Item(transcript.UserItem{Text: h.Body})
		if h.IsNullify {
			item = transcript.AnswerItem{Markdown: h.Body}
		}
		fmt.Println(renderer.Render(item, width))
	}
}

func terminalWidth() int {
	width, _, err := term.GetSize(int(os.Stdout.Fd()))
	if err != nil || width <= 0 {
		return 80
	}
	return width
}

// printAsker refuses every approval, because print mode cannot ask.
type printAsker struct{}

func (printAsker) Ask(context.Context, localtools.Prompt) (localtools.Answer, error) {
	return localtools.Answer{Allow: false, Feedback: "This needs the user's approval, which is not available in print mode."}, nil
}

func runChatPrint(cmd *cobra.Command, opts chatOptions) error {
	mode, err := chatMode(opts.permissionMode)
	if err != nil {
		return err
	}
	prompt, err := readPrintPrompt(opts.print, cmd.InOrStdin())
	if err != nil {
		return err
	}

	ctx, stop := withStopSignals(cmd.Context())
	defer stop()

	setup, err := prepareChat(ctx)
	if err != nil {
		return err
	}
	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("find the current folder: %w", err)
	}
	local := prepareLocalTools(ctx, setup.general, cwd, mode, false)

	chatID, err := resumeChatID(setup.general, opts.resume)
	if err != nil {
		return err
	}
	session, err := chat.Open(ctx, setup.sessionConfig(chatID))
	if err != nil {
		return chatExitError(err)
	}
	defer session.Close()

	progress := func(string) {}
	if !quiet && terminal.IsInteractive(os.Stderr) {
		progress = func(line string) { fmt.Fprintln(os.Stderr, line) }
	}

	turn := chat.Turn{
		ChatID: chatID,
		Message: chat.Message{
			RequestID:  ulid.Make().String(),
			Text:       prompt,
			LocalTools: local.declarations,
			ExtraSystemPrompt: chat.ExtraSystemPrompt(chat.PromptContext{
				Cwd: cwd, Repo: chat.ReadRepo(cwd), OS: runtime.GOOS, Mode: string(local.mode()), LocalTools: local.executor != nil,
			}),
		},
		Progress:   progress,
		Now:        time.Now,
		CancelWait: 5 * time.Second,
		StallLimit: chat.StallLimit,
		TurnLimit:  chat.TurnLimit,
	}
	if local.executor != nil {
		local.executor.BeginTurn(turn.Message.RequestID)
		turn.Handle = func(ctx context.Context, call chat.LocalToolCallFrame) chat.LocalToolOutcome {
			result := local.executor.Handle(ctx, localtools.Call{ID: call.CallID, Name: call.ToolName, Input: call.Input}, printAsker{}, nil)
			return chat.LocalToolOutcome{Outcome: string(result.Outcome), Output: result.Output, Summary: result.Summary, Ran: result.Ran}
		}
	} else {
		turn.Message.LocalTools = nil
	}
	if local.offReason != "" {
		progress("Local tools are off: " + chat.SafeLine(local.offReason) + ".")
	}

	result, runErr := chat.RunTurn(ctx, session, setup.rest, turn)
	if err := writePrintResult(cmd, result); err != nil {
		return err
	}
	for _, action := range result.PendingActions {
		fmt.Fprintf(os.Stderr, "Waiting for your approval: %s. Approve it in the chat: nullify chat --resume %s\n", action.DisplayName, chatID)
	}

	switch {
	case runErr != nil:
		return chatExitError(runErr)
	case result.Status != chat.StatusFinished:
		return withExitCode(1, fmt.Errorf("the reply did not finish (%s): %s", strings.ToLower(chat.SafeLine(result.Status)), chat.SafeLine(result.Reply)))
	}
	return nil
}

func readPrintPrompt(flag string, stdin io.Reader) (string, error) {
	prompt := flag
	if flag == "-" {
		data, err := io.ReadAll(io.LimitReader(stdin, maxPromptBytes+1))
		if err != nil {
			return "", usageError("read the prompt from standard input: %w", err)
		}
		if len(data) > maxPromptBytes {
			return "", usageError("the prompt on standard input is over %d bytes", maxPromptBytes)
		}
		prompt = string(data)
	}
	if strings.TrimSpace(prompt) == "" {
		return "", usageError("-p needs a prompt, for example: nullify -p \"what are my critical findings?\"")
	}
	return prompt, nil
}

func writePrintResult(cmd *cobra.Command, result chat.TurnResult) error {
	out := cmd.OutOrStdout()
	if cmd.Flags().Changed("output") && outputFmt == "json" {
		result.Reply = chat.SafeText(result.Reply)
		encoder := json.NewEncoder(out)
		encoder.SetIndent("", "  ")
		return encoder.Encode(result)
	}
	if result.Reply == "" {
		return nil
	}
	_, err := fmt.Fprintln(out, chat.SafeText(result.Reply))
	return err
}

// chatExitError gives chat errors the CLI's exit codes: 1 when the reply fails or stops, 2 for sign-in and access, 3
// for the network and server failures, and 4 for a message that is too large to send.
func chatExitError(err error) error {
	var coded exitCoder
	var apiErr *client.APIError
	switch {
	case errors.As(err, &coded):
		return err
	case errors.Is(err, chat.ErrHandshakeRefused), errors.Is(err, chat.ErrChatRefused):
		return withExitCode(ExitAuthError, err)
	case errors.Is(err, chat.ErrMessageTooLarge):
		return withExitCode(ExitUsageError, err)
	case errors.Is(err, context.Canceled):
		return withExitCode(1, errors.New("stopped"))
	case errors.Is(err, chat.ErrProtocolVersion), errors.Is(err, chat.ErrUnexpectedResponse),
		errors.Is(err, chat.ErrReplyStalled), errors.Is(err, chat.ErrNoReply):
		return withExitCode(1, err)
	case errors.As(err, &apiErr) && (apiErr.StatusCode == 401 || apiErr.StatusCode == 403):
		return withExitCode(ExitAuthError, err)
	case errors.As(err, &apiErr) && apiErr.StatusCode < 500 && apiErr.StatusCode != 429:
		return withExitCode(1, err)
	default:
		return withExitCode(ExitNetworkError, err)
	}
}
