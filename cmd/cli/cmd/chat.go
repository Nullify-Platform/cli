package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/oklog/ulid/v2"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/broadcast"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/checkpoint"
	"github.com/nullify-platform/cli/internal/client"
	"github.com/nullify-platform/cli/internal/hooks"
	"github.com/nullify-platform/cli/internal/instance"
	"github.com/nullify-platform/cli/internal/lib"
	"github.com/nullify-platform/cli/internal/localtools"
	"github.com/nullify-platform/cli/internal/logger"
	nullifymcp "github.com/nullify-platform/cli/internal/mcp"
	"github.com/nullify-platform/cli/internal/permissions"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/nullify-platform/cli/internal/review"
	"github.com/nullify-platform/cli/internal/scanfile"
	"github.com/nullify-platform/cli/internal/seccmd"
	"github.com/nullify-platform/cli/internal/selfhostedtools"
	"github.com/nullify-platform/cli/internal/terminal"
	"github.com/nullify-platform/cli/internal/tui"
)

// maxPromptBytes is the largest prompt that -p reads from standard input: the largest message that Nullify accepts.
const maxPromptBytes = 64 << 10

// chatOptions are the flags of the interactive chat, on the root command and on 'nullify chat'.
type chatOptions struct {
	modelID        string
	print          string
	resume         string
	continueChat   bool
	permissionMode string
	ide            bool
}

var chatFlags chatOptions

var errMachineTokenOrg = errors.New("interactive chat with an API token supports GitHub organisations only")

var chatCmd = &cobra.Command{
	Use:   "chat [prompt]",
	Short: "Chat with Nullify about this code and your organisation's security",
	Long: "Open an interactive chat with Nullify in this terminal. Nullify can read, search and edit files and run " +
		"commands in this folder, and asks before it changes anything. It also knows your organisation's findings, " +
		"triage, pentests, campaigns, fixes and security posture.\n\n" +
		"After setup, running 'nullify' in a terminal opens the same chat. Use -p to print one answer for scripts.\n\n" +
		"Each run starts a new chat. Use --continue to continue the last chat in this folder, or --resume with a chat id.",
	Example: "  nullify chat\n" +
		"  nullify chat \"what are my critical findings in this repo?\"\n" +
		"  nullify -p \"summarise the open pentest findings\" -o json\n" +
		"  nullify -c -p \"and which of them are in this repo?\"",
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
	fs.StringVar(&opts.modelID, "model", "auto", "Chat model ID from /model or auto for the server default")
	fs.StringVarP(&opts.print, "print", "p", "", "Print one answer to this prompt and exit, for scripts ('-' reads the prompt from standard input)")
	fs.StringVar(&opts.resume, "resume", "", "Continue the chat with this id")
	fs.BoolVarP(&opts.continueChat, "continue", "c", false, "Continue the last chat in this folder")
	fs.StringVar(&opts.permissionMode, "permission-mode", "", "Permission mode for local tools: default, acceptEdits or plan (default: defaultMode in your settings, else default)")
	fs.BoolVar(&opts.ide, "ide", false, "Connect to your editor (VS Code or Cursor with the Nullify extension) when the chat starts")
}

func runRoot(cmd *cobra.Command, _ []string) error {
	if cmd.Flags().Changed("print") {
		return runChatPrint(cmd, chatFlags)
	}
	interactive := rootOpensChat(chatTerminal(), os.Getenv("CI"))
	if !interactive && (cmd.Flags().Changed("model") || cmd.Flags().Changed("resume") || cmd.Flags().Changed("continue") || cmd.Flags().Changed("permission-mode")) {
		return usageError("the chat needs a terminal; use 'nullify -p \"<prompt>\"' with --resume, --continue or --permission-mode in scripts")
	}
	if !interactive && cmd.Flags().Changed("ide") {
		return usageError("--ide needs the interactive chat in a terminal")
	}
	if !interactive {
		return cmd.Help()
	}
	if cmd.Flags().NFlag() == 0 && !usesMachineToken() {
		target, err := firstLoginHost(cmd)
		if err != nil {
			return err
		}
		if target != "" {
			return signIn(cmd, target, orgFlag)
		}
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
	return mode, checkManagedMode(managedSettings, mode)
}

// openedChat is the chat that a session opens.
type openedChat struct {
	id string
	// resumed is set for an earlier chat, which already has the project instructions.
	resumed bool
	// note tells the user how the chat was chosen, or is empty.
	note string
	// created is set for a chat that this run started and has not used yet, which onNewChatIfPruned may replace once.
	created bool
}

// chooseChat returns the chat to open. --resume opens that chat. --continue opens the last chat used in folder, or
// else a new chat: a chat of another folder holds another project's context, so it is never continued here. Without
// either flag, the session starts a new chat when the server can, and otherwise uses the general chat.
func chooseChat(ctx context.Context, rest *chat.REST, general chat.General, recent *chat.RecentChats, folder string, opts chatOptions) (openedChat, error) {
	switch {
	case opts.resume != "" && opts.continueChat:
		return openedChat{}, usageError("use --resume or --continue, not both")
	case opts.resume != "":
		if err := chat.CheckChatID(opts.resume); err != nil {
			return openedChat{}, usageError("invalid --resume: %w", err)
		}
		return openedChat{id: opts.resume, resumed: true}, nil
	case opts.continueChat:
		ids, err := recent.In(folder)
		if err != nil {
			logger.L(ctx).Warn("recent chats not read", logger.Err(err))
		}
		if len(ids) > 0 {
			return openedChat{id: ids[0], resumed: true}, nil
		}
		chosen, err := newChat(ctx, rest, general)
		chosen.note = strings.TrimSpace("No earlier chat in this folder, so Nullify starts a new one. " + chosen.note)
		return chosen, err
	default:
		return newChat(ctx, rest, general)
	}
}

// newChat starts a new chat when the server can, and otherwise returns the general chat with a note.
func newChat(ctx context.Context, rest *chat.REST, general chat.General) (openedChat, error) {
	if !general.NewChats {
		return openedChat{id: general.ChatID, note: "This Nullify server cannot start a separate chat, so Nullify uses your general chat."}, nil
	}
	id, err := rest.NewChat(ctx)
	if err != nil {
		return openedChat{}, chatExitError(err)
	}
	return openedChat{id: id, created: true}, nil
}

// onNewChatIfPruned runs run on opened. Nullify deletes a user's empty chats beyond the newest 25, so a chat that this
// run started and has not used can be gone, or refused, by the time it is opened or first sent to. When run fails
// that way on such a chat, as pruned says, onNewChatIfPruned starts one new chat with start and runs run on it once
// more. It never starts a second one. It returns the chat that run last ran on.
func onNewChatIfPruned[T any](ctx context.Context, opened openedChat, run func(openedChat) (T, error),
	pruned func(context.Context, openedChat, T, error) bool, start func(context.Context) (openedChat, error)) (T, openedChat, error) {
	out, err := run(opened)
	if !opened.created || !pruned(ctx, opened, out, err) {
		return out, opened, err
	}
	logger.L(ctx).Info("the new chat was gone before its first message; starting another", logger.String("chatId", opened.id))
	next, startErr := start(ctx)
	if startErr != nil {
		return out, opened, startErr
	}
	// The replacement is not replaced again, by this run or by a later step of it.
	next.note, next.created = opened.note, false
	out, err = run(next)
	return out, next, err
}

// openRefused reports that the chat could not be opened because Nullify refused it, as it refuses a deleted chat.
func openRefused(_ context.Context, _ openedChat, _ *chat.Session, err error) bool {
	return errors.Is(err, chat.ErrChatRefused)
}

// openChosenChat opens opened, or one new chat in its place when opened was started by this run and is gone.
func openChosenChat(ctx context.Context, setup chatSetup, opened openedChat) (*chat.Session, openedChat, error) {
	return onNewChatIfPruned(ctx, opened, func(o openedChat) (*chat.Session, error) {
		return chat.Open(ctx, setup.sessionConfig(o.id))
	}, openRefused, func(ctx context.Context) (openedChat, error) {
		return newChat(ctx, setup.rest, setup.general)
	})
}

// chatGone reports whether Nullify no longer has the chat for this user: its history answers HTTP 404 or 403.
func chatGone(ctx context.Context, rest *chat.REST, chatID string) bool {
	_, err := rest.History(ctx, chatID, 1)
	var apiErr *client.APIError
	return errors.As(err, &apiErr) && (apiErr.StatusCode == http.StatusNotFound || apiErr.StatusCode == http.StatusForbidden)
}

func chatWorkingDir() (string, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(cwd)
}

// chatFolder returns the folder that recent chats are recorded for: the repository root, or cwd outside a repository.
func chatFolder(repo chat.Repo, cwd string) string {
	if repo.Root != "" {
		return repo.Root
	}
	return cwd
}

// recentChats returns the recent chats of the user, or nil when the home folder is unknown.
func recentChats() *chat.RecentChats {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	return chat.NewRecentChats(home, time.Now)
}

// recordChat records that folder used chatID. A failure is logged, because the chat works without the record.
func recordChat(ctx context.Context, recent *chat.RecentChats, folder, chatID string) {
	if recent == nil {
		return
	}
	if err := recent.Record(folder, chatID); err != nil {
		logger.L(ctx).Warn("recent chat not saved", logger.Err(err))
	}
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
	cfg.URL = broadcast.URL(s.auth.DataHost, s.tenant.ID)
	cfg.Origin = broadcast.Origin(s.auth.DataHost)
	cfg.UserAgent = "Nullify-CLI/" + logger.Version
	cfg.Tenant = s.tenant
	cfg.ChatID = chatID
	cfg.Tokens = s.tokens
	return cfg
}

func prepareChat(ctx context.Context) (chatSetup, error) {
	return prepareChatForBackend(ctx, true)
}

// chatTenant returns the organisation that a live connection is for: its query and its tenant.
func chatTenant(ctx context.Context, authCtx *commandAuthContext) (map[string]string, chat.Tenant, error) {
	query := authCtx.QueryParams
	if usesMachineToken() && len(query) == 0 {
		list, err := auth.ListOrgs(ctx, authCtx.DataHost, authCtx.DataHost, authCtx.Token)
		if err != nil {
			return nil, chat.Tenant{}, authError("list organisations: %w", err)
		}
		if len(list.Orgs) != 1 {
			return nil, chat.Tenant{}, usageError("%w", chat.ErrOrgRequired)
		}
		query = list.Orgs[0].Query()
	}
	tenant, err := chat.TenantFromQuery(query)
	if err != nil {
		return nil, chat.Tenant{}, usageError("%w", err)
	}
	if usesMachineToken() && tenant.Owner.GitHub == nil {
		return nil, chat.Tenant{}, usageError("%w", errMachineTokenOrg)
	}
	return query, tenant, nil
}

func prepareChatForBackend(ctx context.Context, hosted bool) (chatSetup, error) {
	authCtx, err := resolveCommandAuth(ctx)
	if err != nil {
		return chatSetup{}, err
	}

	query, tenant, err := chatTenant(ctx, authCtx)
	if err != nil {
		return chatSetup{}, err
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
	var general chat.General
	if hosted {
		general, err = rest.EnsureGeneral(ctx)
		if err != nil {
			return chatSetup{}, chatExitError(err)
		}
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

// orgAPIClient returns an API client of the organisation in query on the data host of authCtx. Its HTTP client
// refreshes the token, so it works for the whole chat.
func orgAPIClient(ctx context.Context, authCtx *commandAuthContext, query map[string]string) (*api.Client, error) {
	getToken, refreshToken := mcpTokenProviders(authCtx.AuthHost)
	httpClient, err := client.NewRefreshingHTTPClientWithContext(ctx, authCtx.DataHost, getToken, refreshToken)
	if err != nil {
		return nil, err
	}
	httpClient.CheckRedirect = client.StripBearerOnRedirect
	return api.NewClient(authCtx.DataHost, authCtx.Token, query, api.WithHTTPClient(httpClient)), nil
}

type personaTracker struct {
	mu   sync.RWMutex
	mode auth.PersonaMode
}

func newPersonaTracker(initial auth.PersonaMode) *personaTracker {
	return &personaTracker{mode: initial}
}

func (p *personaTracker) Get() auth.PersonaMode {
	if p == nil {
		return auth.ModeDev
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.mode
}

func (p *personaTracker) Set(mode auth.PersonaMode) {
	if p != nil {
		p.mu.Lock()
		p.mode = mode
		p.mu.Unlock()
	}
}

func (p *personaTracker) Select(mode auth.PersonaMode) error {
	p.Set(mode)
	return auth.SelectMode(mode)
}

// localSetup is the local tool state of a chat.
type localSetup struct {
	executor     *localtools.Executor
	engine       *permissions.Engine
	declarations []chat.LocalToolDeclaration
	offReason    string
	// root is the trusted root of the local tools: the git root, or the working folder.
	root         string
	home         string
	trustRoot    string
	trust        func() error
	trustChecked bool
	trustStatus  permissions.TrustStatus
}

// mode returns the permission mode of the local tools.
func (l localSetup) mode() permissions.Mode {
	if l.engine == nil {
		return permissions.ModeDefault
	}
	return l.engine.Mode()
}

// prepareLocalTools decides whether the chat offers local tools. Any reason to turn them off leaves the chat
// working without them and says why. With local tools off, the setup still declares the read-only tools, because
// the server reads a turn without local tools as a turn from another surface; each call to them gets a refusal and
// nothing runs. A chat with a self-hosted install also gets the selfhosted tool, which operates that install.
func prepareLocalTools(ctx context.Context, general chat.General, host, cwd string, mode permissions.Mode, interactive bool) localSetup {
	return prepareScopedLocalTools(ctx, general, host, cwd, "", mode, interactive)
}

// prepareScopedLocalTools is prepareLocalTools for local tools that ask before they use a path out of scope. An
// empty scope, or a scope out of the trusted root, is the trusted root.
func prepareScopedLocalTools(ctx context.Context, general chat.General, host, cwd, scope string, mode permissions.Mode, interactive bool) localSetup {
	setup := prepareLocalToolsOn(ctx, general, host, cwd, scope, mode, interactive)
	if setup.executor == nil {
		env := localtools.Env{Cwd: cwd, OS: runtime.GOOS, Arch: runtime.GOARCH}
		for _, d := range localtools.ReadOnlyDefinitions(env) {
			setup.declarations = append(setup.declarations, chat.LocalToolDeclaration{Name: d.Name, Description: d.Description, InputSchema: d.InputSchema})
		}
	}
	return setup
}

func prepareLocalToolsOn(ctx context.Context, general chat.General, host, cwd, scope string, mode permissions.Mode, interactive bool) localSetup {
	if usesMachineToken() {
		return localSetup{offReason: "an API token is in use, so only chat is available"}
	}
	if !general.LocalTools {
		return localSetup{offReason: "this Nullify server does not support local tools in the CLI chat yet, so Nullify cannot read or change files here"}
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

	engine, err := permissions.Load(ctx, permissions.Options{Root: status.Root, Scope: scope, Cwd: cwd, Home: home, GOOS: runtime.GOOS,
		Mode: mode, Managed: managedPermissions(managedSettings)})
	if err != nil {
		return localSetup{offReason: "your permission settings could not be read: " + chat.SafeLine(err.Error())}
	}
	env := localtools.Env{Root: status.Root, Cwd: cwd, Home: home, OS: runtime.GOOS, Arch: runtime.GOARCH}
	if instance.IsSelfHosted(host) {
		env.Selfhosted = selfhostedtools.NewRunner(selfhostedCommand)
	}

	setup := localSetup{
		executor:     localtools.NewExecutor(engine, env),
		engine:       engine,
		root:         status.Root,
		home:         home,
		trustChecked: true,
		trustStatus:  status,
	}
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

// chatStateDir returns ~/.nullify, where the chat keeps the prompt history, the TUI preferences and the user's custom
// commands, or "" when the home folder is unknown.
func chatStateDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".nullify")
}

func chatLogPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".nullify", "logs", "chat.log"), nil
}

func runChatTUI(cmd *cobra.Command, prompt string, opts chatOptions) error {
	cfg, err := interactiveBackend()
	if err != nil {
		return fmt.Errorf("load chat backend: %w", err)
	}
	mode, err := chatMode(opts.permissionMode)
	if err != nil {
		return err
	}
	profile := ensureUserTypeInteractive(cmd.Context(), cmd.InOrStdin(), cmd.OutOrStdout())
	personaMode, err := resolvePersonaModeFor(profileUserType(profile))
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

	cwd, err := chatWorkingDir()
	if err != nil {
		return fmt.Errorf("find the current folder: %w", err)
	}
	repo := chat.ReadRepo(cwd)
	initial := tui.Options{
		Cwd:          cwd,
		Repo:         repo,
		Color:        !noColor,
		Version:      logger.Version,
		PersonaMode:  personaMode,
		UserType:     profileUserType(profile),
		LeadTeamIDs:  profileLeadTeamIDs(profile),
		OnModeChange: auth.SelectMode,
	}
	if home, err := os.UserHomeDir(); err == nil && !usesMachineToken() && (cfg.Backend == auth.BackendWebSocket || cfg.Backend == auth.BackendGateway) {
		if st, err := permissions.CheckTrust(home, cwd); err == nil && !st.Trusted && st.Refused == "" {
			initial.Local.TrustRoot = st.Root
		}
	}
	initial.Connect = func(ctx context.Context) (tui.Options, error) {
		var connected tui.Options
		var err error
		if cfg.Backend == auth.BackendWebSocket || cfg.Backend == auth.BackendGateway {
			connected, err = connectChat(ctx, cfg.Backend, prompt, opts, mode, personaMode, cwd, repo, logPath)
		} else {
			backendOpts, optsErr := auth.LoadBackendOptions()
			if optsErr != nil {
				return tui.Options{}, optsErr
			}
			connected, err = connectExternalChat(ctx, cfg, backendOpts, prompt, opts, cwd, repo, logPath)
		}
		if err != nil {
			return connected, err
		}
		return embeddedChat(ctx, connected)
	}
	return tui.Run(ctx, initial)
}

func connectChat(ctx context.Context, backend, prompt string, opts chatOptions, mode permissions.Mode, personaMode auth.PersonaMode, cwd string, repo chat.Repo, logPath string) (tui.Options, error) {
	if backend == auth.BackendGateway {
		return connectGatewayChat(ctx, prompt, opts, mode, personaMode, cwd, repo, logPath)
	}
	setup, err := prepareChat(ctx)
	if err != nil {
		return tui.Options{}, err
	}
	id, err := setup.general.SelectModel(opts.modelID)
	if err != nil {
		return tui.Options{}, usageError("%w", err)
	}
	local := prepareLocalTools(ctx, setup.general, setup.auth.DataHost, cwd, mode, true)
	folder, recent := chatFolder(repo, cwd), recentChats()

	opened, err := chooseChat(ctx, setup.rest, setup.general, recent, folder, opts)
	if err != nil {
		return tui.Options{}, err
	}
	session, opened, err := openChosenChat(ctx, setup, opened)
	if err != nil {
		return tui.Options{}, chatExitError(err)
	}
	chatID := opened.id
	logger.L(ctx).Info("chat connected", logger.String("chatId", chatID), logger.String("tenantId", setup.tenant.ID),
		logger.Any("localTools", setup.general.LocalTools), logger.Any("newChats", setup.general.NewChats),
		logger.Any("reviewMode", setup.general.ReviewMode))

	tracker := newPersonaTracker(personaMode)
	wiring := wireChatWithPersona(ctx, setup, local, cwd, ulid.Make().String(), tracker.Get)
	profile := fetchAndCacheCallerProfile(ctx, setup.auth, wiring.client)
	if resolved, rErr := resolvePersonaModeFor(profileUserType(profile)); rErr == nil {
		personaMode = resolved
		tracker.Set(personaMode)
	}
	fleet := chatFleetProvider(defaultLocalDaemonClient, wiring.client)
	switcher := liveBackendSwitcher(opts, mode, tracker, cwd, repo, logPath)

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
		Repo:     repo,
		OS:       runtime.GOOS,
		Arch:     runtime.GOARCH,
		LogPath:  logPath,
		Prompt:   prompt,
		Color:    !noColor,
		Local: tui.LocalTools{
			Declarations: local.declarations,
			OffReason:    local.offReason,
			TrustRoot:    local.trustRoot,
			Trust:        wiring.trust,
		},
		Models:          setup.general.Models,
		ModelID:         id,
		NewChats:        setup.general.NewChats,
		ReviewMode:      setup.general.ReviewMode,
		Reviewer:        tui.NewReviewer(review.NewAPIContextSource(setup.rest.HTTPClient, setup.rest.BaseURL, setup.rest.Query), setup.general.ReviewMode),
		LocalRepository: localRepository(setup.general, repo),
		Recent:          recent,
		Folder:          folder,
		Resumed:         opened.resumed,
		StateDir:        chatStateDir(),
		Commands:        append(wiring.commands, backendCommandWithSwitch(auth.BackendWebSocket, switcher)),
		Hooks:           wiring.hooks,
		Checkpoints:     wiring.checkpoints,
		StatusLine:      wiring.statusLine,
		Doctor:          wiring.doctor,
		Usage:           wiring.usage,
		PersonaMode:     personaMode,
		UserType:        profileUserType(profile),
		LeadTeamIDs:     profileLeadTeamIDs(profile),
		OnModeChange:    tracker.Select,
		Budget:          chatBudgetFetcher(wiring.clientFn),
		Fleet:           fleet,
		Assistant:       newChatAssistantRunner(setup.auth, wiring.clientFn, setup.rest.Query, cwd),
		HomeWidgets:     chatHomeWidgetsWithProfile(wiring.clientFn, fleet, profileLeadTeamIDs(profile)),
		Notices:         wiring.notices,
		Info:            wiring.info,
		IDE:             newIDEBridge(cwd, local.home, local.engine),
		ConnectIDE:      opts.ide,
	}
	if local.executor != nil {
		tuiOpts.Local.Runner = local.executor
		tuiOpts.Local.Engine = local.engine
		tuiOpts.AddDir = local.engine.AddDir
	}
	if opened.note != "" && !quiet {
		tuiOpts.Info = append(tuiOpts.Info, opened.note)
	}
	if opened.resumed {
		tuiOpts.History, err = setup.rest.History(ctx, chatID, 20)
		if err != nil {
			tuiOpts.Notices = append(tuiOpts.Notices, chat.Sentence(err.Error()))
		}
	}
	return tuiOpts, nil
}

type printAsker struct{}

func (printAsker) Ask(context.Context, localtools.Prompt) (localtools.Answer, error) {
	return localtools.Answer{Allow: false, Feedback: "This needs the user's approval, which is not available in print mode."}, nil
}

func runChatPrint(cmd *cobra.Command, opts chatOptions) error {
	if opts.ide {
		return usageError("--ide needs the interactive chat; it does not work with --print")
	}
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

	if backendCfg, bErr := interactiveBackend(); bErr == nil && backendCfg != nil && backendCfg.Backend == auth.BackendGateway {
		return runGatewayPrint(ctx, cmd, prompt, opts, mode)
	}

	setup, err := prepareChat(ctx)
	if err != nil {
		return err
	}
	cwd, err := chatWorkingDir()
	if err != nil {
		return fmt.Errorf("find the current folder: %w", err)
	}
	id, err := setup.general.SelectModel(opts.modelID)
	if err != nil {
		return usageError("%w", err)
	}
	local := prepareLocalTools(ctx, setup.general, setup.auth.DataHost, cwd, mode, false)
	repo := chat.ReadRepo(cwd)
	folder, recent := chatFolder(repo, cwd), recentChats()

	opened, err := chooseChat(ctx, setup.rest, setup.general, recent, folder, opts)
	if err != nil {
		return err
	}
	session, opened, err := openChosenChat(ctx, setup, opened)
	if err != nil {
		return chatExitError(err)
	}
	defer func() { session.Close() }()

	notice := func(line string) {
		if !quiet {
			fmt.Fprintln(os.Stderr, line)
		}
	}
	progress := func(string) {}
	if !quiet && terminal.IsInteractive(os.Stderr) {
		progress = func(line string) { fmt.Fprintln(os.Stderr, line) }
	}
	if opened.note != "" {
		notice(opened.note)
	}
	if local.offReason != "" {
		notice("Local tools are off: " + chat.SafeLine(local.offReason) + ".")
	}
	wiring := wireChat(ctx, setup, local, cwd, ulid.Make().String())
	for _, line := range append(wiring.info, wiring.notices...) {
		notice(chat.SafeLine(line))
	}

	memory := ""
	if local.executor != nil && !opened.resumed {
		memory = printInstructions(folder, cwd, prompt, chat.MaxMessageBytes, notice)
	}

	sendTurn := func(o openedChat) (chat.TurnResult, error) {
		if o.id != session.ChatID() {
			next, err := chat.Open(ctx, setup.sessionConfig(o.id))
			if err != nil {
				return chat.TurnResult{}, err
			}
			session.Close()
			session = next
		}
		message := printMessage(setup.general, local, repo, cwd, prompt, memory)
		message.ModelID = id
		turn := chat.Turn{
			ChatID:     o.id,
			Message:    message,
			Progress:   progress,
			Now:        time.Now,
			CancelWait: chat.CancelWait,
			ProbeAfter: chat.ProbeAfter,
			StallLimit: chat.StallLimit,
			TurnLimit:  chat.TurnLimit,
		}
		if local.executor != nil {
			local.executor.BeginTurn(turn.Message.RequestID)
		}
		turn.Handle = local.printHandler(notice)
		return chat.RunTurn(ctx, session, setup.rest, turn)
	}
	// A first message to a chat that Nullify deleted fails, so the history of the chat tells whether it is gone.
	sendPruned := func(ctx context.Context, o openedChat, result chat.TurnResult, err error) bool {
		return err == nil && result.Status == chat.StatusErrored && chatGone(ctx, setup.rest, o.id)
	}
	result, opened, runErr := onNewChatIfPruned(ctx, opened, sendTurn, sendPruned, func(ctx context.Context) (openedChat, error) {
		return newChat(ctx, setup.rest, setup.general)
	})
	chatID := opened.id
	if result.Sent {
		recordChat(ctx, recent, folder, chatID)
	}
	if err := writePrintResult(cmd, result); err != nil {
		return err
	}
	for _, action := range result.PendingActions {
		fmt.Fprintf(os.Stderr, "Waiting for your approval: %s. Approve it in the chat: nullify chat --resume %s\n", action.DisplayName, chatID)
	}

	switch {
	case errors.Is(runErr, chat.ErrReplyStalled) && !debug:
		return chatExitError(fmt.Errorf("%w; run again with --debug to see what Nullify sent", runErr))
	case runErr != nil:
		return chatExitError(runErr)
	case result.Status == chat.StatusFromHistory:
		return withExitCode(1, fmt.Errorf("no update came from Nullify for this reply, so the reply above was read from the chat history (chat %s, request %s)",
			chatID, result.RequestID))
	case result.Status != chat.StatusFinished:
		return withExitCode(1, fmt.Errorf("the reply did not finish (%s): %s", strings.ToLower(chat.SafeLine(result.Status)), chat.SafeLine(result.Reply)))
	}
	return nil
}

func runGatewayPrint(ctx context.Context, cmd *cobra.Command, prompt string, opts chatOptions, mode permissions.Mode) error {
	if opts.resume != "" || opts.continueChat {
		return usageError("gateway backend does not support --resume or --continue in print mode; select websocket to use these options")
	}
	personaMode, err := resolvePersonaMode()
	if err != nil {
		return err
	}
	setup, err := prepareChatForBackend(ctx, false)
	if err != nil {
		return err
	}
	cwd, err := chatWorkingDir()
	if err != nil {
		return fmt.Errorf("find the current folder: %w", err)
	}
	conn, err := connectGateway(ctx, setup)
	if err != nil {
		return err
	}

	local := prepareLocalTools(ctx, chat.General{LocalTools: true}, setup.auth.DataHost, cwd, mode, false)
	repo := chat.ReadRepo(cwd)
	folder := chatFolder(repo, cwd)

	notice := func(line string) {
		if !quiet {
			fmt.Fprintln(os.Stderr, line)
		}
	}
	if local.offReason != "" {
		notice("Local tools are off: " + chat.SafeLine(local.offReason) + ".")
	}
	wiring := wireChatWithPersona(ctx, setup, local, cwd, ulid.Make().String(), func() auth.PersonaMode { return personaMode })
	for _, line := range append(wiring.info, wiring.notices...) {
		notice(chat.SafeLine(line))
	}
	profile := fetchAndCacheCallerProfile(ctx, setup.auth, conn.api)
	if resolved, rErr := resolvePersonaModeFor(profileUserType(profile)); rErr == nil {
		personaMode = resolved
	}

	session, err := conn.newSessionWithProfile(ctx, local, opts.modelID, personaMode, profile, nullifymcp.Defaults{Repository: repoFullName(repo), WorkspaceDir: cwd}, printAsker{})
	if err != nil {
		return err
	}
	defer session.Close()

	memory := ""
	if local.executor != nil {
		memory = printInstructions(folder, cwd, prompt, math.MaxInt, notice)
	}

	message := printMessage(chat.General{LocalTools: true}, local, repo, cwd, prompt, memory)
	message.ModelID = session.Model()
	if personaMode != "" || profileUserType(profile) != "" || len(profileLeadTeamIDs(profile)) > 0 {
		message.ExtraSystemPrompt = chat.ExtraSystemPrompt(chat.PromptContext{
			Cwd: cwd, Repo: repo, OS: runtime.GOOS, Mode: string(local.mode()),
			PersonaMode: string(personaMode),
			UserType:    profileUserType(profile),
			LeadTeamIDs: profileLeadTeamIDs(profile),
			LocalTools:  local.executor != nil,
			RepoSent:    message.LocalRepository != nil,
		})
	}
	if err := session.SendMessage(ctx, message); err != nil {
		return chatExitError(err)
	}

	result := chat.TurnResult{
		RequestID: message.RequestID,
		Sent:      true,
	}
	for {
		select {
		case <-ctx.Done():
			return chatExitError(ctx.Err())
		case ev, ok := <-session.Events():
			if !ok {
				if result.Status == "" {
					result.Status = chat.StatusErrored
				}
				goto done
			}
			fe, ok := ev.(chat.FrameEvent)
			if !ok {
				if fat, isFatal := ev.(chat.Fatal); isFatal {
					result.Status = chat.StatusErrored
					if fat.Err != nil {
						result.Reply = fat.Err.Error()
					}
					goto done
				}
				continue
			}
			switch f := fe.Frame.(type) {
			case chat.ResponseFrame:
				if f.RequestID != "" && f.RequestID != message.RequestID {
					continue
				}
				if f.Message != "" {
					result.Reply = f.Message
				}
				if f.Status != "" && f.Status != chat.StatusInProgress {
					result.Status = f.Status
					goto done
				}
			case chat.ErrorFrame:
				if f.RequestID != "" && f.RequestID != message.RequestID {
					continue
				}
				result.Status = chat.StatusErrored
				result.Reply = f.Message
				goto done
			}
		}
	}

done:
	if err := writePrintResult(cmd, result); err != nil {
		return err
	}
	if result.Status != chat.StatusFinished {
		return withExitCode(1, fmt.Errorf("the reply did not finish (%s): %s", strings.ToLower(chat.SafeLine(result.Status)), chat.SafeLine(result.Reply)))
	}
	return nil
}

// localRepository returns the repository to send with each message: only to a server that reads the field. The field
// came with review mode, so a server that runs local tools but has no review mode gets the repository in the prompt.
func localRepository(general chat.General, repo chat.Repo) *chat.LocalRepository {
	if !general.LocalTools || !general.ReviewMode {
		return nil
	}
	return chat.LocalRepositoryOf(repo)
}

// printHandler returns the handler of the local tool calls of a -p turn. With local tools off, every call gets a
// refusal and nothing runs.
func (l localSetup) printHandler(notice func(string)) chat.LocalToolHandler {
	if l.executor == nil {
		return func(context.Context, chat.LocalToolCallFrame) chat.LocalToolOutcome {
			return localOutcome(localtools.OffResult(l.offReason))
		}
	}
	return func(ctx context.Context, call chat.LocalToolCallFrame) chat.LocalToolOutcome {
		result := l.executor.Handle(ctx, localtools.Call{ID: call.CallID, Name: call.ToolName, Input: call.Input}, printAsker{}, nil)
		for _, line := range result.Notices {
			notice(chat.SafeLine(line))
		}
		return localOutcome(result)
	}
}

// localOutcome converts the result of a local tool call for the chat.
func localOutcome(r localtools.Result) chat.LocalToolOutcome {
	return chat.LocalToolOutcome{Outcome: string(r.Outcome), Output: r.Output, Summary: r.Summary, Ran: r.Ran}
}

// printInstructions returns the project instructions block to send with the prompt of a -p turn, or "" when there are
// none or they do not fit with the prompt in limit bytes. It gives notice of each instruction that is not sent.
func printInstructions(folder, cwd, prompt string, limit int, notice func(string)) string {
	loaded, err := chat.LoadProjectMemory(folder, cwd)
	if err != nil {
		notice("Some project instructions could not be read: " + chat.SafeLine(err.Error()))
	}

	block := loaded.Block()
	if block != "" && len(chat.WithProjectMemory(prompt, block)) > limit {
		notice("The project instructions were not sent: the prompt leaves no room for them.")
		return ""
	}
	return block
}

// printMessage builds the message of a -p turn. It always declares local tools: all of them when they are on, and
// the read-only tools, whose calls get a refusal, when they are off. It puts the project instructions block, which
// may be empty, before the prompt.
func printMessage(general chat.General, local localSetup, repo chat.Repo, cwd, prompt, memory string) chat.Message {
	message := chat.Message{
		RequestID:       ulid.Make().String(),
		Text:            chat.WithProjectMemory(prompt, memory),
		LocalRepository: localRepository(general, repo),
	}
	message.LocalTools = local.declarations
	message.ExtraSystemPrompt = chat.ExtraSystemPrompt(chat.PromptContext{
		Cwd: cwd, Repo: repo, OS: runtime.GOOS, Mode: string(local.mode()), LocalTools: local.executor != nil,
		RepoSent: message.LocalRepository != nil,
	})
	return message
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

// chatWiring is what the chat adds around the local tools: the security commands, the guards, the checkpoints and
// the checks of /doctor.
type chatWiring struct {
	// client is nil when the chat cannot reach the API.
	client      *api.Client
	clientFn    func(context.Context) (*api.Client, error)
	commands    []tui.ExternalCommand
	hooks       tui.PromptHooks
	checkpoints tui.CheckpointStore
	statusLine  func(ctx context.Context) (string, error)
	usage       func(ctx context.Context, chatID string, since time.Time) (string, error)
	doctor      func(ctx context.Context) []tui.DoctorCheck
	// trust trusts the folder and loads the project hooks; nil when the chat does not ask for trust.
	trust func() error
	// notices are problems found while the chat was set up. info are other messages for the user.
	notices, info []string
}

// wireChat builds the security commands and the guards of a chat, and sets the guards on the local tools. Each part
// that cannot start adds a notice, and the chat works without it.
func wireChat(ctx context.Context, setup chatSetup, local localSetup, cwd, sessionID string) chatWiring {
	return wireChatWithPersona(ctx, setup, local, cwd, sessionID, nil)
}

func wireChatWithPersona(ctx context.Context, setup chatSetup, local localSetup, cwd, sessionID string, personaFn func() auth.PersonaMode) chatWiring {
	var w chatWiring

	c, clientErr := orgAPIClient(ctx, setup.auth, setup.rest.Query)
	if clientErr != nil {
		w.notices = append(w.notices, "Security commands and package checks cannot reach Nullify: "+chat.SafeLine(clientErr.Error()))
	}
	clientFn := func(context.Context) (*api.Client, error) { return c, clientErr }
	w.client, w.clientFn = c, clientFn

	sec := seccmd.New(seccmd.Deps{Client: clientFn, Dir: cwd})
	checker := pkgpolicy.NewChecker(pkgpolicy.Config{
		Gateway:       managedGateway(),
		Explainer:     pkgpolicy.APIExplainer{Client: clientFn},
		UserAgent:     "Nullify-CLI/" + logger.Version,
		DenyUnchecked: managedDenyUnchecked(managedSettings),
	})
	for _, cmd := range sec.Commands() {
		w.commands = append(w.commands, externalCommand(cmd))
	}
	w.commands = append(w.commands,
		tui.ExternalCommand{Name: "packages", Usage: "/packages <ecosystem>:<name>[@version]... | <install command>",
			Description: "Check packages against your organisation's package policy", Run: textCommand(checker.Slash)},
		tui.ExternalCommand{Name: "secrets",
			Description: "Scan your uncommitted changes for secrets", Run: textCommand(scanfile.SecretsCommand(cwd))},
		chatSandboxCommand(clientFn, cwd, personaFn),
		chatDaemonCommand(defaultDaemonSlashDeps(cwd)),
	)
	w.statusLine, w.usage = sec.StatusLine, sec.Usage

	home := local.home
	var homeErr error
	if home == "" {
		home, homeErr = os.UserHomeDir()
	}
	hooksCfg := hooks.Config{Home: home, Root: cwd, SessionID: sessionID}
	if homeErr == nil {
		if local.trustChecked {
			hooksCfg.Root, hooksCfg.Trusted = local.trustStatus.Root, local.trustStatus.Trusted
		} else {
			switch st, err := permissions.CheckTrust(home, cwd); {
			case err != nil:
				w.notices = append(w.notices, "Project hooks are off, because folder trust could not be read: "+chat.SafeLine(err.Error()))
			default:
				hooksCfg.Root, hooksCfg.Trusted = st.Root, st.Trusted
			}
		}
	}
	hooksCfg = managedHooksConfig(hooksCfg, managedSettings)
	guards := localtools.Guards{Packages: checker, Git: evaluateGitHookCommand}
	if managedSettings.Present() && managedSettings.RequiredGuardrails.ManagedTools {
		guards.ShellLaunch = managedShellLaunch
		w.commands = append(w.commands, tui.ExternalCommand{Name: "toolchains", Usage: "/toolchains", Description: "Show managed tool versions and Docker access", Run: textCommand(toolchainStatus(cwd))})
		w.info = append(w.info, "This device uses managed tools. Use /toolchains to check versions and /packages to check dependencies.")
	}
	w.trust = local.trust
	switch runner, err := hooks.Load(hooksCfg); {
	case homeErr != nil:
		w.notices = append(w.notices, "Hooks are off, because your home folder is unknown: "+chat.SafeLine(homeErr.Error()))
	case err != nil:
		w.notices = append(w.notices, "Hooks are off, because they could not be read: "+chat.SafeLine(err.Error()))
	default:
		w.hooks, guards.Hooks = promptHooks{runner: runner}, runner
		w.trust = trustWithHooks(local.trust, runner)
	}

	if local.executor != nil && homeErr == nil {
		store, err := checkpoint.Open(home, sessionID)
		if err != nil {
			w.notices = append(w.notices, "Checkpoints are off, so /rewind cannot restore files: "+chat.SafeLine(err.Error()))
		} else {
			w.checkpoints, guards.Checkpoints = checkpointStore{store: store}, store
		}
	}
	if local.executor != nil {
		local.executor.SetGuards(guards)
		w.notices = append(w.notices, local.engine.Notices()...)
	}

	deps := chatDoctorDeps(setup, clientFn, hooksCfg, checker)
	w.doctor = func(ctx context.Context) []tui.DoctorCheck {
		var out []tui.DoctorCheck
		for _, check := range seccmd.Doctor(ctx, deps) {
			out = append(out, tui.DoctorCheck{Name: check.Name, OK: check.OK, Detail: check.Detail})
		}
		return out
	}

	added, errs := installManagedGitHooks(ctx, managedSettings)
	w.info = append(w.info, added...)
	for _, err := range errs {
		w.notices = append(w.notices, chat.Sentence(err.Error()))
	}
	return w
}

// trustWithHooks returns a trust function that also loads the project hooks of runner after the folder is trusted.
// It returns nil when trust is nil.
func trustWithHooks(trust func() error, runner *hooks.Runner) func() error {
	if trust == nil {
		return nil
	}
	return func() error {
		if err := trust(); err != nil {
			return err
		}
		runner.TrustProject()
		return nil
	}
}

// chatDoctorDeps returns the dependencies of /doctor in a chat.
func chatDoctorDeps(setup chatSetup, clientFn func(context.Context) (*api.Client, error), hooksCfg hooks.Config,
	checker *pkgpolicy.Checker) seccmd.DoctorDeps {
	return seccmd.DoctorDeps{
		BaseURL:         setup.rest.BaseURL,
		Token:           setup.tokens.Get,
		Capabilities:    setup.rest.EnsureGeneral,
		Client:          clientFn,
		Repo:            lib.DetectRepoFullNameFromGit,
		Hooks:           func(context.Context) error { _, err := hooks.Load(hooksCfg); return err },
		PackageFirewall: checker.Probe,
		LookPath:        exec.LookPath,
		Home:            hooksCfg.Home,
	}
}

// externalCommand adapts a security command to the chat.
func externalCommand(c seccmd.Command) tui.ExternalCommand {
	run := c.Run
	home := map[string]string{
		"inbox":     "Action items",
		"tickets":   "My tickets",
		"reviews":   "PR reviews",
		"campaigns": "Active campaigns",
	}
	return tui.ExternalCommand{HomeLabel: home[c.Name], Name: c.Name, Usage: c.Usage, Description: c.Description, Aliases: c.Aliases,
		Run: func(ctx context.Context, args string) (tui.CommandResult, error) {
			r, err := run(ctx, args)
			out := tui.CommandResult{Text: r.Text, Posture: r.Posture, Work: r.Work}
			if p := r.Proposal; p != nil {
				out.Proposal = &tui.Proposal{Title: p.Title, Summary: p.Summary, Diff: p.Diff, Apply: p.Apply}
			}
			return out, err
		}}
}

// textCommand adapts a command that returns text to the chat.
func textCommand(run func(ctx context.Context, args string) (string, error)) func(context.Context, string) (tui.CommandResult, error) {
	return func(ctx context.Context, args string) (tui.CommandResult, error) {
		text, err := run(ctx, args)
		return tui.CommandResult{Text: text}, err
	}
}

// promptHooks adapts the hooks runner to the chat.
type promptHooks struct {
	runner *hooks.Runner
}

func (p promptHooks) UserPromptSubmit(ctx context.Context, prompt string) (tui.HookResult, error) {
	r, err := p.runner.UserPromptSubmit(ctx, prompt)
	return hookResult(r), err
}

func (p promptHooks) Stop(ctx context.Context, chatID string) (tui.HookResult, error) {
	r, err := p.runner.Stop(ctx, chatID)
	return hookResult(r), err
}

func hookResult(r hooks.Result) tui.HookResult {
	return tui.HookResult{Block: r.Block, Reason: r.Reason, Context: r.Context, Notices: r.Notices}
}

// checkpointStore adapts the checkpoint store to the chat.
type checkpointStore struct {
	store *checkpoint.Store
}

func (c checkpointStore) List() []tui.Checkpoint {
	var out []tui.Checkpoint
	for _, cp := range c.store.List() {
		out = append(out, tui.Checkpoint{ID: cp.ID, Time: cp.Time, Label: cp.Label, Paths: cp.Paths})
	}
	return out
}

func (c checkpointStore) Restore(ctx context.Context, id string, force bool) ([]string, error) {
	paths, err := c.store.Restore(ctx, id, force)
	var conflict *checkpoint.ConflictError
	if errors.As(err, &conflict) {
		return paths, &tui.RestoreConflictError{Paths: conflict.Paths}
	}
	return paths, err
}

func (c checkpointStore) Changed() []string { return c.store.Changed() }
