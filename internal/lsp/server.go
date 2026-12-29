// Package lsp is the Nullify language server. It shows secrets, findings and package problems in an editor that speaks
// the Language Server Protocol 3.17 over stdio.
package lsp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/ide"
	"github.com/nullify-platform/cli/internal/logger"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/nullify-platform/cli/internal/scanfile"
)

const (
	defaultFindingsLimit = 500
	maxFindingsLimit     = 2000
	findingsTTL          = 10 * time.Minute
	sessionTTL           = 30 * time.Minute
	placeTTL             = 10 * time.Minute
	// stopWait bounds the wait for running work and for the last messages when the server stops.
	stopWait   = time.Second
	parentPoll = 2 * time.Second
	// maxScans bounds the scans that run at the same time.
	maxScans = 4
)

// Session is a connection to one organisation.
type Session struct {
	Client *api.Client
	// Policy checks packages against the package firewall. nil: no policy check.
	Policy *pkgpolicy.Checker
	// Dashboard is the https address of the Nullify dashboard, without a "/" at the end.
	Dashboard string
}

// Config configures a language server.
type Config struct {
	In      io.Reader
	Out     io.Writer
	Version string
	// Git is the path of the git program. Without it, lines are compared with the text that the editor opened.
	Git string
	// Connect signs in for the repositories of owner, which is empty for a repository with no known remote. It returns
	// ErrNotSignedIn when the user has no login. It is called only for a trusted workspace.
	Connect func(ctx context.Context, owner string) (Session, error)
}

type options struct {
	findings, secrets, packages, trusted bool
	limit                                int
}

type clientSupport struct {
	markdown, literals, showDocument, applyEdit, documentChanges, createFile bool
	// dialogs: the client asks the user before a command changes data, and shows reports and links itself.
	dialogs bool
}

// Server is a language server for one client.
type Server struct {
	cfg     Config
	log     *logger.Logger
	out     *frameWriter
	windows bool
	git     gitRunner

	// background runs work with the context of the server, so that it continues after the request that started it.
	background func(work func(context.Context))
	places     *flights[place]
	sessions   *flights[Session]
	findings   *flights[repositoryFindings]
	lookUps    *flights[[]verdict]
	verdicts   verdictCache
	scans      chan struct{}

	wg sync.WaitGroup

	mu          sync.Mutex
	stopped     bool
	initialized bool
	shutdown    bool
	options     options
	client      clientSupport
	folders     []string
	docs        map[string]*document
	repos       []place
	hidden      map[string]bool
	said        map[string]bool
	busy        map[string]bool
	requests    map[string]*running
	calls       map[string]chan incoming
	lastCall    int
}

type running struct{ cancel context.CancelFunc }

// Run serves one client until it sends exit, closes the input or ends. It returns ErrExitBeforeShutdown when the
// client did not ask for the shutdown first. A read of Config.In that waits when Run returns is left behind.
func Run(ctx context.Context, cfg Config) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	s := &Server{
		cfg: cfg, log: logger.L(ctx), out: newFrameWriter(cfg.Out), windows: runtime.GOOS == "windows", git: gitRunner{bin: cfg.Git},
		scans: make(chan struct{}, maxScans), docs: map[string]*document{}, hidden: map[string]bool{}, said: map[string]bool{},
		busy: map[string]bool{}, requests: map[string]*running{}, calls: map[string]chan incoming{},
	}
	s.background = func(work func(context.Context)) { s.spawn(func() { work(ctx) }) }
	s.places = newFlights[place](placeTTL, time.Minute, s.background)
	s.sessions = newFlights[Session](sessionTTL, time.Minute, s.background)
	s.findings = newFlights[repositoryFindings](findingsTTL, time.Minute, s.background)
	s.lookUps = newFlights[[]verdict](0, 0, s.background)

	err := s.serve(ctx, cancel)
	cancel()
	s.stop()
	return err
}

func (s *Server) stop() {
	s.mu.Lock()
	s.stopped = true
	for _, d := range s.docs {
		d.halt()
	}
	s.mu.Unlock()

	idle := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(idle)
	}()
	waitFor(idle)
	s.out.close()
	waitFor(s.out.done)
}

func waitFor(done <-chan struct{}) {
	timer := time.NewTimer(stopWait)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}

// spawn runs work in the background. A crash in it is logged and does not stop the server.
func (s *Server) spawn(work func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return
	}
	s.wg.Go(func() {
		defer func() {
			if r := recover(); r != nil {
				s.log.Error("language server task crashed", logger.String("panic", fmt.Sprintf("%T", r)))
			}
		}()
		work()
	})
}

type frame struct {
	body []byte
	err  error
}

func (s *Server) serve(ctx context.Context, cancel context.CancelFunc) error {
	frames := make(chan frame)
	go func() {
		reader := newFrameReader(s.cfg.In, maxFrameBytes)
		for {
			body, err := reader.next()
			select {
			case frames <- frame{body, err}:
			case <-ctx.Done():
				return
			}
			if err != nil && !errors.Is(err, errBadFrame) && !errors.Is(err, errFrameTooLarge) {
				return
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return nil
		case f := <-frames:
			switch {
			case errors.Is(f.err, errBadFrame), errors.Is(f.err, errFrameTooLarge):
				s.log.Warn("message from the editor not read", logger.Err(f.err))
				s.reply(nil, nil, &rpcError{Code: codeParseError, Message: f.err.Error()})
				continue
			case f.err != nil:
				return nil
			}
			if exit, err := s.receive(ctx, cancel, f.body); exit {
				return err
			}
		}
	}
}

// receive handles one message. exit is true when the client ends the session.
func (s *Server) receive(ctx context.Context, stop context.CancelFunc, body []byte) (exit bool, err error) {
	var m incoming
	if err := json.Unmarshal(body, &m); err != nil {
		code, text := codeInvalidRequest, "the message is not a JSON-RPC message"
		if !json.Valid(body) {
			code, text = codeParseError, "the message is not valid JSON"
		}
		s.reply(nil, nil, &rpcError{Code: code, Message: text})
		return false, nil
	}

	s.mu.Lock()
	initialized, shutdown := s.initialized, s.shutdown
	s.mu.Unlock()

	switch {
	case m.Method == "exit":
		if shutdown {
			return true, nil
		}
		return true, ErrExitBeforeShutdown
	case m.Method == "" && validID(m.ID):
		s.answered(m)
	case m.Method == "":
		s.reply(nil, nil, &rpcError{Code: codeInvalidRequest, Message: "the message has no method"})
	case m.ID == nil:
		if initialized && !shutdown {
			s.notified(ctx, m)
		}
	case !validID(m.ID):
		s.reply(nil, nil, &rpcError{Code: codeInvalidRequest, Message: "the id is not a string or a number"})
	case shutdown:
		s.reply(m.ID, nil, &rpcError{Code: codeInvalidRequest, Message: "the server is shutting down"})
	case m.Method == "initialize":
		result, err := s.initialize(ctx, stop, m.Params)
		s.reply(m.ID, result, err)
	case !initialized:
		s.reply(m.ID, nil, &rpcError{Code: codeNotInitialized, Message: "the server is not initialized"})
	case m.Method == "shutdown":
		s.mu.Lock()
		s.shutdown = true
		for _, r := range s.requests {
			r.cancel()
		}
		for _, d := range s.docs {
			d.halt()
		}
		s.mu.Unlock()
		s.reply(m.ID, nil, nil)
	default:
		s.requested(ctx, m)
	}
	return false, nil
}

func (s *Server) notified(ctx context.Context, m incoming) {
	var err error
	switch m.Method {
	case "initialized":
		s.warmUp(ctx)
	case "$/cancelRequest":
		var p struct {
			ID json.RawMessage `json:"id"`
		}
		if err = decodeParams(m.Params, &p); err == nil {
			s.cancelRequest(p.ID)
		}
	case "textDocument/didOpen", "textDocument/didChange", "textDocument/didSave", "textDocument/didClose":
		var p documentParams
		if err = decodeParams(m.Params, &p); err == nil {
			s.documentEvent(ctx, m.Method, p)
		}
	case "workspace/didChangeWorkspaceFolders":
		var p struct {
			Event struct {
				Added, Removed []struct {
					URI string `json:"uri"`
				}
			} `json:"event"`
		}
		if err = decodeParams(m.Params, &p); err == nil {
			var added, removed []string
			for _, f := range p.Event.Added {
				added = append(added, f.URI)
			}
			for _, f := range p.Event.Removed {
				removed = append(removed, f.URI)
			}
			s.changeFolders(added, removed)
			s.warmUp(ctx)
			s.checkAll(ctx)
		}
	}
	if err != nil {
		s.log.Warn("notification ignored", logger.String("method", oneLine(m.Method, 60)), logger.Err(err))
	}
}

// requested runs a request in the background and answers it, so that slow work never delays the next message.
func (s *Server) requested(ctx context.Context, m incoming) {
	handler := map[string]func(context.Context, json.RawMessage) (any, error){
		"textDocument/hover":       s.hover,
		"textDocument/codeAction":  s.codeActions,
		"workspace/executeCommand": s.executeCommand,
		"nullify/findings":         s.listFindings,
	}[m.Method]
	if handler == nil {
		s.reply(m.ID, nil, &rpcError{Code: codeMethodNotFound, Message: "the server does not support " + oneLine(m.Method, 100)})
		return
	}

	ctx, cancel := context.WithCancel(ctx)
	key, r := string(m.ID), &running{cancel: cancel}
	s.mu.Lock()
	s.requests[key] = r
	s.mu.Unlock()
	s.spawn(func() {
		var (
			result any
			err    error = &rpcError{Code: codeInternalError, Message: "Nullify could not answer the request"}
		)
		defer func() {
			cancel()
			s.mu.Lock()
			if s.requests[key] == r {
				delete(s.requests, key)
			}
			s.mu.Unlock()
			s.reply(m.ID, result, err)
		}()
		result, err = handler(ctx, m.Params)
	})
}

func (s *Server) cancelRequest(id json.RawMessage) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r := s.requests[string(id)]; r != nil {
		r.cancel()
	}
}

func (s *Server) reply(id json.RawMessage, result any, err error) {
	if id == nil {
		id = json.RawMessage("null")
	}
	if err == nil {
		s.write(struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Result  any             `json:"result"`
		}{"2.0", id, result})
		return
	}

	var answer *rpcError
	switch {
	case errors.As(err, &answer):
	case errors.Is(err, context.Canceled):
		answer = &rpcError{Code: codeRequestCancelled, Message: "the request was cancelled"}
	default:
		answer = &rpcError{Code: codeInternalError, Message: errorText(err)}
	}
	s.write(struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   *rpcError       `json:"error"`
	}{"2.0", id, answer})
}

func (s *Server) notify(method string, params any) {
	s.write(struct {
		JSONRPC string `json:"jsonrpc"`
		Method  string `json:"method"`
		Params  any    `json:"params"`
	}{"2.0", method, params})
}

func (s *Server) write(message any) {
	body, err := json.Marshal(message)
	if err != nil {
		s.log.Error("message for the editor not written", logger.Err(err))
		return
	}
	s.out.send(body)
}

// call sends a request to the client and waits for its answer.
func (s *Server) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	answer := make(chan incoming, 1)
	s.mu.Lock()
	s.lastCall++
	id := strconv.Quote("nullify-" + strconv.Itoa(s.lastCall))
	s.calls[id] = answer
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.calls, id)
		s.mu.Unlock()
	}()

	s.write(struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Method  string          `json:"method"`
		Params  any             `json:"params"`
	}{"2.0", json.RawMessage(id), method, params})
	select {
	case m := <-answer:
		if m.Error != nil {
			return nil, m.Error
		}
		return m.Result, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *Server) answered(m incoming) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if answer := s.calls[string(m.ID)]; answer != nil {
		delete(s.calls, string(m.ID))
		answer <- m
	}
}

func (s *Server) showMessage(kind int, text string) {
	s.notify("window/showMessage", map[string]any{"type": kind, "message": text})
}

// showOnce shows a message once in a session, so that a state such as "not signed in" does not come back at each edit.
func (s *Server) showOnce(kind int, text string) {
	s.mu.Lock()
	said := s.said[text]
	s.said[text] = true
	s.mu.Unlock()
	if !said {
		s.showMessage(kind, text)
	}
}

// warn logs a problem without the secrets that its text can hold.
func (s *Server) warn(message string, err error) {
	if errors.Is(err, context.Canceled) {
		return
	}
	s.log.Warn(message, logger.String("error", errorText(err)))
}

// errorText returns the text of an error as the user or a log can see it.
func errorText(err error) string {
	safe, _ := scanfile.Redact(err.Error())
	return oneLine(safe, 400)
}

func (s *Server) initialize(ctx context.Context, stop context.CancelFunc, raw json.RawMessage) (any, error) {
	var p initializeParams
	if err := decodeParams(raw, &p); err != nil {
		return nil, err
	}

	var folders []string
	for _, f := range p.WorkspaceFolders {
		folders = append(folders, f.URI)
	}
	if len(folders) == 0 && p.RootURI != "" {
		folders = []string{p.RootURI}
	}
	o, c := p.InitializationOptions, p.Capabilities
	on := func(b *bool) bool { return b == nil || *b }
	limit := defaultFindingsLimit
	if o.FindingsLimit > 0 {
		limit = min(o.FindingsLimit, maxFindingsLimit)
	}

	s.mu.Lock()
	if s.initialized {
		s.mu.Unlock()
		return nil, &rpcError{Code: codeInvalidRequest, Message: "the server is already initialized"}
	}
	s.initialized = true
	s.options = options{findings: on(o.Findings), secrets: on(o.Secrets), packages: on(o.Packages), trusted: on(o.Trusted), limit: limit}
	s.client = clientSupport{
		markdown:        slices.Contains(c.TextDocument.Hover.ContentFormat, "markdown"),
		literals:        c.TextDocument.CodeAction.Literals != nil,
		showDocument:    c.Window.ShowDocument.Support,
		applyEdit:       c.Workspace.ApplyEdit,
		documentChanges: c.Workspace.WorkspaceEdit.DocumentChanges,
		createFile:      slices.Contains(c.Workspace.WorkspaceEdit.ResourceOperations, "create"),
		dialogs:         c.Experimental.Nullify.Dialogs,
	}
	s.mu.Unlock()
	s.changeFolders(folders, nil)

	if p.ProcessID != nil {
		// A client in a container or on another machine names a process that this machine does not have.
		if alive, err := ide.ProcessAlive(*p.ProcessID); err == nil && alive {
			s.spawn(func() { watchClient(ctx, stop, *p.ProcessID) })
		}
	}
	return map[string]any{
		"serverInfo": map[string]string{"name": source, "version": s.cfg.Version},
		"capabilities": map[string]any{
			"positionEncoding": "utf-16",
			"textDocumentSync": map[string]any{"openClose": true, "change": 1, "save": map[string]bool{"includeText": false}},
			"hoverProvider":    true,
			"codeActionProvider": map[string]any{
				"codeActionKinds": []string{"quickfix"},
			},
			"executeCommandProvider": map[string]any{"commands": commandNames},
			"workspace": map[string]any{
				"workspaceFolders": map[string]bool{"supported": true, "changeNotifications": true},
			},
		},
	}, nil
}

// watchClient calls stop when the process of the client ends.
func watchClient(ctx context.Context, stop context.CancelFunc, pid int) {
	ticker := time.NewTicker(parentPoll)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if alive, err := ide.ProcessAlive(pid); err == nil && !alive {
				stop()
				return
			}
		}
	}
}
