package lsp

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/nullify-platform/cli/internal/apierror"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/findings"
)

const (
	commandRefresh   = "nullify.refresh"
	commandExplain   = "nullify.explainFinding"
	commandFix       = "nullify.fixFinding"
	commandAllowlist = "nullify.allowlistFinding"
	commandTicket    = "nullify.createTicket"
	commandOpen      = "nullify.openInNullify"

	maxReason     = 1000
	maxShown      = 3
	readTimeout   = 30 * time.Second
	writeTimeout  = time.Minute
	defaultReason = "Marked as false positive in the editor"
)

var commandNames = []string{commandRefresh, commandExplain, commandFix, commandAllowlist, commandTicket, commandOpen}

// The states of a command result.
const (
	statusOK           = "ok"
	statusSignedOut    = "signedOut"
	statusUntrusted    = "untrusted"
	statusNoRepository = "noRepository"
	statusError        = "error"
	statusBusy         = "busy"
	statusDeclined     = "declined"
	statusUnsupported  = "unsupported"
	statusNeedsStart   = "needsStart"
	statusStarted      = "started"
	statusReady        = "ready"
	statusApplied      = "applied"
)

type commandResult struct {
	Status      string   `json:"status"`
	Message     string   `json:"message"`
	Title       string   `json:"title,omitempty"`
	Markdown    string   `json:"markdown,omitempty"`
	URL         string   `json:"url,omitempty"`
	Opened      bool     `json:"opened,omitempty"`
	Explanation string   `json:"explanation,omitempty"`
	Files       []string `json:"files,omitempty"`
	Edit        any      `json:"edit,omitempty"`
	RunID       string   `json:"runId,omitempty"`
}

type findingArguments struct {
	Type   string `json:"type"`
	ID     string `json:"id"`
	Reason string `json:"reason"`
	Kind   string `json:"kind"`
	// Start tells the fix command that the user agreed to start a fix when there is none.
	Start bool `json:"start"`
}

// request is a command on one finding.
type request struct {
	args    findingArguments
	kind    findings.Type
	session Session
	// finding is the finding when an open repository has it. known is false otherwise.
	finding Finding
	place   place
	known   bool
}

func (r request) url() string { return findingURL(r.session, r.args.ID) }

func (r request) title() string {
	if r.known {
		return `"` + truncate(r.finding.Title, 60) + `"`
	}
	return "this finding"
}

func findingURL(session Session, id string) string {
	page, err := url.Parse(session.Dashboard)
	if err != nil || page.Scheme != "https" {
		return ""
	}
	page = page.JoinPath("findings")
	page.RawQuery = url.Values{"id": {id}}.Encode()
	return page.String()
}

func (s *Server) hover(_ context.Context, raw json.RawMessage) (any, error) {
	var p struct {
		TextDocument textDocumentID `json:"textDocument"`
		Position     Position       `json:"position"`
	}
	if err := decodeParams(raw, &p); err != nil {
		return nil, err
	}

	at := Range{Start: p.Position, End: p.Position}
	var texts []string
	var where Range
	for _, hit := range s.findingsAt(p.TextDocument.URI, at) {
		if len(texts) == 0 {
			where = hit.diagnostic.Range
		}
		texts = append(texts, hit.finding.hover(s.support().markdown))
	}
	if len(texts) == 0 {
		return nil, nil
	}
	kind, separator := "plaintext", "\n\n"
	if s.support().markdown {
		kind, separator = "markdown", "\n\n---\n\n"
	}
	return map[string]any{
		"contents": map[string]string{"kind": kind, "value": strings.Join(texts, separator)},
		"range":    where,
	}, nil
}

func (s *Server) support() clientSupport {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.client
}

type placedFinding struct {
	finding    Finding
	diagnostic Diagnostic
}

// findingsAt returns the first findings that touch a part of an open document.
func (s *Server) findingsAt(uri string, at Range) []placedFinding {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.docs[uri]
	if d == nil {
		return nil
	}
	var out []placedFinding
	for _, diagnostic := range d.diagnostics {
		f, ok := d.shown[diagnostic.Data.Type+"\x00"+diagnostic.Data.ID]
		// A client can ask about a line, so the indent of the line also counts.
		whole := diagnostic.Range
		whole.Start.Character = 0
		if ok && whole.touches(at) && len(out) < maxShown {
			out = append(out, placedFinding{f, diagnostic})
		}
	}
	return out
}

func (s *Server) codeActions(_ context.Context, raw json.RawMessage) (any, error) {
	var p struct {
		TextDocument textDocumentID `json:"textDocument"`
		Range        Range          `json:"range"`
		Context      struct {
			Only []string `json:"only"`
		} `json:"context"`
	}
	if err := decodeParams(raw, &p); err != nil {
		return nil, err
	}
	out := []any{}
	if len(p.Context.Only) > 0 && !slices.Contains(p.Context.Only, "quickfix") && !slices.Contains(p.Context.Only, "") {
		return out, nil
	}

	support := s.support()
	for _, hit := range s.findingsAt(p.TextDocument.URI, p.Range) {
		for _, c := range actionsFor(hit.finding, support.dialogs) {
			if support.literals {
				out = append(out, codeAction{Title: c.Title, Kind: "quickfix", Diagnostics: []Diagnostic{hit.diagnostic}, Command: c})
			} else {
				out = append(out, c)
			}
		}
	}
	return out, nil
}

// actionsFor returns the commands that a user can run on the finding. A client that cannot ask for a reason gets the
// allowlist command as a false positive.
func actionsFor(f Finding, dialogs bool) []command {
	short := `"` + truncate(f.Title, 60) + `"`
	kind := findings.Types[f.Type]
	target := map[string]string{"type": f.Type, "id": f.ID}

	var out []command
	add := func(supported bool, name, title string, args map[string]string) {
		if supported {
			out = append(out, command{Title: title, Command: name, Arguments: []any{args}})
		}
	}
	add(kind.Triage != nil, commandExplain, "Nullify: Explain "+short, target)
	add(kind.AutofixFix != nil, commandFix, "Nullify: Fix "+short, target)
	add(kind.Allowlist != nil && dialogs, commandAllowlist, "Nullify: Allowlist or mark false positive", target)
	add(kind.Allowlist != nil && !dialogs, commandAllowlist, "Nullify: Mark false positive",
		map[string]string{"type": f.Type, "id": f.ID, "kind": "UserFalsePositive", "reason": defaultReason})
	add(kind.CreateTicket != nil, commandTicket, "Nullify: Create ticket", target)
	add(f.URL != "", commandOpen, "Nullify: Open in Nullify", target)
	return out
}

func (s *Server) executeCommand(ctx context.Context, raw json.RawMessage) (any, error) {
	var p struct {
		Command   string            `json:"command"`
		Arguments []json.RawMessage `json:"arguments"`
	}
	if err := decodeParams(raw, &p); err != nil {
		return nil, err
	}
	if p.Command == commandRefresh {
		return s.refresh(ctx)
	}
	run := map[string]func(context.Context, request) commandResult{
		commandExplain: s.explain, commandFix: s.fix, commandAllowlist: s.allowlist, commandTicket: s.createTicket, commandOpen: s.open,
	}[p.Command]
	if run == nil {
		return nil, invalidParams("the server has no command %s", oneLine(p.Command, 100))
	}
	args, err := readArguments(p.Command, p.Arguments)
	if err != nil {
		return nil, err
	}

	if !s.settings().trusted {
		return s.failed(statusUntrusted, "Trust this folder in your editor to use Nullify findings in it."), nil
	}
	key := p.Command + "\x00" + args.Type + "\x00" + args.ID
	if !s.claim(key) {
		return s.failed(statusBusy, "Nullify is already working on this."), nil
	}

	// The command continues when the client stops waiting, so that a change is never left half reported.
	done := make(chan commandResult, 1)
	s.background(func(ctx context.Context) {
		defer close(done)
		defer s.release(key)
		done <- s.runCommand(ctx, args, run)
	})
	select {
	case result, ok := <-done:
		if !ok {
			return nil, &rpcError{Code: codeInternalError, Message: "Nullify could not finish the command"}
		}
		return result, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *Server) claim(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.busy[key] {
		return false
	}
	s.busy[key] = true
	return true
}

func (s *Server) release(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.busy, key)
}

// readArguments checks the arguments of a command before anything runs.
func readArguments(name string, raw []json.RawMessage) (findingArguments, error) {
	var args findingArguments
	if len(raw) != 1 {
		return args, invalidParams("%s takes one object with type and id", name)
	}
	if err := decodeParams(raw[0], &args); err != nil {
		return args, err
	}
	if _, ok := findings.Types[args.Type]; !ok {
		return args, invalidParams("the finding type %q is not known", oneLine(args.Type, 60))
	}
	if !idPattern.MatchString(args.ID) {
		return args, invalidParams("the finding id is not valid")
	}
	if name != commandAllowlist {
		return args, nil
	}
	args.Reason = chat.SafeLine(args.Reason)
	if !slices.Contains(findings.AllowlistTypes, args.Kind) {
		return args, invalidParams("kind must be one of %s", strings.Join(findings.AllowlistTypes, ", "))
	}
	if args.Reason == "" || utf8.RuneCountInString(args.Reason) > maxReason {
		return args, invalidParams("reason must have 1 to %d characters", maxReason)
	}
	return args, nil
}

func (s *Server) runCommand(ctx context.Context, args findingArguments, run func(context.Context, request) commandResult) commandResult {
	r := request{args: args, kind: findings.Types[args.Type]}
	repos := s.openRepositories(ctx)
	for _, p := range repos {
		found, _ := s.findings.known(repositoryKey(p))
		at := slices.IndexFunc(found.items, func(f Finding) bool { return f.Type == args.Type && f.ID == args.ID })
		if at >= 0 {
			r.finding, r.place, r.known = found.items[at], p, true
			break
		}
	}
	if !r.known && len(repos) > 0 {
		r.place = repos[0]
	}

	var err error
	if r.session, err = s.connect(ctx, r.place.owner()); err != nil {
		if errors.Is(err, ErrNotSignedIn) {
			return s.failed(statusSignedOut, signInText)
		}
		return s.failed(statusError, "Nullify could not connect: "+errorText(err))
	}
	return run(ctx, r)
}

// failed shows why a command did not run, and returns the same as its result.
func (s *Server) failed(status, message string) commandResult {
	s.showMessage(messageWarning, message)
	return commandResult{Status: status, Message: message}
}

func (s *Server) succeeded(message string) commandResult {
	s.showMessage(messageInfo, message)
	return commandResult{Status: statusOK, Message: message}
}

func runVerb(ctx context.Context, r request, name string, timeout time.Duration, params findings.Params) (json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	verb := findings.Verbs[slices.IndexFunc(findings.Verbs, func(v findings.Verb) bool { return v.Name == name })]
	return verb.Run(ctx, r.session.Client, r.args.Type, r.args.ID, params)
}

// writeFailed reports a change that did not finish. Without an answer from Nullify the change can still have happened.
func (s *Server) writeFailed(what string, err error) commandResult {
	s.warn("command failed", err)
	var answer *apierror.APIError
	text := "Nullify could not " + what + ": " + errorText(err)
	if !errors.As(err, &answer) && !errors.Is(err, findings.ErrUnsupported) {
		text += ". Look at the finding in Nullify before you try again"
	}
	return s.failed(statusError, text)
}

func (s *Server) allowlist(ctx context.Context, r request) commandResult {
	as := cmp.Or(map[string]string{"UserFalsePositive": "false positive", "UserAssumeRisk": "accepted risk", "UserFixed": "fixed"}[r.args.Kind], "other")
	question := "Allowlist " + r.title() + " as " + as + "? Nullify then hides it for your whole organisation."
	if !s.support().dialogs && !s.ask(ctx, question, "Allowlist") {
		return s.notConfirmed()
	}
	if _, err := runVerb(ctx, r, "allowlist", writeTimeout, findings.Params{Reason: r.args.Reason, AllowlistType: r.args.Kind}); err != nil {
		return s.writeFailed("allowlist the finding", err)
	}
	s.mu.Lock()
	s.hidden[r.args.Type+"\x00"+r.args.ID] = true
	s.mu.Unlock()
	s.checkAll(ctx)

	return s.succeeded("Nullify: allowlisted " + r.title() + " as " + as + ".")
}

func (s *Server) createTicket(ctx context.Context, r request) commandResult {
	if r.kind.CreateTicket == nil {
		return s.failed(statusUnsupported, "Nullify cannot create a ticket for this type of finding.")
	}
	question := "Create a ticket for " + r.title() + "? Nullify creates it in the ticketing integration your organisation set up."
	if !s.support().dialogs && !s.ask(ctx, question, "Create ticket") {
		return s.notConfirmed()
	}
	if _, err := runVerb(ctx, r, "create-ticket", writeTimeout, findings.Params{}); err != nil {
		return s.writeFailed("create the ticket", err)
	}
	return s.succeeded("Nullify: created the ticket for " + r.title() + ".")
}

func (s *Server) notConfirmed() commandResult {
	return commandResult{Status: statusDeclined, Message: "Nothing was changed."}
}

// ask shows a question with one action and reports whether the user chose it. A client that cannot ask counts as no.
func (s *Server) ask(ctx context.Context, question, action string) bool {
	raw, err := s.call(ctx, "window/showMessageRequest", map[string]any{
		"type": messageInfo, "message": question, "actions": []map[string]string{{"title": action}},
	})
	if err != nil {
		s.warn("question not answered", err)
		s.showMessage(messageWarning, "Your editor could not ask you to confirm, so Nullify changed nothing. Use the nullify command in a terminal.")
		return false
	}
	var answer *struct {
		Title string `json:"title"`
	}
	return json.Unmarshal(raw, &answer) == nil && answer != nil && answer.Title == action
}

func (s *Server) open(ctx context.Context, r request) commandResult {
	link := r.url()
	if link == "" {
		return s.failed(statusError, "Nullify has no dashboard address for this finding.")
	}
	result := commandResult{Status: statusOK, URL: link}
	support := s.support()
	if support.dialogs {
		return result
	}
	if support.showDocument {
		raw, err := s.call(ctx, "window/showDocument", map[string]any{"uri": link, "external": true})
		var answer struct {
			Success bool `json:"success"`
		}
		result.Opened = err == nil && json.Unmarshal(raw, &answer) == nil && answer.Success
	}
	if !result.Opened {
		result.Message = "Open the finding in Nullify: " + link
		s.showMessage(messageInfo, result.Message)
	}
	return result
}

func (s *Server) explain(ctx context.Context, r request) commandResult {
	if r.kind.Triage == nil {
		return s.failed(statusUnsupported, "Nullify has no report for this type of finding.")
	}
	data, err := runVerb(ctx, r, "triage", readTimeout, findings.Params{})
	var answer *apierror.APIError
	if err != nil && (!errors.As(err, &answer) || !answer.IsNotFound()) {
		s.warn("report not loaded", err)
		return s.failed(statusError, "Nullify could not load the report: "+errorText(err))
	}

	report := buildReport(r.finding, data)
	result := commandResult{Status: statusOK, Title: report.title, Markdown: report.markdown(r.url()), URL: r.url()}
	if !s.support().dialogs {
		result.Message = report.short(r.url())
		s.showMessage(messageInfo, result.Message)
	}
	return result
}

type findingsResult struct {
	Repository string    `json:"repository"`
	Findings   []Finding `json:"findings"`
	Status     string    `json:"status"`
	Message    string    `json:"message"`
	Total      int       `json:"total"`
	Truncated  bool      `json:"truncated"`
}

// refresh forgets what the server knows and loads it again.
func (s *Server) refresh(ctx context.Context) (any, error) {
	s.places.expire()
	s.sessions.expire()
	s.findings.expire()
	s.verdicts.clear()
	s.mu.Lock()
	clear(s.hidden)
	clear(s.said)
	s.mu.Unlock()

	result, err := s.listFindings(ctx, nil)
	s.background(func(ctx context.Context) { s.checkAll(ctx) })
	return result, err
}

// listFindings answers nullify/findings. The optional uri selects the repository of a file or folder.
func (s *Server) listFindings(ctx context.Context, raw json.RawMessage) (any, error) {
	var p struct {
		URI string `json:"uri"`
	}
	if len(raw) > 0 {
		if err := decodeParams(raw, &p); err != nil {
			return nil, err
		}
	}
	out := findingsResult{Findings: []Finding{}, Status: statusOK}
	if !s.settings().trusted {
		out.Status, out.Message = statusUntrusted, "Trust this folder in your editor to see the findings of Nullify."
		return out, nil
	}

	at, err := s.repositoryOf(ctx, p.URI)
	if err != nil {
		return nil, err
	}
	if at.repository == "" {
		out.Status, out.Message = statusNoRepository, "This folder has no git repository with a remote that Nullify knows."
		return out, nil
	}
	out.Repository = at.repository
	found, err := s.loadFindings(ctx, at)
	switch {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case errors.Is(err, ErrNotSignedIn):
		out.Status, out.Message = statusSignedOut, signInText
		return out, nil
	case err != nil:
		out.Status, out.Message = statusError, fmt.Sprintf("Nullify could not load the findings: %s", errorText(err))
		return out, nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	out.Total, out.Truncated = found.total, found.truncated
	for _, f := range found.items {
		if !s.hidden[f.key()] {
			out.Findings = append(out.Findings, f)
		}
	}
	return out, nil
}

func (s *Server) repositoryOf(ctx context.Context, uri string) (place, error) {
	if uri != "" {
		file := pathOfURI(uri, s.windows)
		if file == "" {
			return place{}, invalidParams("uri is not a file URI")
		}
		s.mu.Lock()
		folder := slices.Contains(s.folders, file)
		s.mu.Unlock()
		if folder {
			p, _ := s.locate(ctx, file)
			return p, ctx.Err()
		}
		return s.locateFile(ctx, file).place, ctx.Err()
	}
	if repos := s.openRepositories(ctx); len(repos) > 0 {
		return repos[0], nil
	}
	return place{}, ctx.Err()
}
