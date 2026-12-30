package lsp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/findings"
	"github.com/nullify-platform/cli/internal/logger"
	"github.com/nullify-platform/cli/internal/scanfile"
)

const (
	debounce        = 400 * time.Millisecond
	maxScanBytes    = 2_000_000
	findingsTimeout = 90 * time.Second
	connectTimeout  = time.Minute
	headTTL         = time.Minute
	// maxCommits bounds the commits that the findings of one file are read at. Later ones use the last commit.
	maxCommits = 10

	signInText = "You are not signed in to Nullify. Run 'nullify auth login' in a terminal, then run the Refresh command of Nullify. Until then Nullify checks only for secrets in your open files."
)

// document is an open document. The mutex of the server guards it.
type document struct {
	uri string
	// path is the local path, or "" for a document that is not a file.
	path    string
	version int
	text    string
	// opened is the text when the editor opened the document. It is what lines are compared with outside git.
	opened string
	bases  map[string]base

	timer  *time.Timer
	cancel context.CancelFunc

	diagnostics []Diagnostic
	shown       map[string]Finding
	published   []byte
}

// base is a committed version of a document.
type base struct {
	text  string
	found bool
	until time.Time
}

func (d *document) halt() {
	if d.timer != nil {
		d.timer.Stop()
	}
	if d.cancel != nil {
		d.cancel()
	}
}

// snapshot is one version of a document, which a check works on.
type snapshot struct {
	doc     *document
	path    string
	version int
	text    string
	opened  string
}

// target says where a document is in its repository. rel is "" for a document outside a repository.
type target struct {
	place place
	rel   string
}

type repositoryFindings struct {
	items     []Finding
	total     int
	truncated bool
}

func (s *Server) documentEvent(ctx context.Context, method string, p documentParams) {
	id := p.TextDocument
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.docs[id.URI]

	switch method {
	case "textDocument/didOpen":
		if d != nil {
			d.halt()
		}
		text := normalizeText(id.Text)
		d = &document{uri: id.URI, path: pathOfURI(id.URI, s.windows), version: id.Version, text: text, opened: text, bases: map[string]base{}}
		s.docs[id.URI] = d
		s.schedule(ctx, d, 0)
	case "textDocument/didChange":
		if d == nil || len(p.ContentChanges) == 0 {
			return
		}
		change := p.ContentChanges[len(p.ContentChanges)-1]
		if change.Range != nil {
			s.log.Warn("the editor sent a partial change, but the server asked for whole documents")
			return
		}
		d.version, d.text = id.Version, normalizeText(change.Text)
		s.schedule(ctx, d, debounce)
	case "textDocument/didSave":
		if d != nil {
			delete(d.bases, "HEAD")
			s.schedule(ctx, d, 0)
		}
	case "textDocument/didClose":
		if d != nil {
			d.halt()
			delete(s.docs, id.URI)
			s.notify("textDocument/publishDiagnostics", map[string]any{"uri": id.URI, "diagnostics": []Diagnostic{}})
		}
	}
}

// schedule checks the document after a delay, in place of the check that waits or runs. The caller holds the mutex.
func (s *Server) schedule(ctx context.Context, d *document, delay time.Duration) {
	d.halt()
	checkCtx, cancel := context.WithCancel(ctx)
	d.cancel = cancel
	snap := snapshot{doc: d, path: d.path, version: d.version, text: d.text, opened: d.opened}
	d.timer = time.AfterFunc(delay, func() {
		s.spawn(func() { s.check(checkCtx, snap) })
	})
}

func (s *Server) checkAll(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.docs {
		s.schedule(ctx, d, 0)
	}
}

func (s *Server) settings() options {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.options
}

// check publishes what the machine knows about the document at once, and publishes again when the answers of Nullify
// arrive.
func (s *Server) check(ctx context.Context, snap snapshot) {
	select {
	case s.scans <- struct{}{}:
	case <-ctx.Done():
		return
	}
	secrets := s.secretDiagnostics(snap)
	<-s.scans

	o := s.settings()
	at, trusted := target{}, o.trusted && snap.path != ""
	if trusted {
		at = s.locateFile(ctx, snap.path)
	}
	lines := splitLines(snap.text)
	var deps []dependency
	if trusted && o.packages && at.rel != "" {
		head, found := s.base(ctx, snap, at, "HEAD")
		deps = changedDependencies(at.rel, snap.text, pointerIf(head, found))
	}
	publish := func() {
		shown, results := s.findingDiagnostics(ctx, snap, at, lines)
		results = append(results, s.packageDiagnostics(at, lines, deps)...)
		s.publish(ctx, snap, append(slices.Clone(secrets), results...), shown)
	}
	publish()

	fresh := false
	if o.findings && at.rel != "" && at.place.repository != "" {
		_, err := s.loadFindings(ctx, at.place)
		fresh = err == nil
	}
	if len(deps) > 0 {
		fresh = s.loadVerdicts(ctx, at.place.owner(), deps) || fresh
	}
	if fresh {
		publish()
	}
}

func pointerIf(text string, ok bool) *string {
	if !ok {
		return nil
	}
	return &text
}

// publish sends the results of a check, unless the document changed or closed since the check started.
func (s *Server) publish(ctx context.Context, snap snapshot, results []Diagnostic, shown map[string]Finding) {
	if results == nil {
		results = []Diagnostic{}
	}
	body, err := json.Marshal(results)
	if err != nil {
		s.log.Error("results not published", logger.Err(err))
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	d := snap.doc
	if ctx.Err() != nil || s.docs[d.uri] != d || d.version != snap.version {
		return
	}
	body = append(strconv.AppendInt(nil, int64(snap.version), 10), body...)
	known := len(d.diagnostics) == 0 && len(results) == 0 && d.published != nil
	d.diagnostics, d.shown = results, shown
	if known || bytes.Equal(d.published, body) {
		return
	}
	d.published = body
	s.notify("textDocument/publishDiagnostics", map[string]any{"uri": d.uri, "version": snap.version, "diagnostics": results})
}

func (s *Server) secretDiagnostics(snap snapshot) []Diagnostic {
	if !s.settings().secrets || len(snap.text) > maxScanBytes {
		return nil
	}
	var out []Diagnostic
	for _, hit := range scanfile.ScanContent([]byte(snap.text), path.Base(snap.path), "") {
		out = append(out, Diagnostic{
			Range: Range{
				Start: Position{Line: hit.StartLine - 1, Character: hit.StartColumn - 1},
				End:   Position{Line: hit.EndLine - 1, Character: hit.EndColumn},
			},
			Severity: severityLevel(hit.Severity),
			Source:   source,
			Message:  oneLine(hit.Message, 300) + " (" + hit.CWE + ")",
			Data:     diagnosticData{Kind: "secret"},
		})
	}
	return out
}

// findingDiagnostics places the findings of the file on the lines where their code is now. A finding whose line was
// changed or removed is not shown.
func (s *Server) findingDiagnostics(ctx context.Context, snap snapshot, at target, lines []string) (map[string]Finding, []Diagnostic) {
	if at.rel == "" || at.place.repository == "" || !s.settings().findings {
		return nil, nil
	}
	known, _ := s.findings.known(repositoryKey(at.place))
	s.mu.Lock()
	hidden := s.hidden
	here := slices.DeleteFunc(slices.Clone(known.items), func(f Finding) bool { return hidden[f.key()] || !s.samePath(f.Path, at.rel) })
	s.mu.Unlock()

	moved := map[string][]int{}
	shown := map[string]Finding{}
	var out []Diagnostic
	for _, f := range here {
		if f.StartLine > 0 && moved[f.commit] == nil {
			moved[f.commit] = alignLines(splitLines(s.scanned(ctx, snap, at, f.commit, len(moved))), lines)
		}
		start, end := f.locate(at.rel, lines, moved[f.commit])
		if start < 0 {
			continue
		}
		d := Diagnostic{
			Range: lineRange(lines, start, end), Severity: f.level(), Code: codePrefix + f.ID, Source: source,
			Message: f.message(), Data: diagnosticData{Kind: "finding", Type: f.Type, ID: f.ID},
		}
		if f.URL != "" {
			d.Link = &diagnosticLink{Href: f.URL}
		}
		out = append(out, d)
		shown[f.key()] = f
	}
	return shown, out
}

func (s *Server) samePath(a, b string) bool {
	return a == b || (s.windows && strings.EqualFold(a, b))
}

func (f Finding) key() string { return f.Type + "\x00" + f.ID }

// locate returns the first and last line of the finding, from 0, or -1 when the document no longer has it. moved maps
// each line of the scanned file to its line now.
func (f Finding) locate(rel string, lines []string, moved []int) (start, end int) {
	if f.StartLine == 0 {
		if f.packageName == "" || len(changedDependencies(rel, strings.Join(lines, "\n"), nil)) == 0 {
			return 0, 0
		}
		line := dependencyLine(lines, f.packageName, "")
		return line, line
	}
	if f.StartLine > len(moved) || moved[f.StartLine-1] < 0 {
		return -1, -1
	}
	start = moved[f.StartLine-1]
	end = start
	for _, line := range moved[f.StartLine-1 : min(f.EndLine, len(moved))] {
		end = max(end, line)
	}
	return start, end
}

// scanned returns the text that the lines of a finding count in: the file at the commit of the scan, at the last commit
// when this clone does not have that one, or as the editor opened it.
func (s *Server) scanned(ctx context.Context, snap snapshot, at target, commit string, read int) string {
	if commit != "" && read < maxCommits {
		if text, ok := s.base(ctx, snap, at, commit); ok {
			return text
		}
	}
	if text, ok := s.base(ctx, snap, at, "HEAD"); ok {
		return text
	}
	return snap.opened
}

// base returns the document as it is at the commit rev. ok is false when the commit does not have it, or when git gave no
// answer, which the next check asks for again.
func (s *Server) base(ctx context.Context, snap snapshot, at target, rev string) (text string, ok bool) {
	s.mu.Lock()
	b, known := snap.doc.bases[rev]
	s.mu.Unlock()
	if known && (rev != "HEAD" || time.Now().Before(b.until)) {
		return b.text, b.found
	}

	text, err := s.git.blob(ctx, at.place, rev, at.rel)
	if ctx.Err() != nil || !answered(err) {
		return "", false
	}
	b = base{text: normalizeText(text), found: err == nil, until: time.Now().Add(headTTL)}
	s.mu.Lock()
	snap.doc.bases[rev] = b
	s.mu.Unlock()
	return b.text, b.found
}

func (s *Server) packageDiagnostics(at target, lines []string, deps []dependency) []Diagnostic {
	var out []Diagnostic
	for _, d := range deps {
		v, ok := s.verdicts.get(at.place.owner(), d)
		if !ok || v.level == 0 {
			continue
		}
		out = append(out, Diagnostic{
			Range: lineRange(lines, d.line, d.line), Severity: v.level, Source: source, Message: v.message, Data: diagnosticData{Kind: "package"},
		})
	}
	return out
}

// loadVerdicts asks about the dependencies that have no verdict. It reports whether it learned something.
func (s *Server) loadVerdicts(ctx context.Context, owner string, deps []dependency) bool {
	missing := s.verdicts.missing(owner, deps)
	if len(missing) == 0 {
		return false
	}
	session, err := s.connect(ctx, owner)
	if err != nil {
		return false
	}

	keys := make([]string, len(missing))
	for i, d := range missing {
		keys[i] = d.key()
	}
	_, err = s.lookUps.get(ctx, owner+"\n"+strings.Join(keys, "\n"), func(ctx context.Context) ([]verdict, error) {
		found, err := checkPackages(ctx, session, missing)
		if err != nil {
			s.warn("packages not checked", err)
		}
		for i, v := range found {
			s.verdicts.put(owner, missing[i], v)
		}
		return found, nil
	})
	return err == nil
}

// connect returns the session for the repositories of owner. It tells the user once when there is none.
func (s *Server) connect(ctx context.Context, owner string) (Session, error) {
	session, err := s.sessions.get(ctx, strings.ToLower(owner), func(ctx context.Context) (Session, error) {
		ctx, cancel := context.WithTimeout(ctx, connectTimeout)
		defer cancel()
		return s.cfg.Connect(ctx, owner)
	})
	switch {
	case err == nil || ctx.Err() != nil:
	case errors.Is(err, ErrNotSignedIn):
		s.showOnce(messageInfo, signInText)
	default:
		s.warn("sign-in failed", err)
		s.showOnce(messageWarning, "Nullify could not connect: "+errorText(err)+". Secrets in your open files are still checked.")
	}
	return session, err
}

func repositoryKey(p place) string { return strings.ToLower(p.repository) }

func (s *Server) loadFindings(ctx context.Context, p place) (repositoryFindings, error) {
	return s.findings.get(ctx, repositoryKey(p), func(ctx context.Context) (repositoryFindings, error) {
		session, err := s.connect(ctx, p.owner())
		if err != nil {
			return repositoryFindings{}, err
		}
		ctx, cancel := context.WithTimeout(ctx, findingsTimeout)
		defer cancel()
		found, err := findings.Search(ctx, session.Client, findings.SearchOptions{Repository: p.repository, Status: "open", Limit: s.settings().limit})
		if err != nil {
			s.warn("findings not loaded", err)
			s.showOnce(messageWarning, "Nullify could not load the findings of this repository: "+errorText(err))
			return repositoryFindings{}, err
		}

		out := repositoryFindings{total: found.Total, truncated: found.Truncated}
		for _, row := range found.Findings {
			if f, ok := readFinding(row); ok {
				f.URL = findingURL(session, f.ID)
				out.items = append(out.items, f)
			}
		}
		slices.SortFunc(out.items, compareFindings)
		return out, nil
	})
}

// locateFile returns the place of a file in a repository of the workspace. It reads nothing outside the folders that
// the editor opened.
func (s *Server) locateFile(ctx context.Context, file string) target {
	s.mu.Lock()
	inside := slices.ContainsFunc(s.folders, func(dir string) bool { return within(dir, file, s.windows) })
	s.mu.Unlock()
	if !inside {
		return target{}
	}
	p, err := s.locate(ctx, path.Dir(file))
	if err != nil {
		return target{}
	}
	return target{place: p, rel: p.relative(file)}
}

// locate returns the place of a folder in its repository, and remembers the repository.
func (s *Server) locate(ctx context.Context, dir string) (place, error) {
	p, err := s.places.get(ctx, dir, func(ctx context.Context) (place, error) { return s.git.locate(ctx, dir) })
	if err != nil {
		return place{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if p.repository != "" && !slices.ContainsFunc(s.repos, func(known place) bool { return repositoryKey(known) == repositoryKey(p) }) {
		s.repos = append(s.repos, p)
	}
	return p, nil
}

func (s *Server) changeFolders(added, removed []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, uri := range removed {
		dir := pathOfURI(uri, s.windows)
		s.folders = slices.DeleteFunc(s.folders, func(known string) bool { return known == dir })
	}
	if len(removed) > 0 {
		s.repos = nil
	}
	for _, uri := range added {
		if dir := pathOfURI(uri, s.windows); dir != "" && !slices.Contains(s.folders, dir) {
			s.folders = append(s.folders, dir)
		}
	}
}

// openRepositories returns the repositories of the open folders and documents.
func (s *Server) openRepositories(ctx context.Context) []place {
	s.mu.Lock()
	folders := slices.Clone(s.folders)
	s.mu.Unlock()
	for _, dir := range folders {
		_, _ = s.locate(ctx, dir)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.repos)
}

// warmUp loads the findings of the open folders before the first document needs them.
func (s *Server) warmUp(ctx context.Context) {
	if o := s.settings(); !o.trusted || !o.findings {
		return
	}
	s.spawn(func() {
		for _, p := range s.openRepositories(ctx) {
			_, _ = s.loadFindings(ctx, p)
		}
	})
}
