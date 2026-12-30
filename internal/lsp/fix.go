package lsp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/apierror"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/findings"
)

const (
	maxFixFiles    = 20
	maxFixLines    = 20_000
	maxFixBytes    = 4 << 20
	maxExplanation = 4000
	maxPathLength  = 1024

	fileDeleted = 0
	fileNew     = 2

	lineAdded     = 0
	lineRemoved   = 1
	lineUnchanged = 2

	noFile = "/dev/null"
)

type fixDiff struct {
	Diffs            []models.ModelsDiffFile `json:"diffs"`
	PullRequestTitle string                  `json:"pullRequestTitle"`
	Explanation      string                  `json:"explanation"`
	Commit           string                  `json:"commit"`
}

// fix proposes the finished fix of a finding, or starts one.
func (s *Server) fix(ctx context.Context, r request) commandResult {
	if r.kind.AutofixFix == nil {
		return s.failed(statusUnsupported, "Nullify has no automatic fix for this type of finding.")
	}

	var data json.RawMessage
	if r.kind.AutofixDiff != nil {
		var err error
		data, err = runVerb(ctx, r, "fix-diff", readTimeout, findings.Params{})
		var answer *apierror.APIError
		if err != nil && (!errors.As(err, &answer) || !answer.IsNotFound()) {
			return s.failed(statusError, "Nullify could not read the fix: "+errorText(err))
		}
	}
	diff, err := readFix(data)
	if err != nil {
		return s.failed(statusError, "Nullify could not read the fix: "+errorText(err))
	}
	if len(diff.Diffs) > 0 {
		return s.propose(ctx, r, diff, "")
	}

	const question = "Nullify has no finished fix for this finding. Start a fix now? The fix runs on Nullify and can take several minutes. " +
		"Depending on your organisation settings, it can open a pull request."
	if !r.args.Start {
		if s.support().dialogs {
			return commandResult{Status: statusNeedsStart, Message: question, URL: r.url()}
		}
		if !s.ask(ctx, question, "Start fix") {
			return s.notConfirmed()
		}
	}
	return s.startFix(ctx, r)
}

func (s *Server) startFix(ctx context.Context, r request) commandResult {
	if r.kind.AutofixDiff == nil {
		start, err := findings.StartFix(ctx, r.session.Client, r.args.Type, r.args.ID)
		if err != nil {
			return s.writeFailed("start the fix", err)
		}
		result := s.succeeded("Nullify started a fix for " + r.title() + ". It arrives as a pull request.")
		result.Status, result.RunID, result.URL = statusStarted, start.RunID, r.url()
		return result
	}

	s.showMessage(messageInfo, "Nullify is working on a fix for "+r.title()+". This can take several minutes.")
	run, err := findings.Fix(ctx, r.session.Client, r.args.Type, r.args.ID, findings.FixOptions{Timeout: findings.DefaultFixTimeout})
	if err = errors.Join(err, run.Failure); err != nil {
		result := s.writeFailed("finish the fix", err)
		result.RunID, result.URL = run.RunID, r.url()
		return result
	}
	diff, err := readFix(run.Diff)
	if err != nil || len(diff.Diffs) == 0 {
		result := s.failed(statusError, "Nullify finished, but it has no change to show for "+r.title()+".")
		result.RunID, result.URL = run.RunID, r.url()
		return result
	}
	return s.propose(ctx, r, diff, run.RunID)
}

func readFix(data json.RawMessage) (fixDiff, error) {
	var diff fixDiff
	if len(data) == 0 {
		return diff, nil
	}
	if err := json.Unmarshal(data, &diff); err != nil {
		return diff, fmt.Errorf("%w: the answer is not readable", errFix)
	}
	return diff, nil
}

// propose turns the fix into an edit of the files on this machine. A client with dialogs shows and applies it. For
// another client the server asks the user and then sends the edit.
func (s *Server) propose(ctx context.Context, r request, diff fixDiff, runID string) commandResult {
	result := commandResult{
		Title:       oneLine(diff.PullRequestTitle, maxTitle),
		Explanation: truncate(strings.TrimSpace(chat.SafeText(diff.Explanation)), maxExplanation),
		URL:         r.url(), RunID: runID,
	}
	problem := func(why string) commandResult {
		text := "Nullify has a fix for " + r.title() + ", but " + why + "."
		s.showMessage(messageWarning, strings.TrimSpace(text+" "+result.URL))
		result.Status, result.Message = statusError, text
		return result
	}
	if !r.known {
		return problem("the finding is not in a repository that is open here")
	}
	edit, files, err := s.fixEdit(ctx, r.place, diff)
	if err != nil {
		s.warn("fix not applied", err)
		return problem(strings.TrimPrefix(errorText(err), errFix.Error()+": "))
	}

	result.Files, result.Edit = files, edit
	support := s.support()
	if support.dialogs {
		result.Status, result.Message = statusReady, "Nullify has a fix for "+r.title()+"."
		if runID != "" {
			// The client can have stopped the wait for a run that took minutes.
			s.showMessage(messageInfo, result.Message)
		}
		return result
	}
	if !support.applyEdit {
		result.Edit = nil
		return problem("your editor cannot apply it")
	}
	if !s.ask(ctx, "Apply the fix for "+r.title()+" to "+oneLine(strings.Join(files, ", "), 300)+"?", "Apply fix") {
		result.Status, result.Message, result.Edit = statusDeclined, "Nothing was changed.", nil
		return result
	}
	raw, err := s.call(ctx, "workspace/applyEdit", map[string]any{"label": "Nullify fix", "edit": edit})
	var answer struct {
		Applied bool `json:"applied"`
	}
	result.Edit = nil
	if err != nil || json.Unmarshal(raw, &answer) != nil || !answer.Applied {
		return problem("your editor did not apply it")
	}
	result.Status, result.Message = statusApplied, "Nullify applied the fix for "+r.title()+". Review the change before you commit it."
	s.showMessage(messageInfo, result.Message)
	return result
}

// localFile is a file that a fix changes, as the editor has it.
type localFile struct {
	uri     string
	version *int
	text    string
}

// fixEdit returns a WorkspaceEdit and the files that it changes. It refuses the whole fix when one part does not match
// the files here.
func (s *Server) fixEdit(ctx context.Context, at place, diff fixDiff) (map[string]any, []string, error) {
	if len(diff.Diffs) > maxFixFiles {
		return nil, nil, fmt.Errorf("%w: it changes too many files", errFix)
	}
	root, err := os.OpenRoot(filepath.FromSlash(at.root))
	if err != nil {
		return nil, nil, fmt.Errorf("%w: the repository folder is not readable", errFix)
	}
	defer func() { _ = root.Close() }()

	support := s.support()
	var files []string
	var changes []any
	byURI := map[string][]textEdit{}
	total := 0
	for _, change := range diff.Diffs {
		created := change.Mode == fileNew || change.OrigName == "" || change.OrigName == noFile
		deleted := change.Mode == fileDeleted || change.NewName == "" || change.NewName == noFile
		if deleted || (!created && change.OrigName != change.NewName) {
			return nil, nil, fmt.Errorf("%w: it deletes or renames a file", errFix)
		}
		rel := change.NewName
		if err := checkFixPath(rel); err != nil {
			return nil, nil, err
		}
		if slices.Contains(files, rel) {
			return nil, nil, fmt.Errorf("%w: it changes a file two times", errFix)
		}
		for _, hunk := range change.Hunks {
			total += len(hunk.WholeRange.Lines)
		}
		if total > maxFixLines {
			return nil, nil, fmt.Errorf("%w: it is too large", errFix)
		}

		file, err := s.readLocal(root, at, rel, created)
		if err != nil {
			return nil, nil, err
		}
		if created && !support.createFile {
			return nil, nil, fmt.Errorf("%w: it adds a file, which your editor cannot do for Nullify", errFix)
		}
		var moved []int
		unchanged := false
		if committed, ok := s.committed(ctx, at, diff.Commit, rel); ok && !created {
			was, now := splitLines(committed), splitLines(file.text)
			moved, unchanged = alignLines(was, now), slices.Equal(was, now)
		}
		edits, checked, err := hunkEdits(file.text, change.Hunks, moved)
		if err != nil {
			return nil, nil, err
		}
		// A fix that only adds lines has no line to compare, so the file must be the one that it was made for.
		if !checked && !created && !unchanged {
			return nil, nil, fmt.Errorf("%w: your copy of %s is not the version that the fix was made for", errFix, rel)
		}

		files = append(files, rel)
		byURI[file.uri] = edits
		if created {
			changes = append(changes, map[string]any{"kind": "create", "uri": file.uri})
		}
		changes = append(changes, map[string]any{"textDocument": map[string]any{"uri": file.uri, "version": file.version}, "edits": edits})
	}
	if support.documentChanges {
		return map[string]any{"documentChanges": changes}, files, nil
	}
	return map[string]any{"changes": byURI}, files, nil
}

var gitFolder = regexp.MustCompile(`(?i)^(\.git|git~\d+)[. ]*$`)

// checkFixPath refuses a path that is not a plain path in the repository, or that names git internals.
func checkFixPath(p string) error {
	switch {
	case p == "" || len(p) > maxPathLength || path.Clean(p) != p || !filepath.IsLocal(filepath.FromSlash(p)) || strings.ContainsAny(p, `:\`) || chat.SafeLine(p) != p:
		return fmt.Errorf("%w: it names a file outside the repository", errFix)
	case slices.ContainsFunc(strings.Split(p, "/"), gitFolder.MatchString):
		return fmt.Errorf("%w: it changes git internals", errFix)
	}
	return nil
}

// readLocal returns a file as the editor has it, or from the disk. root keeps a link from leading out of the repository.
func (s *Server) readLocal(root *os.Root, at place, rel string, created bool) (localFile, error) {
	name := filepath.FromSlash(rel)
	file := localFile{uri: uriOfPath(strings.TrimSuffix(at.root, "/") + "/" + rel)}
	info, err := root.Stat(name)
	if created {
		if _, linkErr := root.Lstat(name); err == nil || !errors.Is(linkErr, fs.ErrNotExist) {
			return file, fmt.Errorf("%w: it adds %s, which exists here", errFix, rel)
		}
		return file, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxFixBytes {
		return file, fmt.Errorf("%w: %s cannot be read here", errFix, rel)
	}

	want := pathOfURI(file.uri, s.windows)
	s.mu.Lock()
	for _, d := range s.docs {
		if d.path != "" && s.samePath(d.path, want) {
			file.uri, file.version, file.text = d.uri, new(d.version), d.text
		}
	}
	s.mu.Unlock()
	if file.version != nil {
		return file, nil
	}
	data, err := root.ReadFile(name)
	if err != nil {
		return file, fmt.Errorf("%w: %s cannot be read here", errFix, rel)
	}
	file.text = normalizeText(string(data))
	return file, nil
}

// committed returns a file at the commit of the fix, or at the last commit when the fix names none that is here.
func (s *Server) committed(ctx context.Context, at place, commit, rel string) (string, bool) {
	if commitPattern.MatchString(commit) {
		if text, err := s.git.blob(ctx, at, commit, rel); err == nil {
			return normalizeText(text), true
		}
	}
	text, err := s.git.blob(ctx, at, "HEAD", rel)
	return normalizeText(text), err == nil
}

var hunkHeader = regexp.MustCompile(`^@@ -(\d+)(?:,(\d+))? \+\d+(?:,\d+)? @@`)

// hunkEdits turns the hunks of a file into edits of text. moved maps each line of the file that the fix was made for to
// its line in text, and nil means that they are the same. Each line that a hunk keeps or removes must be the same in
// text. checked is false when a hunk has no such line.
func hunkEdits(text string, hunks []models.ModelsDiffHunk, moved []int) (edits []textEdit, checked bool, err error) {
	lines := splitLines(text)
	eol, endsWithEOL := "\n", strings.HasSuffix(text, "\n") || text == ""
	if strings.Contains(text, "\r\n") {
		eol = "\r\n"
	}
	if endsWithEOL {
		lines = lines[:len(lines)-1]
	}

	mismatch := fmt.Errorf("%w: it does not match your copy of the file. Pull the latest changes and try again", errFix)
	edits, checked = []textEdit{}, true
	cursor, delta := 0, 0
	for _, hunk := range hunks {
		start, ok := hunkStart(hunk, delta)
		if ok && start < len(moved) {
			start = moved[start]
		}
		if !ok || start < cursor || start > len(lines) {
			return nil, false, mismatch
		}
		at, from, compared := start, start, 0
		var added []string
		flush := func() {
			if at > from || len(added) > 0 {
				edits = append(edits, replaceLines(lines, from, at, added, eol, endsWithEOL))
			}
			added = nil
		}
		for _, l := range hunk.WholeRange.Lines {
			content := strings.TrimSuffix(l.Content, "\r")
			if strings.ContainsFunc(content, func(r rune) bool { return r == '\n' || (l.Mode == lineAdded && chat.IsUnsafeRune(r)) }) {
				return nil, false, fmt.Errorf("%w: it has hidden characters. Review it in Nullify", errFix)
			}
			if l.Mode == lineAdded {
				added = append(added, content)
				delta++
				continue
			}
			if (l.Mode != lineRemoved && l.Mode != lineUnchanged) || at >= len(lines) || lines[at] != content {
				return nil, false, mismatch
			}
			compared++
			if l.Mode == lineUnchanged {
				flush()
				at++
				from = at
				continue
			}
			at++
			delta--
		}
		flush()
		checked = checked && compared > 0
		cursor = at
	}
	if len(edits) == 0 {
		return nil, false, fmt.Errorf("%w: it changes nothing", errFix)
	}
	return edits, checked, nil
}

// hunkStart returns the line, from 0, where the hunk starts in the old file. It comes from the header, or from the
// numbers of the lines: the old number for a removed line and the new number for an added one. delta is the number of
// lines that the earlier hunks add.
func hunkStart(hunk models.ModelsDiffHunk, delta int) (int, bool) {
	if m := hunkHeader.FindStringSubmatch(hunk.Header); m != nil {
		start, err := strconv.Atoi(m[1])
		if m[2] != "0" {
			start--
		}
		return max(start, 0), err == nil
	}
	old, added := 0, 0
	first := -1
	for _, l := range hunk.WholeRange.Lines {
		switch l.Mode {
		case lineRemoved:
			return l.Number - old - 1, l.Number > old
		case lineAdded:
			if first < 0 {
				first = l.Number - added - old - delta - 1
			}
			added++
		case lineUnchanged:
			old++
		}
	}
	return first, first >= 0
}

// replaceLines returns the edit that puts added in the place of the lines from to to, which is not included.
func replaceLines(lines []string, from, to int, added []string, eol string, endsWithEOL bool) textEdit {
	if to < len(lines) || endsWithEOL {
		text := ""
		if len(added) > 0 {
			text = strings.Join(added, eol) + eol
		}
		return textEdit{Range: Range{Start: Position{Line: from}, End: Position{Line: to}}, NewText: text}
	}

	// The last line has no line end, so the edit takes the line end before it when needed.
	end := Position{Line: len(lines) - 1, Character: utf16Len(lines[len(lines)-1])}
	text, start := strings.Join(added, eol), Position{Line: from}
	if from > 0 && (from == len(lines) || len(added) == 0) {
		start = Position{Line: from - 1, Character: utf16Len(lines[from-1])}
		if len(added) > 0 {
			text = eol + text
		}
	}
	return textEdit{Range: Range{Start: start, End: end}, NewText: text}
}
