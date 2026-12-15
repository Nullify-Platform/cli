package localtools

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/nullify-platform/cli/internal/permissions"
)

type writeTool struct {
	in        writeInput
	requested string
	resolved  string
}

func (t *writeTool) request(x *executorImpl, raw json.RawMessage) (permissions.Request, error) {
	if err := decodeInput(raw, []string{"file_path", "content"}, &t.in); err != nil {
		return permissions.Request{}, err
	}
	if err := checkPath("file_path", t.in.FilePath, true); err != nil {
		return permissions.Request{}, err
	}
	if err := checkSize("content", t.in.Content, maxWriteContent); err != nil {
		return permissions.Request{}, fmt.Errorf("%w; write the first part, then add the rest with append set to true", err)
	}
	var err error
	if t.requested, t.resolved, err = x.resolve(t.in.FilePath); err != nil {
		return permissions.Request{}, err
	}
	return permissions.Request{Tool: permissions.ToolEdit,
		Paths: []permissions.Access{{Requested: t.requested, Resolved: t.resolved, Write: true}}}, nil
}

func (t *writeTool) prepare(_ context.Context, x *executorImpl, _ permissions.Decision) (preparedCall, error) {
	display := x.displayPath(t.requested)
	info, exists, err := statTarget(t.requested)
	if err != nil {
		return preparedCall{}, err
	}

	// A new file.
	if !exists {
		if t.in.Append {
			return preparedCall{}, fmt.Errorf("%w; append needs a file that was read or written in this turn", ErrNotFound)
		}
		data := []byte(t.in.Content)
		return preparedCall{
			change: &fileChange{path: t.resolved, after: data},
			preview: Preview{Kind: PreviewWrite, Title: "Create file", Subject: x.changeSubject(t.requested, t.resolved),
				Body: displaySafe(t.in.Content, true), Label: "Create(" + display + ")"},
			run: func(context.Context, func(string)) Result {
				if _, err := os.Lstat(t.requested); err == nil {
					return errorResult(fmt.Errorf("local_write: %w", ErrFileChanged))
				}
				return x.commitWrite(t.resolved, data, nil, nil,
					"Created "+display+" ("+plural(countLines(t.in.Content), "line", "lines")+")")
			},
		}, nil
	}

	// An existing file: replace or append.
	current, _ := fileHash(t.resolved)
	if err := x.ledger.check(t.resolved, current, true); err != nil {
		return preparedCall{}, err
	}
	tf, err := loadText(t.resolved, info)
	if err != nil {
		return preparedCall{}, err
	}
	if tf.hash != current {
		return preparedCall{}, ErrFileChanged
	}
	before := normalizeEOL(tf)
	after := t.in.Content
	if tf.eol == eolCRLF {
		after = toLF(after)
	}
	title, label := "Overwrite file", "Write("+display+")"
	if t.in.Append {
		after = before + after
		title, label = "Append to file", "Append("+display+")"
	}
	if after == before {
		return preparedCall{}, ErrNoChange
	}
	diff, err := buildDiff(display, before, after)
	if err != nil {
		return preparedCall{}, err
	}
	data := tf.encode(after)
	base := tf.hash
	return preparedCall{
		change:  &fileChange{path: t.resolved, before: []byte(tf.text), after: bytes.TrimPrefix(data, utf8BOM), mode: &tf.mode, base: &base, bom: tf.bom},
		preview: Preview{Kind: PreviewWrite, Title: title, Subject: x.changeSubject(t.requested, t.resolved), Diff: diff, Label: label},
		run: func(context.Context, func(string)) Result {
			return x.commitWrite(t.resolved, data, &tf.mode, &base, changeSummary(diff))
		},
	}, nil
}

// normalizeEOL returns the text of a CRLF file with LF line endings, so a change written with \n matches.
func normalizeEOL(tf textFile) string {
	if tf.eol == eolCRLF {
		return toLF(tf.text)
	}
	return tf.text
}

func toLF(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\r' && i+1 < len(s) && s[i+1] == '\n' {
			continue
		}
		out = append(out, s[i])
	}
	return string(out)
}

// commitWrite checks that the file did not change since the preview, writes it and records the new content in the
// ledger. mode and base are nil for a new file. A file that changed is not written, so the call did not run.
func (x *executorImpl) commitWrite(path string, data []byte, mode *fs.FileMode, base *[32]byte, summary string) Result {
	if base != nil {
		current, ok := fileHash(path)
		if !ok || current != *base {
			r := errorResult(fmt.Errorf("local: %w (it changed while waiting for approval)", ErrFileChanged))
			r.notStarted = true
			return r
		}
	}
	checkpoint, r, ok := x.saveCheckpoint(path, x.displayPath(path)+": "+summary)
	if !ok {
		return r
	}
	if err := writeAtomic(x.writeBase(), filepath.Clean(path), data, mode); err != nil {
		x.discardCheckpoint(checkpoint)
		return errorResult(fmt.Errorf("write %s: %w", x.displayPath(path), err))
	}
	x.wroteCheckpoint(checkpoint, data)
	x.ledger[path] = readRecord{hash: sha256.Sum256(data), complete: true}
	return okResult(summary+".", summary)
}

// commitEdited writes content, which the user accepted in the editor in place of the proposed change c. It writes
// through commitWrite, so the checkpoint and the check that the file did not change since the proposal apply. When
// the content differs from the proposal, the model must read the file again before it edits it.
func (x *executorImpl) commitEdited(c fileChange, content string) Result {
	display := x.displayPath(c.path)
	data := []byte(content)
	if c.bom {
		data = append(append([]byte{}, utf8BOM...), data...)
	}
	if c.before == nil {
		if _, err := os.Lstat(c.path); err == nil {
			return errorResult(fmt.Errorf("local_write: %w", ErrFileChanged))
		}
	}
	r := x.commitWrite(c.path, data, c.mode, c.base, "Wrote "+display+" as accepted in the editor ("+plural(countLines(content), "line", "lines")+")")
	if r.Outcome == OutcomeOK && content != string(c.after) {
		delete(x.ledger, c.path)
		r.Output += " The user changed the proposed content in the editor before accepting it. Read the file before you change it again."
	}
	return r
}
