package localtools

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/nullify-platform/cli/internal/permissions"
)

type readTool struct {
	in        readInput
	requested string
	resolved  string
}

func (t *readTool) request(x *executorImpl, raw json.RawMessage) (permissions.Request, error) {
	if err := decodeInput(raw, []string{"file_path"}, &t.in); err != nil {
		return permissions.Request{}, err
	}
	if err := checkPath("file_path", t.in.FilePath, true); err != nil {
		return permissions.Request{}, err
	}
	if err := checkRange("offset", t.in.Offset, 1, 1<<31-1); err != nil {
		return permissions.Request{}, err
	}
	if err := checkRange("limit", t.in.Limit, 1, readDefaultLines); err != nil {
		return permissions.Request{}, err
	}
	var err error
	if t.requested, t.resolved, err = x.resolve(t.in.FilePath); err != nil {
		return permissions.Request{}, err
	}
	return permissions.Request{Tool: permissions.ToolRead,
		Paths: []permissions.Access{{Requested: t.requested, Resolved: t.resolved}}}, nil
}

func (t *readTool) prepare(x *executorImpl, _ permissions.Decision) (preparedCall, error) {
	display := x.displayPath(t.requested)
	return preparedCall{
		preview: Preview{Kind: PreviewRead, Title: "Read file", Subject: display, Label: "Read(" + display + ")"},
		run: func(ctx context.Context, _ func(string)) Result {
			out, summary, err := x.readFile(t.resolved, t.in)
			if err != nil {
				return errorResult(fmt.Errorf("local_read: %w", err))
			}
			return okResult(out, summary)
		},
	}, nil
}

// readFile returns the numbered lines of a text file and records the read in the ledger.
func (x *executorImpl) readFile(path string, in readInput) (string, string, error) {
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", "", ErrNotFound
	}
	if err != nil {
		return "", "", err
	}
	switch {
	case info.IsDir():
		return "", "", fmt.Errorf("%w; use local_glob to list files", ErrIsDirectory)
	case !info.Mode().IsRegular():
		return "", "", ErrNotRegular
	case hasBinaryExtension(path):
		return "", "", fmt.Errorf("%w (%d bytes); not shown", ErrBinary, info.Size())
	case in.Offset == nil && in.Limit == nil && info.Size() > readWholeFileMax:
		return "", "", fmt.Errorf("%w: %d bytes; read a range with offset and limit", ErrTooLarge, info.Size())
	}

	f, err := os.Open(path)
	if err != nil {
		return "", "", err
	}
	defer func() { _ = f.Close() }()

	hasher := sha256.New()
	r := bufio.NewReader(io.TeeReader(f, hasher))
	head, _ := r.Peek(sniffBytes)
	if bytes.IndexByte(head, 0) >= 0 {
		return "", "", fmt.Errorf("%w (%d bytes); not shown", ErrBinary, info.Size())
	}

	offset, limit := 1, readDefaultLines
	if in.Offset != nil {
		offset = *in.Offset
	}
	if in.Limit != nil {
		limit = *in.Limit
	}

	var out strings.Builder
	var shown []lineSpan
	lineNo, last := 0, 0
	partial, notUTF8, more := false, false, false
	for {
		line, err := r.ReadString('\n')
		if line == "" && err != nil {
			break
		}
		lineNo++
		if lineNo == 1 {
			line = strings.TrimPrefix(line, "\ufeff")
		}
		switch {
		case lineNo < offset:
		case lineNo >= offset+limit || partial:
			more = true
		default:
			line = strings.TrimRight(line, "\r\n")
			if !utf8.ValidString(line) {
				notUTF8 = true
			}
			text := cleanFileText(line)
			cut := utf8.RuneCountInString(text) > readMaxLineRunes
			if cut {
				text = string([]rune(text)[:readMaxLineRunes]) + " [line cut]"
			}
			entry := fmt.Sprintf("%6d\t%s\n", lineNo, text)
			if out.Len()+len(entry) > maxOutputBytes-outputNoteReserve {
				partial, more = true, true
				continue
			}
			out.WriteString(entry)
			last = lineNo
			if n := len(shown); !cut && n > 0 && shown[n-1].last == lineNo-1 {
				shown[n-1].last = lineNo
			} else if !cut {
				shown = append(shown, lineSpan{first: lineNo, last: lineNo})
			}
		}
		if err != nil {
			break
		}
	}
	total := lineNo

	var hash [32]byte
	copy(hash[:], hasher.Sum(nil))
	x.ledger[path] = x.ledger[path].addRead(hash, shown, last >= offset, total)

	switch {
	case total == 0:
		return "<file is empty>", "Read 0 lines", nil
	case offset > total:
		return "", "", fmt.Errorf("%w: the file has %d lines; offset %d is past the end", ErrInvalidInput, total, offset)
	}
	if notUTF8 {
		out.WriteString("[The file is not UTF-8; invalid bytes are shown as \ufffd and local_edit will refuse it.]\n")
	}
	switch {
	case partial:
		fmt.Fprintf(&out, "[Showing lines %d-%d of %d. Output limit reached; call local_read with offset=%d to continue.]\n",
			offset, last, total, last+1)
	case more:
		fmt.Fprintf(&out, "[Showing lines %d-%d of %d. Call local_read with offset=%d to continue.]\n",
			offset, last, total, last+1)
	}
	return out.String(), "Read " + plural(last-offset+1, "line", "lines"), nil
}
