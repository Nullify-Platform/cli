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
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/nullify-platform/cli/internal/permissions"
	"github.com/nullify-platform/cli/internal/scanfile"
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

func (t *readTool) prepare(_ context.Context, x *executorImpl, _ permissions.Decision) (preparedCall, error) {
	display := x.displayPath(t.requested)
	return preparedCall{
		preview: Preview{Kind: PreviewRead, Title: "Read file", Subject: display, Label: "Read(" + display + ")"},
		run: func(ctx context.Context, _ func(string)) Result {
			out, summary, err := x.readFile(ctx, t.resolved, t.in)
			if err != nil {
				return errorResult(fmt.Errorf("local_read: %w", err))
			}
			return okResult(out, summary)
		},
	}, nil
}

// readFile returns the numbered lines of a text file and records the read in the ledger. path is the resolved path
// that the permission decision was made for. The file is opened through an os.Root, and the read is refused when a
// folder in the path became a symbolic link after the decision.
func (x *executorImpl) readFile(ctx context.Context, path string, in readInput) (string, string, error) {
	info, err := statDecided(path)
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
	case info.Size() > readRangeFileMax:
		return "", "", fmt.Errorf("%w: %d bytes; files over %s cannot be read", ErrTooLarge, info.Size(),
			sizeText(readRangeFileMax))
	}

	f, err := x.openDecided(path, info)
	if err != nil {
		return "", "", err
	}
	defer func() { _ = f.Close() }()

	hasher := sha256.New()
	r := bufio.NewReaderSize(io.TeeReader(f, hasher), readBufferBytes)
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
	var buf []byte
	var blocks scanfile.Blocks
	lineNo, last := 0, 0
	partial, notUTF8, more := false, false, false
	for {
		if err := ctx.Err(); err != nil {
			return "", "", err
		}
		keep := 0
		if lineNo+1 < offset+limit && !partial {
			keep = readKeepLineBytes
		}
		var size int
		var err error
		buf, size, err = readLine(r, buf[:0], keep)
		if size == 0 && err != nil {
			if !errors.Is(err, io.EOF) {
				return "", "", err
			}
			break
		}
		lineNo++
		switch {
		case lineNo < offset:
			blocks.Line(string(bytes.TrimRight(buf, "\r\n")))
		case lineNo >= offset+limit || partial:
			more = true
		default:
			long := size > keep
			raw := buf
			if long {
				raw = dropPartialRune(raw)
			}
			if lineNo == 1 {
				raw = bytes.TrimPrefix(raw, utf8BOM)
			}
			raw = bytes.TrimRight(raw, "\r\n")
			if !utf8.Valid(raw) {
				notUTF8 = true
			}
			text := cleanFileText(string(raw))
			if rule := blocks.Line(text); rule != "" {
				text = scanfile.WithheldText(rule)
			}
			cut := long || utf8.RuneCountInString(text) > readMaxLineRunes
			if cut {
				text = string([]rune(text)[:min(readMaxLineRunes, utf8.RuneCountInString(text))]) + " [line cut]"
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
			if !errors.Is(err, io.EOF) {
				return "", "", err
			}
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
	case offset > 1:
		fmt.Fprintf(&out, "[Showing lines %d-%d of %d. This is the end of the file.]\n", offset, last, total)
	}
	return out.String(), "Read " + plural(last-offset+1, "line", "lines"), nil
}

// statDecided returns the file info of the resolved path that the permission decision was made for. It refuses the
// path when a part of it became a symbolic link after the decision.
func statDecided(path string) (fs.FileInfo, error) {
	now, err := filepath.EvalSymlinks(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, ErrNotFound
	case err != nil:
		return nil, err
	case now != path:
		return nil, ErrPathChanged
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	return pinFileID(info), nil
}

// openDecided opens the file at path, which statDecided returned info for. It opens the file through an os.Root at
// the trusted root, or at the folder of the file when the file is outside the root, so a symbolic link added after
// the check cannot move the read outside that folder. It refuses a file that is not the regular file that info
// describes, and does not wait on a pipe put in its place.
func (x *executorImpl) openDecided(path string, info fs.FileInfo) (*os.File, error) {
	base := x.writeBase()
	rel, err := filepath.Rel(base, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		base, rel = filepath.Dir(path), filepath.Base(path)
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	return openChecked(func(flag int) (*os.File, error) { return root.OpenFile(rel, flag, 0) }, info)
}

// readLine reads one line, with its line ending, into buf. It keeps at most keep bytes of the line and discards the
// rest, so a long line does not use more memory. size is the length of the whole line.
func readLine(r *bufio.Reader, buf []byte, keep int) (line []byte, size int, err error) {
	for {
		chunk, err := r.ReadSlice('\n')
		if room := keep - len(buf); room > 0 {
			buf = append(buf, chunk[:min(len(chunk), room)]...)
		}
		size += len(chunk)
		if !errors.Is(err, bufio.ErrBufferFull) {
			return buf, size, err
		}
	}
}

// dropPartialRune removes an incomplete UTF-8 sequence at the end of b, left where a long line was cut.
func dropPartialRune(b []byte) []byte {
	for i := len(b) - 1; i >= 0 && i >= len(b)-utf8.UTFMax; i-- {
		if utf8.RuneStart(b[i]) {
			if !utf8.FullRune(b[i:]) {
				return b[:i]
			}
			return b
		}
	}
	return b
}
