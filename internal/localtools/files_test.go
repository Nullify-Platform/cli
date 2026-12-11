package localtools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/nullify-platform/cli/internal/permissions"
	"github.com/stretchr/testify/require"
)

func numbered(from, to int, text func(int) string) string {
	var b strings.Builder
	for i := from; i <= to; i++ {
		fmt.Fprintf(&b, "%6d\t%s\n", i, text(i))
	}
	return b.String()
}

func lines(n int, text func(int) string) string {
	var b strings.Builder
	for i := 1; i <= n; i++ {
		b.WriteString(text(i))
		b.WriteByte('\n')
	}
	return b.String()
}

func lineN(i int) string { return fmt.Sprint(i) }

func wideLine(i int) string { return fmt.Sprintf("%04d %s", i, strings.Repeat("x", 95)) }

const readEdit = `{"file_path":"main.go","old_string":"main() {}","new_string":"main() { run() }"}`

func TestRead(t *testing.T) {
	tests := []struct {
		name    string
		fixture fixture
		input   string
		want    Result
	}{
		{name: "line limit with continuation note", fixture: fixture{files: map[string]string{"big.txt": lines(5000, lineN)}},
			input: `{"file_path":"big.txt"}`,
			want: okResult(numbered(1, 2000, lineN)+"[Showing lines 1-2000 of 5000. Call local_read with offset=2001 to continue.]\n",
				"Read 2000 lines")},
		{name: "range", fixture: fixture{files: map[string]string{"big.txt": lines(5000, lineN)}},
			input: `{"file_path":"big.txt","offset":4999,"limit":5}`,
			want:  okResult(numbered(4999, 5000, lineN)+"[Showing lines 4999-5000 of 5000. This is the end of the file.]\n", "Read 2 lines")},
		{name: "first page of a source file", fixture: fixture{files: map[string]string{"read.go": readSource}},
			input: `{"file_path":"read.go","offset":1,"limit":40}`,
			want: okResult(numbered(1, 40, readSourceLine)+fmt.Sprintf("[Showing lines 1-40 of %d. Call local_read with offset=41 to continue.]\n", readSourceLines),
				"Read 40 lines")},
		{name: "middle page of a source file", fixture: fixture{files: map[string]string{"read.go": readSource}},
			input: `{"file_path":"read.go","offset":41,"limit":40}`,
			want: okResult(numbered(41, 80, readSourceLine)+fmt.Sprintf("[Showing lines 41-80 of %d. Call local_read with offset=81 to continue.]\n", readSourceLines),
				"Read 40 lines")},
		{name: "last page of a source file says it is the end", fixture: fixture{files: map[string]string{"read.go": readSource}},
			input: fmt.Sprintf(`{"file_path":"read.go","offset":%d,"limit":40}`, readSourceLines-9),
			want: okResult(numbered(readSourceLines-9, readSourceLines, readSourceLine)+
				fmt.Sprintf("[Showing lines %d-%d of %d. This is the end of the file.]\n", readSourceLines-9, readSourceLines, readSourceLines),
				"Read 10 lines")},
		{name: "whole read of a large source file asks for a range", fixture: fixture{files: map[string]string{"read.go": strings.Repeat(readSource, 40)}},
			input: `{"file_path":"read.go"}`,
			want:  failedRun(fmt.Sprintf("local_read: the file is too large: %d bytes; read a range with offset and limit", 40*len(readSource)))},
		{name: "byte budget marks the read partial", fixture: fixture{files: map[string]string{"wide.txt": lines(400, wideLine)}},
			input: `{"file_path":"wide.txt"}`,
			want: okResult(numbered(1, 260, wideLine)+"[Showing lines 1-260 of 400. Output limit reached; call local_read with offset=261 to continue.]\n",
				"Read 260 lines")},
		{name: "long line is cut", fixture: fixture{files: map[string]string{"min.js": strings.Repeat("a", 2500)}},
			input: `{"file_path":"min.js"}`,
			want:  okResult("     1\t"+strings.Repeat("a", 2000)+" [line cut]\n", "Read 1 line")},
		{name: "crlf and bom are not shown", fixture: fixture{files: map[string]string{"w.txt": "\ufeffa\r\nb\r\n"}},
			input: `{"file_path":"w.txt"}`, want: okResult("     1\ta\n     2\tb\n", "Read 2 lines")},
		{name: "not utf-8", fixture: fixture{files: map[string]string{"l.txt": "caf\xe9\n"}},
			input: `{"file_path":"l.txt"}`,
			want: okResult("     1\tcaf\ufffd\n[The file is not UTF-8; invalid bytes are shown as \ufffd and local_edit will refuse it.]\n",
				"Read 1 line")},
		{name: "control characters are escaped", fixture: fixture{files: map[string]string{"c.txt": "a\x1b[31mb\n"}},
			input: `{"file_path":"c.txt"}`, want: okResult("     1\ta\\u001b[31mb\n", "Read 1 line")},
		{name: "empty file", fixture: fixture{files: map[string]string{"e.txt": ""}},
			input: `{"file_path":"e.txt"}`, want: okResult("<file is empty>", "Read 0 lines")},
		{name: "offset past the end", fixture: fixture{files: map[string]string{"s.txt": "a\nb\n"}},
			input: `{"file_path":"s.txt","offset":9}`,
			want:  failedRun("local_read: invalid input: the file has 2 lines; offset 9 is past the end")},
		{name: "binary by content", fixture: fixture{files: map[string]string{"b.dat": "ab\x00cd"}},
			input: `{"file_path":"b.dat"}`, want: failedRun("local_read: binary file (5 bytes); not shown")},
		{name: "binary by extension", fixture: fixture{files: map[string]string{"logo.png": "png"}},
			input: `{"file_path":"logo.png"}`, want: failedRun("local_read: binary file (3 bytes); not shown")},
		{name: "folder", fixture: fixture{files: map[string]string{"pkg/a.go": "x"}},
			input: `{"file_path":"pkg"}`, want: failedRun("local_read: the path is a folder; use local_glob to list files")},
		{name: "missing file", input: `{"file_path":"nope.txt"}`, want: failedRun("local_read: the path does not exist")},
		{name: "whole read of a large file", fixture: fixture{files: map[string]string{"huge.txt": strings.Repeat("a\n", 140000)}},
			input: `{"file_path":"huge.txt"}`,
			want:  failedRun("local_read: the file is too large: 280000 bytes; read a range with offset and limit")},
		{name: "device file is denied", input: `{"file_path":"/dev/zero"}`,
			want: deniedResult("Permission denied: Local tools cannot use system device and process files. Do not retry; ask the user if this is needed.",
				"Denied: Local tools cannot use system device and process files.")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x, env := newTestExecutor(t, tt.fixture)

			runSteps(t, x, env, nil, []step{{tool: "read", input: tt.input, want: tt.want}})
		})
	}
}

// readSource is the source of the read tool: a real multi-line file for the paging rows.
var readSource = func() string {
	data, err := os.ReadFile("read.go")
	if err != nil {
		panic(err)
	}
	return string(data)
}()

var readSourceLines = strings.Count(readSource, "\n")

func readSourceLine(i int) string { return strings.Split(readSource, "\n")[i-1] }

// minJS is a minified file of one line that is longer than local_read shows.
var minJS = "var x=1;" + strings.Repeat("a", 2500) + "\n"

var minJSRead = okResult("     1\tvar x=1;"+strings.Repeat("a", 1992)+" [line cut]\n", "Read 1 line")

func TestChanges(t *testing.T) {
	read := step{tool: "read", input: `{"file_path":"main.go"}`, want: okResult(mainGoRead, "Read 3 lines")}
	edited := okResult("Added 1 line, removed 1 line.", "Added 1 line, removed 1 line")
	tests := []struct {
		name      string
		fixture   fixture
		steps     []step
		wantFiles map[string]string
		wantMode  os.FileMode
	}{
		{name: "edit without a read", fixture: fixture{files: map[string]string{"main.go": mainGo}},
			steps:     []step{{tool: "edit", input: readEdit, want: failed("local_edit: " + ErrNotRead.Error())}},
			wantFiles: map[string]string{"main.go": mainGo}},
		{name: "read then edit", fixture: fixture{files: map[string]string{"main.go": mainGo}},
			steps:     []step{read, {tool: "edit", input: readEdit, want: edited}},
			wantFiles: map[string]string{"main.go": "package main\n\nfunc main() { run() }\n"}},
		{name: "read then two edits", fixture: fixture{files: map[string]string{"main.go": mainGo}},
			steps: []step{read, {tool: "edit", input: readEdit, want: edited},
				{tool: "edit", input: `{"file_path":"main.go","old_string":"package main","new_string":"package app"}`, want: edited}},
			wantFiles: map[string]string{"main.go": "package app\n\nfunc main() { run() }\n"}},
		{name: "file changed after the read", fixture: fixture{files: map[string]string{"main.go": mainGo}},
			steps: []step{read, {tool: "edit", input: readEdit, files: map[string]string{"main.go": mainGo + "// x\n"},
				want: failed("local_edit: " + ErrFileChanged.Error())}},
			wantFiles: map[string]string{"main.go": mainGo + "// x\n"}},
		{name: "a read cut short by the output limit counts for an edit", fixture: fixture{files: map[string]string{"wide.txt": lines(400, wideLine)}},
			steps: []step{
				{tool: "read", input: `{"file_path":"wide.txt"}`, want: okResult(numbered(1, 260, wideLine)+
					"[Showing lines 1-260 of 400. Output limit reached; call local_read with offset=261 to continue.]\n", "Read 260 lines")},
				{tool: "edit", input: `{"file_path":"wide.txt","old_string":"0001 ","new_string":"0000 "}`, want: edited},
			},
			wantFiles: map[string]string{"wide.txt": strings.Replace(lines(400, wideLine), "0001 ", "0000 ", 1)}},
		{name: "a read cut short by the output limit does not count for a write", fixture: fixture{files: map[string]string{"wide.txt": lines(400, wideLine)}},
			steps: []step{
				{tool: "read", input: `{"file_path":"wide.txt"}`, want: okResult(numbered(1, 260, wideLine)+
					"[Showing lines 1-260 of 400. Output limit reached; call local_read with offset=261 to continue.]\n", "Read 260 lines")},
				{tool: "write", input: `{"file_path":"wide.txt","content":"x\n"}`, want: failed("local_write: " + ErrNotReadInFull.Error())},
			},
			wantFiles: map[string]string{"wide.txt": lines(400, wideLine)}},
		{name: "a range read counts for an edit", fixture: fixture{files: map[string]string{"main.go": mainGo}},
			steps: []step{
				{tool: "read", input: `{"file_path":"main.go","offset":2,"limit":10}`, want: okResult("     2\t\n     3\tfunc main() {}\n[Showing lines 2-3 of 3. This is the end of the file.]\n", "Read 2 lines")},
				{tool: "edit", input: readEdit, want: edited},
			},
			wantFiles: map[string]string{"main.go": "package main\n\nfunc main() { run() }\n"}},
		{name: "a range read of the first lines does not count for a write", fixture: fixture{files: map[string]string{"main.go": mainGo}},
			steps: []step{
				{tool: "read", input: `{"file_path":"main.go","limit":1}`, want: okResult("     1\tpackage main\n"+
					"[Showing lines 1-1 of 3. Call local_read with offset=2 to continue.]\n", "Read 1 line")},
				{tool: "write", input: `{"file_path":"main.go","content":"x\n"}`, want: failed("local_write: " + ErrNotReadInFull.Error())},
			},
			wantFiles: map[string]string{"main.go": mainGo}},
		{name: "a range read does not count for an append", fixture: fixture{files: map[string]string{"main.go": mainGo}},
			steps: []step{
				{tool: "read", input: `{"file_path":"main.go","offset":2,"limit":10}`, want: okResult("     2\t\n     3\tfunc main() {}\n[Showing lines 2-3 of 3. This is the end of the file.]\n", "Read 2 lines")},
				{tool: "write", input: `{"file_path":"main.go","content":"x\n","append":true}`, want: failed("local_write: " + ErrNotReadInFull.Error())},
			},
			wantFiles: map[string]string{"main.go": mainGo}},
		{name: "range reads that show every line count for a write", fixture: fixture{files: map[string]string{"main.go": mainGo}},
			steps: []step{
				{tool: "read", input: `{"file_path":"main.go","offset":2,"limit":10}`, want: okResult("     2\t\n     3\tfunc main() {}\n[Showing lines 2-3 of 3. This is the end of the file.]\n", "Read 2 lines")},
				{tool: "read", input: `{"file_path":"main.go","limit":1}`, want: okResult("     1\tpackage main\n"+
					"[Showing lines 1-1 of 3. Call local_read with offset=2 to continue.]\n", "Read 1 line")},
				{tool: "write", input: `{"file_path":"main.go","content":"package main\n"}`,
					want: okResult("Added 0 lines, removed 2 lines.", "Added 0 lines, removed 2 lines")},
			},
			wantFiles: map[string]string{"main.go": "package main\n"}},
		{name: "a line cut at 2000 characters does not count for a write", fixture: fixture{files: map[string]string{"min.js": minJS}},
			steps: []step{
				{tool: "read", input: `{"file_path":"min.js","offset":1,"limit":1}`, want: minJSRead},
				{tool: "write", input: `{"file_path":"min.js","content":"x\n"}`, want: failed("local_write: " + ErrNotReadInFull.Error())},
			},
			wantFiles: map[string]string{"min.js": minJS}},
		{name: "a line cut at 2000 characters counts for an edit", fixture: fixture{files: map[string]string{"min.js": minJS}},
			steps: []step{
				{tool: "read", input: `{"file_path":"min.js","offset":1,"limit":1}`, want: minJSRead},
				{tool: "edit", input: `{"file_path":"min.js","old_string":"var x=1","new_string":"var x=2"}`, want: edited},
			},
			wantFiles: map[string]string{"min.js": strings.Replace(minJS, "var x=1", "var x=2", 1)}},
		{name: "not unique", fixture: fixture{files: map[string]string{"a.txt": "x\nx\n"}},
			steps: []step{
				{tool: "read", input: `{"file_path":"a.txt"}`, want: okResult("     1\tx\n     2\tx\n", "Read 2 lines")},
				{tool: "edit", input: `{"file_path":"a.txt","old_string":"x","new_string":"y"}`,
					want: failed("local_edit: old_string is in the file more than once: found 2 matches; add surrounding lines to make it unique, or set replace_all")},
			},
			wantFiles: map[string]string{"a.txt": "x\nx\n"}},
		{name: "replace all", fixture: fixture{files: map[string]string{"a.txt": "x\nx\n"}},
			steps: []step{
				{tool: "read", input: `{"file_path":"a.txt"}`, want: okResult("     1\tx\n     2\tx\n", "Read 2 lines")},
				{tool: "edit", input: `{"file_path":"a.txt","old_string":"x","new_string":"y","replace_all":true}`,
					want: okResult("Added 2 lines, removed 2 lines.", "Added 2 lines, removed 2 lines")},
			},
			wantFiles: map[string]string{"a.txt": "y\ny\n"}},
		{name: "no match lists similar lines", fixture: fixture{files: map[string]string{"main.go": mainGo}},
			steps: []step{read, {tool: "edit", input: `{"file_path":"main.go","old_string":"func  main() {}","new_string":"x"}`,
				want: failed("local_edit: old_string was not found in the file. The most similar lines are:\n     3\tfunc main() {}\nCheck whitespace and indentation, and read the file again if it may have changed.")}},
			wantFiles: map[string]string{"main.go": mainGo}},
		{name: "crlf file keeps crlf", fixture: fixture{files: map[string]string{"w.txt": "a\r\nb\r\n"}},
			steps: []step{
				{tool: "read", input: `{"file_path":"w.txt"}`, want: okResult("     1\ta\n     2\tb\n", "Read 2 lines")},
				{tool: "edit", input: `{"file_path":"w.txt","old_string":"a\nb","new_string":"a\nc\nb"}`,
					want: okResult("Added 1 line, removed 0 lines.", "Added 1 line, removed 0 lines")},
			},
			wantFiles: map[string]string{"w.txt": "a\r\nc\r\nb\r\n"}},
		{name: "crlf file keeps a carriage return that ends a line", fixture: fixture{files: map[string]string{"w.txt": "a\r\r\nb\r\n"}},
			steps: []step{
				{tool: "read", input: `{"file_path":"w.txt"}`, want: okResult("     1\ta\n     2\tb\n", "Read 2 lines")},
				{tool: "edit", input: `{"file_path":"w.txt","old_string":"b","new_string":"c"}`, want: edited},
			},
			wantFiles: map[string]string{"w.txt": "a\r\r\nc\r\n"}},
		{name: "crlf file takes a change written with crlf", fixture: fixture{files: map[string]string{"w.txt": "a\r\nb\r\n"}},
			steps: []step{
				{tool: "read", input: `{"file_path":"w.txt"}`, want: okResult("     1\ta\n     2\tb\n", "Read 2 lines")},
				{tool: "edit", input: `{"file_path":"w.txt","old_string":"a\r\nb","new_string":"a\r\nc"}`, want: edited},
			},
			wantFiles: map[string]string{"w.txt": "a\r\nc\r\n"}},
		{name: "bom is kept", fixture: fixture{files: map[string]string{"b.txt": "\ufeffa\n"}},
			steps: []step{
				{tool: "read", input: `{"file_path":"b.txt"}`, want: okResult("     1\ta\n", "Read 1 line")},
				{tool: "edit", input: `{"file_path":"b.txt","old_string":"a","new_string":"b"}`, want: edited},
			},
			wantFiles: map[string]string{"b.txt": "\ufeffb\n"}},
		{name: "latin-1 is refused", fixture: fixture{files: map[string]string{"l.txt": "caf\xe9\n"}},
			steps: []step{
				{tool: "read", input: `{"file_path":"l.txt"}`, want: okResult("     1\tcaf\ufffd\n[The file is not UTF-8; invalid bytes are shown as \ufffd and local_edit will refuse it.]\n", "Read 1 line")},
				{tool: "edit", input: `{"file_path":"l.txt","old_string":"caf","new_string":"tea"}`,
					want: failed("local_edit: " + ErrNotUTF8.Error())},
			},
			wantFiles: map[string]string{"l.txt": "caf\xe9\n"}},
		{name: "mode is kept", fixture: fixture{files: map[string]string{"run.sh": "echo a\n"}, modes: map[string]os.FileMode{"run.sh": 0o755}},
			steps: []step{
				{tool: "read", input: `{"file_path":"run.sh"}`, want: okResult("     1\techo a\n", "Read 1 line")},
				{tool: "edit", input: `{"file_path":"run.sh","old_string":"a","new_string":"b"}`, want: edited},
			},
			wantFiles: map[string]string{"run.sh": "echo b\n"}, wantMode: 0o755},
		{name: "read-only file", fixture: fixture{files: map[string]string{"ro.txt": "a\n"}, modes: map[string]os.FileMode{"ro.txt": 0o444}},
			steps: []step{
				{tool: "read", input: `{"file_path":"ro.txt"}`, want: okResult("     1\ta\n", "Read 1 line")},
				{tool: "edit", input: `{"file_path":"ro.txt","old_string":"a","new_string":"b"}`,
					want: failed("local_edit: " + ErrReadOnlyFile.Error())},
			},
			wantFiles: map[string]string{"ro.txt": "a\n"}},
		{name: "symlink as the last part", fixture: fixture{files: map[string]string{"real.txt": "a\n"},
			symlinks: map[string]string{"link.txt": "real.txt"}},
			steps: []step{
				{tool: "read", input: `{"file_path":"link.txt"}`, want: okResult("     1\ta\n", "Read 1 line")},
				{tool: "edit", input: `{"file_path":"link.txt","old_string":"a","new_string":"b"}`,
					want: failed("local_edit: the path is a symbolic link to real.txt; change real.txt instead")},
			},
			wantFiles: map[string]string{"real.txt": "a\n"}},
		{name: "write replaces a read file", fixture: fixture{files: map[string]string{"main.go": mainGo}},
			steps: []step{read, {tool: "write", input: `{"file_path":"main.go","content":"package main\n"}`,
				want: okResult("Added 0 lines, removed 2 lines.", "Added 0 lines, removed 2 lines")}},
			wantFiles: map[string]string{"main.go": "package main\n"}},
		{name: "write over an unread file", fixture: fixture{files: map[string]string{"main.go": mainGo}},
			steps: []step{{tool: "write", input: `{"file_path":"main.go","content":"x"}`,
				want: failed("local_write: " + ErrNotReadInFull.Error())}},
			wantFiles: map[string]string{"main.go": mainGo}},
		{name: "write in parts with append", steps: []step{
			{tool: "write", input: `{"file_path":"big.txt","content":"part 1\n"}`,
				want: okResult("Created big.txt (1 line).", "Created big.txt (1 line)")},
			{tool: "write", input: `{"file_path":"big.txt","content":"part 2\n","append":true}`,
				want: okResult("Added 1 line, removed 0 lines.", "Added 1 line, removed 0 lines")},
		}, wantFiles: map[string]string{"big.txt": "part 1\npart 2\n"}},
		{name: "append to a crlf file", fixture: fixture{files: map[string]string{"w.txt": "a\r\n"}}, steps: []step{
			{tool: "read", input: `{"file_path":"w.txt"}`, want: okResult("     1\ta\n", "Read 1 line")},
			{tool: "write", input: `{"file_path":"w.txt","content":"b\n","append":true}`,
				want: okResult("Added 1 line, removed 0 lines.", "Added 1 line, removed 0 lines")},
		}, wantFiles: map[string]string{"w.txt": "a\r\nb\r\n"}},
		{name: "append with crlf to a crlf file", fixture: fixture{files: map[string]string{"w.txt": "a\r\n"}}, steps: []step{
			{tool: "read", input: `{"file_path":"w.txt"}`, want: okResult("     1\ta\n", "Read 1 line")},
			{tool: "write", input: `{"file_path":"w.txt","content":"b\r\n","append":true}`,
				want: okResult("Added 1 line, removed 0 lines.", "Added 1 line, removed 0 lines")},
		}, wantFiles: map[string]string{"w.txt": "a\r\nb\r\n"}},
		{name: "append to a missing file", steps: []step{
			{tool: "write", input: `{"file_path":"new.txt","content":"x","append":true}`,
				want: failed("local_write: the path does not exist; append needs a file that was read or written in this turn")},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.fixture.mode = permissions.ModeAcceptEdits
			x, env := newTestExecutor(t, tt.fixture)

			runSteps(t, x, env, nil, tt.steps)

			var paths []string
			for p := range tt.wantFiles {
				paths = append(paths, p)
			}
			require.Equal(t, tt.wantFiles, nilIfEmpty(readFiles(t, env, paths)))
			modes := map[string]os.FileMode{}
			for p := range tt.fixture.modes {
				info, err := os.Stat(env.path(p))
				require.NoError(t, err)
				modes[p] = info.Mode().Perm()
			}
			require.Equal(t, tt.fixture.modes, nilIfEmptyModes(modes))
		})
	}
}

func nilIfEmptyModes(m map[string]os.FileMode) map[string]os.FileMode {
	if len(m) == 0 {
		return nil
	}
	return m
}

func TestBeginTurnClearsTheLedger(t *testing.T) {
	x, env := newTestExecutor(t, fixture{mode: permissions.ModeAcceptEdits, files: map[string]string{"main.go": mainGo}})
	runSteps(t, x, env, nil, []step{{tool: "read", input: `{"file_path":"main.go"}`, want: okResult(mainGoRead, "Read 3 lines")}})

	x.BeginTurn("turn-2")

	runSteps(t, x, env, nil, []step{{tool: "edit", input: readEdit, want: failed("local_edit: " + ErrNotRead.Error())}})
}

func TestFileSwappedDuringApproval(t *testing.T) {
	x, env := newTestExecutor(t, fixture{files: map[string]string{"main.go": mainGo}})
	runSteps(t, x, env, nil, []step{{tool: "read", input: `{"file_path":"main.go"}`, want: okResult(mainGoRead, "Read 3 lines")}})
	asker := &scriptedAsker{answer: Answer{Allow: true}, onAsk: func() {
		require.NoError(t, os.WriteFile(env.path("main.go"), []byte("package other\n"), 0o644))
	}}

	got := x.Handle(context.Background(), Call{ID: "c", Name: "edit", Input: json.RawMessage(readEdit)}, asker, nil)

	require.Equal(t, failed("local: the file changed after it was read; read it again (it changed while waiting for approval)"), got)
	require.Equal(t, map[string]string{"main.go": "package other\n"}, readFiles(t, env, []string{"main.go"}))
}

func TestEditPreview(t *testing.T) {
	x, env := newTestExecutor(t, fixture{files: map[string]string{"main.go": mainGo}})
	runSteps(t, x, env, nil, []step{{tool: "read", input: `{"file_path":"main.go"}`, want: okResult(mainGoRead, "Read 3 lines")}})
	asker := &scriptedAsker{answer: Answer{Allow: false}}

	x.Handle(context.Background(), Call{ID: "c", Name: "edit", Input: json.RawMessage(readEdit)}, asker, nil)

	require.Equal(t, Preview{
		Kind:    PreviewEdit,
		Title:   "Edit file",
		Subject: "main.go",
		Label:   "Update(main.go)",
		Diff: &Diff{Path: "main.go", Added: 1, Removed: 1, Hunks: []Hunk{{FromLine: 1, ToLine: 1, Lines: []DiffLine{
			{Kind: DiffContext, Text: "package main"},
			{Kind: DiffContext, Text: ""},
			{Kind: DiffDel, Text: "func main() {}"},
			{Kind: DiffAdd, Text: "func main() { run() }"},
		}}}},
	}, asker.prompts[0].Preview)
}

func TestChangePreviewShowsTheLinkTarget(t *testing.T) {
	tests := []struct {
		name  string
		calls []Call
		want  string
	}{
		{
			name:  "write through a linked folder",
			calls: []Call{{ID: "w", Name: "write", Input: json.RawMessage(`{"file_path":"docs/new.md","content":"x"}`)}},
			want:  "docs/new.md → ~/elsewhere/new.md",
		},
		{
			name: "edit through a linked folder",
			calls: []Call{
				{ID: "r", Name: "read", Input: json.RawMessage(`{"file_path":"docs/a.md"}`)},
				{ID: "e", Name: "edit", Input: json.RawMessage(`{"file_path":"docs/a.md","old_string":"a","new_string":"b"}`)},
			},
			want: "docs/a.md → ~/elsewhere/a.md",
		},
		{
			name: "edit inside the project",
			calls: []Call{
				{ID: "r", Name: "read", Input: json.RawMessage(`{"file_path":"main.go"}`)},
				{ID: "e", Name: "edit", Input: json.RawMessage(readEdit)},
			},
			want: "main.go",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x, _ := newTestExecutor(t, fixture{
				files:    map[string]string{"main.go": mainGo, "{home}/elsewhere/a.md": "a"},
				symlinks: map[string]string{"docs": "{home}/elsewhere"},
			})
			asker := &scriptedAsker{answer: Answer{Allow: true}}

			for _, c := range tt.calls {
				x.Handle(context.Background(), c, asker, nil)
			}

			require.Equal(t, tt.want, asker.prompts[len(asker.prompts)-1].Preview.Subject)
		})
	}
}

func TestPathSwappedForALinkDuringApproval(t *testing.T) {
	tests := []struct {
		name  string
		tool  string
		input string
		want  Result
	}{
		{name: "read", tool: "read", input: `{"file_path":"sub/.env"}`,
			want: failedRun("local_read: " + ErrPathChanged.Error())},
		{name: "write", tool: "write", input: `{"file_path":"sub/new.txt","content":"x"}`,
			want: failedRun("write sub/new.txt: mkdirat sub: statat sub: path escapes from parent")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x, env := newTestExecutor(t, fixture{files: map[string]string{"sub/.env": "INSIDE\n", "{home}/outside/.env": "OUTSIDE\n"}})
			asker := &scriptedAsker{answer: Answer{Allow: true}, onAsk: func() {
				require.NoError(t, os.Rename(env.path("sub"), env.path("sub.old")))
				require.NoError(t, os.Symlink(env.path("{home}/outside"), env.path("sub")))
			}}

			got := x.Handle(context.Background(), Call{ID: "c", Name: tt.tool, Input: json.RawMessage(tt.input)}, asker, nil)

			require.Equal(t, tt.want, got)
			outside, err := os.ReadDir(env.path("{home}/outside"))
			require.NoError(t, err)
			require.Len(t, outside, 1)
		})
	}
}

func TestReadOfAFileOverTheRangeLimit(t *testing.T) {
	x, env := newTestExecutor(t, fixture{files: map[string]string{"huge.log": ""}})
	require.NoError(t, os.Truncate(env.path("huge.log"), readRangeFileMax+1))

	got := x.Handle(context.Background(), Call{ID: "c", Name: "read", Input: json.RawMessage(`{"file_path":"huge.log","offset":1,"limit":1}`)}, nil, nil)

	require.Equal(t, failedRun(fmt.Sprintf("local_read: the file is too large: %d bytes; files over 64 MB cannot be read", readRangeFileMax+1)), got)
}

func TestReadOfALongLineUsesBoundedMemory(t *testing.T) {
	x, env := newTestExecutor(t, fixture{})
	require.NoError(t, os.WriteFile(env.path("one-line.js"), []byte(strings.Repeat("a", 16<<20)), 0o644))
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	got := x.Handle(context.Background(), Call{ID: "c", Name: "read", Input: json.RawMessage(`{"file_path":"one-line.js","offset":1,"limit":1}`)}, nil, nil)

	runtime.ReadMemStats(&after)
	require.Equal(t, okResult("     1\t"+strings.Repeat("a", readMaxLineRunes)+" [line cut]\n", "Read 1 line"), got)
	require.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(1<<20))
}

func TestReadStopsWhenTheContextEnds(t *testing.T) {
	x, env := newTestExecutor(t, fixture{files: map[string]string{"main.go": mainGo}})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, _, err := x.impl.readFile(ctx, env.path("main.go"), readInput{})

	require.ErrorIs(t, err, context.Canceled)
}
