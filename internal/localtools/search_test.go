package localtools

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func manyFiles(n int) (map[string]string, map[string]int) {
	files, ages := map[string]string{}, map[string]int{}
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("gen/f%03d.txt", i)
		files[name], ages[name] = "x", 100
	}
	return files, ages
}

func TestGlob(t *testing.T) {
	var first100 []string
	for i := 0; i < 100; i++ {
		first100 = append(first100, fmt.Sprintf("gen/f%03d.txt", i))
	}
	many, manyAges := manyFiles(120)
	tests := []struct {
		name    string
		fixture fixture
		input   string
		want    Result
	}{
		{name: "most recently changed first", fixture: fixture{
			files: map[string]string{"a.go": "", "b.go": "", "sub/c.go": "", "d.txt": ""},
			ages:  map[string]int{"a.go": 300, "b.go": 100, "sub/c.go": 200}},
			input: `{"pattern":"**/*.go"}`, want: okResult("b.go\nsub/c.go\na.go\n", "Found 3 files")},
		{name: "gitignore is respected", fixture: fixture{files: map[string]string{
			".gitignore": "build/\n*.log\n!keep.log\n", "build/out.go": "", "app.log": "", "keep.log": "", "main.go": "",
			"sub/.gitignore": "/local.go\n", "sub/local.go": "", "sub/other/local.go": ""},
			ages: map[string]int{"keep.log": 10, "main.go": 20, "sub/other/local.go": 30}},
			input: `{"pattern":"**/*.{go,log}"}`, want: okResult("keep.log\nmain.go\nsub/other/local.go\n", "Found 3 files")},
		{name: "explicit path into an ignored folder", fixture: fixture{files: map[string]string{
			".gitignore": "build/\n", "build/out.go": ""}},
			input: `{"pattern":"*.go","path":"build"}`, want: okResult("out.go\n", "Found 1 file")},
		{name: "gitignore that links to a file outside the folder is not used", fixture: fixture{
			files: map[string]string{"{home}/outside/ignore": "*.go\n", "main.go": ""}, symlinks: map[string]string{".gitignore": "{home}/outside/ignore"}},
			input: `{"pattern":"**/*.go"}`, want: okResult("main.go\n", "Found 1 file")},
		{name: "gitignore over the size limit is not used", fixture: fixture{
			files: map[string]string{".gitignore": "*.go\n" + strings.Repeat("#\n", ignoreFileMaxBytes/2), "main.go": ""}},
			input: `{"pattern":"**/*.go"}`, want: okResult("main.go\n", "Found 1 file")},
		{name: "git folder is skipped", fixture: fixture{files: map[string]string{".git/config": "", "main.go": ""}},
			input: `{"pattern":"**"}`, want: okResult("main.go\n", "Found 1 file")},
		{name: "symlinked folder is not followed", fixture: fixture{files: map[string]string{"{home}/outside/secret.go": "", "main.go": ""},
			symlinks: map[string]string{"linked": "{home}/outside"}, ages: map[string]int{"main.go": 10}},
			input: `{"pattern":"**/*.go"}`, want: okResult("main.go\n", "Found 1 file")},
		{name: "cap of 100 with a note", fixture: fixture{files: many, ages: manyAges},
			input: `{"pattern":"gen/*.txt"}`,
			want:  okResult(strings.Join(first100, "\n")+"\n[Showing 100 of 120 matches. Narrow the pattern.]\n", "Found 120 files")},
		{name: "no match", input: `{"pattern":"*.rs"}`, want: okResult("No files found.\n", "Found 0 files")},
		{name: "path is a file", fixture: fixture{files: map[string]string{"main.go": ""}},
			input: `{"pattern":"*","path":"main.go"}`, want: failed("local_glob: the path is not a folder")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x, env := newTestExecutor(t, tt.fixture)

			runSteps(t, x, env, nil, []step{{tool: "glob", input: tt.input, want: tt.want}})
		})
	}
}

func TestGrep(t *testing.T) {
	code := map[string]string{
		"a.go":        "package a\n\nfunc Hello() {}\nfunc hello() {}\n",
		"b.py":        "def hello():\n    pass\n",
		"docs/x.md":   "say Hello\n",
		".env":        "HELLO=secret\n",
		"big.bin":     "hello\x00",
		".gitignore":  "vendor/\n",
		"vendor/v.go": "func Hello() {}\n",
	}
	ages := map[string]int{"a.go": 10, "b.py": 20, "docs/x.md": 30}
	tests := []struct {
		name  string
		input string
		want  Result
	}{
		{name: "files with matches", input: `{"pattern":"Hello"}`,
			want: okResult("a.go\ndocs/x.md\n[Skipped 1 file that needs the user's approval to read: .env. Use local_read for one of them if needed.]\n",
				"Found 2 files")},
		{name: "case insensitive with type filter", input: `{"pattern":"hello","-i":true,"type":"py"}`,
			want: okResult("b.py\n", "Found 1 file")},
		{name: "glob filter", input: `{"pattern":"hello","-i":true,"glob":"*.md"}`,
			want: okResult("docs/x.md\n", "Found 1 file")},
		{name: "content with line numbers", input: `{"pattern":"func","output_mode":"content","glob":"*.go"}`,
			want: okResult("a.go:3:func Hello() {}\na.go:4:func hello() {}\n", "Found 2 matching lines")},
		{name: "content with context", input: `{"pattern":"^def","output_mode":"content","-A":1,"-n":false,"type":"py"}`,
			want: okResult("b.py:def hello():\nb.py-    pass\n", "Found 1 matching line")},
		{name: "count with total", input: `{"pattern":"(?i)hello","output_mode":"count","glob":"*.{go,py}"}`,
			want: okResult("a.go:2\nb.py:1\nTotal: 3 matches in 2 files\n", "Found 3 matches")},
		{name: "head limit and offset", input: `{"pattern":"func","output_mode":"content","glob":"*.go","head_limit":1,"offset":1}`,
			want: okResult("a.go:4:func hello() {}\n", "Found 2 matching lines")},
		{name: "head limit cuts with a note", input: `{"pattern":"func","output_mode":"content","glob":"*.go","head_limit":1}`,
			want: okResult("a.go:3:func Hello() {}\n[Showing entries 1-1; more entries follow. Call again with offset=1 for more.]\n", "Found 2 matching lines")},
		{name: "multiline", input: `{"pattern":"Hello\\(\\) \\{\\}\\nfunc","multiline":true,"output_mode":"content"}`,
			want: okResult("a.go:3:func Hello() {}\na.go:4:func hello() {}\n[Skipped 1 file that needs the user's approval to read: .env. Use local_read for one of them if needed.]\n",
				"Found 1 matching line")},
		{name: "explicit path into an ignored folder", input: `{"pattern":"Hello","path":"vendor"}`,
			want: okResult("v.go\n", "Found 1 file")},
		{name: "explicit sensitive file needs approval", input: `{"pattern":"HELLO","path":".env"}`,
			want: deniedResult("This action needs the user's approval, and approval is not possible here.", "Needs approval")},
		{name: "no match", input: `{"pattern":"zzz"}`,
			want: okResult("No matches found.\n[Skipped 1 file that needs the user's approval to read: .env. Use local_read for one of them if needed.]\n",
				"Found 0 files")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x, env := newTestExecutor(t, fixture{files: code, ages: ages})

			runSteps(t, x, env, nil, []step{{tool: "grep", input: tt.input, want: tt.want}})
		})
	}
}

func TestGrepContentPageReadsOnlyTheFilesItShows(t *testing.T) {
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	tests := []struct {
		name         string
		ctx          context.Context
		start        int
		remove       []string
		wantPage     []string
		wantBefore   int
		wantComplete bool
		wantErr      error
	}{
		{name: "the first page", ctx: context.Background(),
			wantPage: []string{"a.txt:1:needle", "a.txt:2:needle", "b.txt:1:needle"}, wantComplete: true},
		{name: "a page after a file that is gone is not read again", ctx: context.Background(), start: 2, remove: []string{"a.txt"},
			wantPage: []string{"b.txt:1:needle"}, wantBefore: 2, wantComplete: true},
		{name: "an offset past the end", ctx: context.Background(), start: 1 << 30, wantBefore: 3, wantComplete: true},
		{name: "a context that ended", ctx: canceled, wantErr: context.Canceled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, env := newTestExecutor(t, fixture{files: map[string]string{"a.txt": "needle\nneedle\n", "b.txt": "needle\n"}})
			g := &grepTool{re: regexp.MustCompile("needle"), in: grepInput{OutputMode: grepContentMode}}
			var files []grepFile
			for _, name := range []string{"a.txt", "b.txt"} {
				info, err := os.Stat(env.path(name))
				require.NoError(t, err)
				f, _ := g.searchFile(name, env.path(name), pinFileID(info), &grepSkips{})
				files = append(files, f)
			}
			for _, name := range tt.remove {
				require.NoError(t, os.Remove(env.path(name)))
			}

			page, before, complete, err := g.pageEntries(tt.ctx, files, tt.start, 0)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantPage, page)
			require.Equal(t, tt.wantBefore, before)
			require.Equal(t, tt.wantComplete, complete)
		})
	}
}

func TestSearchesLeaveOutCredentialStores(t *testing.T) {
	files := map[string]string{"{home}/.ssh/id_rsa": "needle\n", "{home}/notes.txt": "needle\n"}
	tests := []struct {
		name  string
		tool  string
		input string
		want  Result
	}{
		{name: "glob of the home folder", tool: "glob", input: `{"pattern":"{.ssh/*,notes.txt}","path":"{home}"}`,
			want: okResult("notes.txt\n[Left out 1 file that the user's settings or Nullify's protections do not let you read.]\n", "Found 1 file")},
		{name: "grep of the home folder", tool: "grep", input: `{"pattern":"needle","glob":"{.ssh/*,notes.txt}","path":"{home}"}`,
			want: okResult("notes.txt\n[Skipped 1 file that the user's settings or Nullify's protections do not let you read.]\n", "Found 1 file")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x, env := newTestExecutor(t, fixture{files: files})

			runSteps(t, x, env, &scriptedAsker{answer: Answer{Allow: true}}, []step{{tool: tt.tool, input: tt.input, want: tt.want}})
		})
	}
}
