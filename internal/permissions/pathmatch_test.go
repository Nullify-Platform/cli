package permissions

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPathPatternMatch(t *testing.T) {
	anchors := pathAnchors{base: "/proj", cwd: "/proj/sub", home: "/home/u"}
	tests := []struct {
		name string
		spec string
		fold bool
		path string
		want bool
	}{
		{name: "bare rule matches anywhere", spec: "", path: "/etc/passwd", want: true},
		{name: "absolute anchor", spec: "//etc/**", path: "/etc/hosts", want: true},
		{name: "absolute anchor other tree", spec: "//etc/**", path: "/var/x", want: false},
		{name: "home anchor", spec: "~/notes/**", path: "/home/u/notes/a/b.md", want: true},
		{name: "source root anchor", spec: "/src/**", path: "/proj/src/a.go", want: true},
		{name: "source root anchor is not cwd", spec: "/src/**", path: "/proj/sub/src/a.go", want: false},
		{name: "dot slash is cwd", spec: "./gen/**", path: "/proj/sub/gen/a.go", want: true},
		{name: "name without slash at any depth", spec: "*.env", path: "/proj/sub/a/b/prod.env", want: true},
		{name: "name without slash only below cwd", spec: "*.env", path: "/proj/prod.env", want: false},
		{name: "star only inside cwd", spec: "*", path: "/elsewhere/a", want: false},
		{name: "folder match covers files below", spec: "./gen", path: "/proj/sub/gen/x/y.go", want: true},
		{name: "folder name at any depth covers files below", spec: "node_modules", path: "/proj/sub/a/node_modules/x/y.js", want: true},
		{name: "relative path with a slash is anchored", spec: "a/b.txt", path: "/proj/sub/x/a/b.txt", want: false},
		{name: "case folded", spec: "./Secret/**", fold: true, path: "/proj/sub/secret/a", want: true},
		{name: "case kept", spec: "./Secret/**", fold: false, path: "/proj/sub/secret/a", want: false},
		{name: "long s folds to s", spec: "./secrets/**", fold: true, path: "/proj/sub/ſecrets/a", want: true},
		{name: "sharp s folds to ss", spec: "./pass/**", fold: true, path: "/proj/sub/paß/a", want: true},
		{name: "decomposed name matches composed", spec: "./caf\u00e9/**", fold: true, path: "/proj/sub/cafe\u0301/a", want: true},
		{name: "brace alternatives", spec: "./*.{pem,key}", path: "/proj/sub/a.key", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := compilePathPattern(tt.spec, anchors, tt.fold)
			require.NoError(t, err)

			require.Equal(t, tt.want, p.match(foldString(tt.path, tt.fold)))
		})
	}
}

func TestMatchListNegation(t *testing.T) {
	anchors := pathAnchors{base: "/p", cwd: "/p", home: "/h"}
	tests := []struct {
		name  string
		specs []string
		path  string
		want  int
	}{
		{name: "plain match", specs: []string{"logs/**"}, path: "/p/logs/a", want: 0},
		{name: "negated later", specs: []string{"logs/**", "!logs/keep"}, path: "/p/logs/keep", want: -1},
		{name: "negation does not hide other files", specs: []string{"logs/**", "!logs/keep"}, path: "/p/logs/a", want: 0},
		{name: "matched again after negation", specs: []string{"logs/**", "!logs/keep", "logs/keep"}, path: "/p/logs/keep", want: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var patterns []pathPattern
			for _, s := range tt.specs {
				p, err := compilePathPattern(s, anchors, false)
				require.NoError(t, err)
				patterns = append(patterns, p)
			}

			require.Equal(t, tt.want, matchList(patterns, tt.path))
		})
	}
}

func TestWindowsProblem(t *testing.T) {
	tests := []struct {
		path string
		want string
	}{
		{path: `C:\src\main.go`, want: ""},
		{path: `C:\src\..\main.go`, want: ""},
		{path: `\\server\share\a`, want: "network (UNC) and device paths are not allowed"},
		{path: `\\.\pipe\x`, want: "network (UNC) and device paths are not allowed"},
		{path: `C:\src\a.go::$DATA`, want: "alternate data streams are not allowed"},
		{path: `C:\src\COM1`, want: "Windows device names are not allowed"},
		{path: `C:\src\aux.c`, want: "Windows device names are not allowed"},
		{path: `C:\src\dir \a`, want: "path parts that end with a dot or a space are not allowed"},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			require.Equal(t, tt.want, windowsProblem(tt.path))
		})
	}
}

func TestBashPatternMatchWords(t *testing.T) {
	tests := []struct {
		spec     string
		words    []string
		wantWild []int
		wantOK   bool
	}{
		{spec: "go test *", words: []string{"go", "test"}, wantOK: true},
		{spec: "go test *", words: []string{"go", "test", "./...", "-v"}, wantWild: []int{2, 3}, wantOK: true},
		{spec: "go test *", words: []string{"go", "testify"}},
		{spec: "git log --format=*", words: []string{"git", "log", "--format=%H"}, wantWild: []int{2}, wantOK: true},
		{spec: "echo 'a*b'", words: []string{"echo", "a*b"}, wantOK: true},
		{spec: "echo 'a*b'", words: []string{"echo", "axb"}},
		{spec: "* --version", words: []string{"node", "--version"}, wantWild: []int{0}, wantOK: true},
	}
	for _, tt := range tests {
		t.Run(tt.spec, func(t *testing.T) {
			p, err := compileBashPattern(tt.spec)
			require.NoError(t, err)

			wild, ok := p.matchWords(tt.words)

			require.Equal(t, tt.wantOK, ok)
			require.Equal(t, tt.wantWild, wild)
		})
	}
}

func TestIsSensitive(t *testing.T) {
	tests := []struct {
		path string
		goos string
		want bool
	}{
		{path: "/p/.env", goos: "linux", want: true},
		{path: "/p/.env.production", goos: "linux", want: true},
		{path: "/p/.env.example", goos: "linux", want: false},
		{path: "/p/.ENV", goos: "darwin", want: true},
		{path: "/p/.ENV", goos: "linux", want: false},
		{path: "/p/credentialſ.json", goos: "darwin", want: true},
		{path: "/p/x.tfﬆate", goos: "darwin", want: true},
		{path: "/p/.git/config", goos: "linux", want: true},
		{path: "/p/certs/server.pem", goos: "linux", want: true},
		{path: "/p/id_rsa.pub", goos: "linux", want: false},
		{path: "/p/main.go", goos: "linux", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.goos+tt.path, func(t *testing.T) {
			require.Equal(t, tt.want, IsSensitive(tt.path, tt.goos))
		})
	}
}
