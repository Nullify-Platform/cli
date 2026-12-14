package history

import (
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
	"golang.org/x/sync/errgroup"
)

func TestStore(t *testing.T) {
	tests := []struct {
		name    string
		adds    [][2]string
		project string
		want    []string
	}{
		{name: "a project with no history", project: "/a"},
		{name: "prompts come back oldest first", adds: [][2]string{{"/a", "one"}, {"/a", "two"}}, project: "/a", want: []string{"one", "two"}},
		{name: "each project has its own prompts", adds: [][2]string{{"/a", "one"}, {"/b", "two"}}, project: "/b", want: []string{"two"}},
		{name: "the same prompt twice in a row is kept once", adds: [][2]string{{"/a", "one"}, {"/a", "one"}}, project: "/a", want: []string{"one"}},
		{name: "a prompt that is too long is not saved", adds: [][2]string{{"/a", strings.Repeat("x", MaxPromptBytes+1)}}, project: "/a"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := New(t.TempDir())
			for _, add := range tt.adds {
				require.ErrorIs(t, s.Add(add[0], add[1]), nil)
			}

			got, err := s.Load(tt.project)

			require.ErrorIs(t, err, nil)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestStoreKeepsTheNewestPromptsInAPrivateFile(t *testing.T) {
	s := New(t.TempDir())
	for i := range MaxPrompts + 3 {
		require.ErrorIs(t, s.Add("/a", strings.Repeat("p", i+1)), nil)
	}

	got, err := s.Load("/a")
	info, statErr := os.Stat(s.path("/a"))

	require.ErrorIs(t, err, nil)
	require.ErrorIs(t, statErr, nil)
	require.Len(t, got, MaxPrompts)
	require.Equal(t, strings.Repeat("p", 4), got[0])
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

func TestMigrateHistoryAndRotatePages(t *testing.T) {
	s := New(t.TempDir())
	project := "/work"
	want := make([]string, MaxPrompts)
	for i := range want {
		want[i] = strconv.Itoa(i)
	}
	old, err := json.Marshal(file{Project: project, Prompts: want})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(s.path(project), old, 0o600))
	got, err := s.Load(project)
	require.NoError(t, err)
	require.Equal(t, want, got)

	for i := range MaxPrompts + 1 {
		prompt := strconv.Itoa(i + MaxPrompts)
		want = append(want[1:], prompt)
		require.NoError(t, s.Add(project, prompt))
		require.NoError(t, s.Add(project, prompt))
	}
	got, err = New(s.dir).Load(project)
	require.NoError(t, err)
	require.Equal(t, want, got)

	files, err := os.ReadDir(s.dir)
	require.NoError(t, err)
	require.Len(t, files, pageCount+1)
	head, err := readHead(s.path(project), project)
	require.NoError(t, err)
	require.Len(t, head.Prompts, 1)
	require.Len(t, head.Oldest, promptsPerPage-1)
}

func TestHistoryEscapedPrompts(t *testing.T) {
	s := New(t.TempDir())
	prompt := strings.Repeat("<", MaxPromptBytes-1)
	var want []string
	for i := range promptsPerPage + 1 {
		text := prompt + string(rune('a'+i))
		require.NoError(t, s.Add("/p", text))
		want = append(want, text)
	}
	got, err := s.Load("/p")
	require.NoError(t, err)
	require.Equal(t, want, got)
}

func TestHistoryRejectsInvalidPrompts(t *testing.T) {
	tests := []struct {
		name    string
		prompts []string
	}{
		{name: "too many", prompts: make([]string, MaxPrompts+1)},
		{name: "too long", prompts: []string{strings.Repeat("x", MaxPromptBytes+1)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := New(t.TempDir())
			data, err := json.Marshal(file{Project: "/a", Prompts: tt.prompts})
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(s.path("/a"), data, 0o600))
			_, err = s.Load("/a")
			require.ErrorIs(t, err, ErrTooLarge)
			require.ErrorIs(t, s.Add("/a", "new"), ErrTooLarge)
		})
	}
}

func TestConcurrentStores(t *testing.T) {
	defer goleak.VerifyNone(t)
	dir := t.TempDir()
	var group errgroup.Group
	var want []string
	for i := range promptsPerPage + 2 {
		text := strconv.Itoa(i)
		want = append(want, text)
		group.Go(func() error {
			return New(dir).Add("/a", text)
		})
	}
	require.NoError(t, group.Wait())
	got, err := New(dir).Load("/a")
	require.NoError(t, err)
	require.ElementsMatch(t, want, got)
}

func TestHistoryRotationFailurePreservesHead(t *testing.T) {
	s := New(t.TempDir())
	want := make([]string, promptsPerPage)
	for i := range want {
		want[i] = strconv.Itoa(i)
		require.NoError(t, s.Add("/a", want[i]))
	}
	require.NoError(t, os.Mkdir(pagePath(s.path("/a"), 0), 0o700))
	require.Error(t, s.Add("/a", "new"))
	got, err := s.Load("/a")
	require.NoError(t, err)
	require.Equal(t, want, got)
}

func BenchmarkAddToFullHistory(b *testing.B) {
	for _, size := range []int{64, MaxPromptBytes} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			s := New(b.TempDir())
			prompt := strings.Repeat("x", size-1)
			for i := range MaxPrompts {
				require.NoError(b, s.Add("/a", prompt+strconv.Itoa(i%2)))
			}
			b.ReportAllocs()
			i := 0
			for b.Loop() {
				if err := s.Add("/a", prompt+strconv.Itoa(i%2)); err != nil {
					b.Fatal(err)
				}
				i++
			}
		})
	}
}
