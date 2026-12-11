package history

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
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
