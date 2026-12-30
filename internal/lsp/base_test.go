package lsp

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBaseAsksAgainWhenGitGaveNoAnswer(t *testing.T) {
	tests := []struct {
		name  string
		first string
		want  bool
	}{
		{name: "git was stopped", first: "kill -9 $$", want: true},
		{name: "the commit does not have the file", first: "exit 128", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			git := filepath.Join(dir, "git")
			script := "#!/bin/sh\nif [ ! -e '" + dir + "/asked' ]; then : > '" + dir + "/asked'; " + tt.first + "; fi\necho text\n"
			require.NoError(t, os.WriteFile(git, []byte(script), 0o700))
			s := &Server{git: gitRunner{bin: git}}
			snap := snapshot{doc: &document{bases: map[string]base{}}}
			at := target{place: place{root: dir}, rel: "a.py"}

			_, first := s.base(t.Context(), snap, at, "0123")
			_, second := s.base(t.Context(), snap, at, "0123")

			require.False(t, first)
			require.Equal(t, tt.want, second)
		})
	}
}
