package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNotices(t *testing.T) {
	tests := []struct {
		name    string
		listed  string
		want    []string
		wantErr error
	}{
		{name: "the licence of a module and of code inside it", listed: "example.com/a\tv1.0.0\tROOT/a\tROOT/a/internal/copied/deep\n",
			want: []string{"example.com/a v1.0.0", "--- LICENSE\n\nlicence of a\n", "--- internal/copied/COPYING.txt\n\nlicence of the copy\n"}},
		{name: "a package that the binary does not contain", listed: "example.com/a\tv1.0.0\tROOT/a\tROOT/a\n",
			want: []string{"example.com/a v1.0.0", "--- LICENSE\n\nlicence of a\n"}},
		{name: "our own module", listed: "github.com/nullify-platform/logger\tv1.0.0\tROOT/none\tROOT/none\n"},
		{name: "a module with only a Go file of that name", listed: "example.com/none\tv1.0.0\tROOT/none\tROOT/none\n", wantErr: errNoLicence},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			for file, content := range map[string]string{
				"a/LICENSE":                      "licence of a\n",
				"a/internal/copied/COPYING.txt":  "licence of the copy\n",
				"a/internal/copied/deep/code.go": "package deep\n",
				"none/license.go":                "package none\n",
			} {
				path := filepath.Join(root, filepath.FromSlash(file))
				require.ErrorIs(t, os.MkdirAll(filepath.Dir(path), 0o755), nil)
				require.ErrorIs(t, os.WriteFile(path, []byte(content), 0o644), nil)
			}
			modules := map[string]*module{}
			addPackages(modules, strings.ReplaceAll(tt.listed, "ROOT", root))

			text, err := notices(modules)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, len(tt.want)-min(len(tt.want), 1), strings.Count(string(text), "\n--- "))
			for _, want := range tt.want {
				require.Contains(t, string(text), want)
			}
		})
	}
}
