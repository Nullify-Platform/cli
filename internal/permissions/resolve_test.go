package permissions

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestResolvePath(t *testing.T) {
	tests := []struct {
		name    string
		fixture fixture
		path    string
		want    string
		wantErr error
	}{
		{name: "a dot dot after a link goes to the parent of the link target",
			fixture: fixture{dirs: []string{"a/b", "c"}, symlinks: map[string]string{"c/l": "{root}/a/b"}},
			path:    "{root}/c/l/../x", want: "{root}/a/x"},
		{name: "a link to the parent folder and a dot dot leave the project",
			fixture: fixture{symlinks: map[string]string{"l": ".."}},
			path:    "{root}/l/../.config/gh/hosts.yml", want: "{home}/.config/gh/hosts.yml"},
		{name: "a missing folder and a dot dot stay where the kernel reads them",
			fixture: fixture{dirs: []string{"a"}},
			path:    "{root}/a/missing/../x", want: "{root}/a/x"},
		{name: "a path that ends with a separator", fixture: fixture{dirs: []string{"a"}},
			path: "{root}/a/", want: "{root}/a"},
		{name: "a broken link", fixture: fixture{symlinks: map[string]string{"dangling": "{root}/missing/x"}},
			path: "{root}/dangling", wantErr: ErrUnresolvablePath},
		{name: "a broken link with a separator at the end", fixture: fixture{symlinks: map[string]string{"dangling": "{root}/missing/x"}},
			path: "{root}/dangling/", wantErr: ErrUnresolvablePath},
		{name: "a broken link before a dot dot", fixture: fixture{symlinks: map[string]string{"dangling": "{root}/missing/x"}},
			path: "{root}/dangling/../y", wantErr: ErrUnresolvablePath},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fx := newFixture(t, tt.fixture)

			got, err := ResolvePath(fx.expand(tt.path))

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, fx.expand(tt.want), got)
		})
	}
}
