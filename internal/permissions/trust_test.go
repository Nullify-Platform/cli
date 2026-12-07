package permissions

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestTrust(t *testing.T) {
	const (
		homeFolder    = "Your home folder"
		holdsHome     = "A folder that holds your home folder"
		settingFolder = "Settings folder"
	)
	tests := []struct {
		name        string
		dirs        []string // created under home
		trusted     []string // folders passed to Trust first, relative to home
		check       string   // relative to home; "/" is the file system root
		wantRoot    string   // relative to home
		wantTrusted bool
		wantRefused string
	}{
		{name: "untrusted folder", dirs: []string{"src/app"}, check: "src/app", wantRoot: "src/app"},
		{name: "trusted folder", dirs: []string{"src/app"}, trusted: []string{"src/app"}, check: "src/app",
			wantRoot: "src/app", wantTrusted: true},
		{name: "sub folder of a repository uses the repository root", dirs: []string{"src/repo/.git", "src/repo/pkg/a"},
			trusted: []string{"src/repo"}, check: "src/repo/pkg/a", wantRoot: "src/repo", wantTrusted: true},
		{name: "child of a trusted folder is not trusted", dirs: []string{"src/app/sub"}, trusted: []string{"src/app"},
			check: "src/app/sub", wantRoot: "src/app/sub"},
		{name: "parent of a trusted folder is not trusted", dirs: []string{"src/app"}, trusted: []string{"src/app"},
			check: "src", wantRoot: "src"},
		{name: "home folder is refused", check: ".", wantRoot: ".", wantRefused: homeFolder},
		{name: "library folder is refused", dirs: []string{"Library/Application Support/x"},
			check: "Library/Application Support/x", wantRoot: "Library/Application Support/x", wantRefused: settingFolder},
		{name: "dot folder is refused", dirs: []string{".config/tool"}, check: ".config/tool", wantRoot: ".config/tool",
			wantRefused: settingFolder},
	}
	reasons := map[string]string{
		"":            "",
		homeFolder:    "Nullify does not run local tools in your home folder. Open a project folder instead.",
		holdsHome:     "Nullify does not run local tools in a folder that holds your home folder. Open a project folder instead.",
		settingFolder: "Nullify does not run local tools in application or settings folders. Open a project folder instead.",
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home, err := filepath.EvalSymlinks(t.TempDir())
			require.NoError(t, err)
			for _, d := range tt.dirs {
				require.NoError(t, os.MkdirAll(filepath.Join(home, d), 0o755))
			}
			for _, d := range tt.trusted {
				require.NoError(t, Trust(home, filepath.Join(home, d)))
			}

			got, err := CheckTrust(home, filepath.Join(home, tt.check))

			require.NoError(t, err)
			require.Equal(t, TrustStatus{
				Root:    filepath.Join(home, tt.wantRoot),
				Trusted: tt.wantTrusted,
				Refused: reasons[tt.wantRefused],
			}, got)
		})
	}
}

func TestTrustRefusesBroadFolders(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	tests := []struct {
		name    string
		dir     string
		wantErr error
	}{
		{name: "home", dir: home, wantErr: ErrTrustRefused},
		{name: "ancestor of home", dir: filepath.Dir(home), wantErr: ErrTrustRefused},
		{name: "file system root", dir: "/", wantErr: ErrTrustRefused},
		{name: "nullify folder", dir: filepath.Join(home, ".nullify"), wantErr: ErrTrustRefused},
		{name: "project", dir: filepath.Join(home, "work")},
	}
	require.NoError(t, os.MkdirAll(filepath.Join(home, ".nullify"), 0o700))
	require.NoError(t, os.MkdirAll(filepath.Join(home, "work"), 0o755))
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := Trust(home, tt.dir)

			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestTrustRefusalReasons(t *testing.T) {
	tests := []struct {
		name string
		home string
		root string
		fold bool
		want string
	}{
		{name: "root", home: "/home/u", root: "/", want: "Nullify does not run local tools in the top folder of a drive. Open a project folder instead."},
		{name: "ancestor", home: "/home/u", root: "/home", want: "Nullify does not run local tools in a folder that holds your home folder. Open a project folder instead."},
		{name: "project", home: "/home/u", root: "/home/u/src/x", want: ""},
		{name: "other user", home: "/home/u", root: "/home/v", want: ""},
		{name: "home in other letter case", home: "/Users/u", root: "/users/u", fold: true,
			want: "Nullify does not run local tools in your home folder. Open a project folder instead."},
		{name: "ancestor in other letter case", home: "/Users/u", root: "/USERS", fold: true,
			want: "Nullify does not run local tools in a folder that holds your home folder. Open a project folder instead."},
		{name: "library in other letter case", home: "/Users/u", root: "/USERS/u/library/Caches", fold: true,
			want: "Nullify does not run local tools in application or settings folders. Open a project folder instead."},
		{name: "letter case counts where the file system keeps it", home: "/home/u", root: "/home/U", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, trustRefusal(tt.home, tt.root, tt.fold))
		})
	}
}
