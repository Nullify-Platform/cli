package customcmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLoad(t *testing.T) {
	tests := []struct {
		name    string
		project map[string]string
		user    map[string]string
		want    []Command
		wantErr []error
	}{
		{name: "no folders give no commands"},
		{
			name:    "front matter gives the description and the hint",
			project: map[string]string{"fix-issue.md": "---\ndescription: Fix a finding\nargument-hint: <id> [priority]\n---\nFix finding $1 at priority $2.\n"},
			want: []Command{{Name: "fix-issue", Description: "Fix a finding", ArgumentHint: "<id> [priority]",
				Body: "Fix finding $1 at priority $2.", Scope: ScopeProject, Path: "project/fix-issue.md"}},
		},
		{
			name:    "a subfolder is a namespace and the first line is the description",
			user:    map[string]string{"frontend/component.md": "# Review a component\nReview $ARGUMENTS for XSS."},
			want:    []Command{{Name: "component", Namespace: "frontend", Description: "Review a component", Body: "# Review a component\nReview $ARGUMENTS for XSS.", Scope: ScopeUser, Path: "user/frontend/component.md"}},
			wantErr: nil,
		},
		{
			name:    "the project command wins over the user command of the same name",
			project: map[string]string{"scan.md": "project scan"},
			user:    map[string]string{"scan.md": "user scan"},
			want:    []Command{{Name: "scan", Description: "project scan", Body: "project scan", Scope: ScopeProject, Path: "project/scan.md"}},
			wantErr: []error{ErrDuplicate},
		},
		{
			name:    "bad names and bad front matter are reported",
			project: map[string]string{"bad name.md": "x", "broken.md": "---\ndescription: [\n---\nbody", "notes.txt": "ignored"},
			wantErr: []error{ErrBadName, ErrFrontMatter},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			writeFiles(t, filepath.Join(root, "project"), tt.project)
			writeFiles(t, filepath.Join(root, "user"), tt.user)

			got, errs := Load([]Dir{{Path: filepath.Join(root, "project"), Scope: ScopeProject}, {Path: filepath.Join(root, "user"), Scope: ScopeUser}})

			for i := range got {
				got[i].Path, _ = filepath.Rel(root, got[i].Path)
			}
			require.Equal(t, tt.want, got)
			require.Len(t, errs, len(tt.wantErr))
			for i, want := range tt.wantErr {
				require.ErrorIs(t, errs[i], want)
			}
		})
	}
}

func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, text := range files {
		path := filepath.Join(dir, name)
		require.ErrorIs(t, os.MkdirAll(filepath.Dir(path), 0o700), nil)
		require.ErrorIs(t, os.WriteFile(path, []byte(text), 0o600), nil)
	}
}

func TestExpand(t *testing.T) {
	tests := []struct {
		name string
		body string
		args string
		want string
	}{
		{name: "all arguments", body: "Review $ARGUMENTS now.", args: "api/users.go db.go", want: "Review api/users.go db.go now."},
		{name: "positional arguments", body: "Fix $1 at $2.", args: "123 high", want: "Fix 123 at high."},
		{name: "quotes keep spaces", body: "Title: $1; body: $2", args: `"SQL injection" 'in the users API'`, want: "Title: SQL injection; body: in the users API"},
		{name: "a missing argument is empty", body: "Fix $1 at [$2].", args: "123", want: "Fix 123 at []."},
		{name: "a dollar number in the arguments stays", body: "Estimate: $ARGUMENTS", args: "costs $5 and $1", want: "Estimate: costs $5 and $1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, Command{Body: tt.body}.Expand(tt.args))
		})
	}
}
