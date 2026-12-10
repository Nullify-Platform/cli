package permissions

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAddDir(t *testing.T) {
	tests := []struct {
		name       string
		dir        string
		wantErr    error
		tool       ToolKind
		path       string
		want       Behavior
		wantReason string
	}{
		{name: "read in the added folder is allowed", dir: "{home}/src/shared", tool: ToolRead, path: "{home}/src/shared/lib.go",
			want: Allow, wantReason: "Reads inside the project folder are allowed."},
		{name: "edit in the added folder follows accept edits", dir: "{home}/src/shared", tool: ToolEdit,
			path: "{home}/src/shared/lib.go", want: Allow, wantReason: "Accepted automatically in accept edits mode."},
		{name: "git folder of the added folder still asks", dir: "{home}/src/shared", tool: ToolEdit,
			path: "{home}/src/shared/.git/hooks/pre-commit", want: Ask, wantReason: reasonProtected},
		{name: "settings file of the added folder is denied", dir: "{home}/src/shared", tool: ToolEdit,
			path: "{home}/src/shared/.nullify/settings.json", want: Deny, wantReason: reasonSettingsFile},
		{name: "relative path from the working folder", dir: "../shared", tool: ToolRead, path: "{home}/src/shared/lib.go",
			want: Allow, wantReason: "Reads inside the project folder are allowed."},
		{name: "home folder is refused", dir: "{home}", wantErr: ErrInvalidDir, tool: ToolRead,
			path: "{home}/src/shared/lib.go", want: Ask, wantReason: reasonOutside},
		{name: "credential store is refused", dir: "{home}/.ssh", wantErr: ErrInvalidDir, tool: ToolRead,
			path: "{home}/src/shared/lib.go", want: Ask, wantReason: reasonOutside},
		{name: "a file is refused", dir: "{home}/src/shared/lib.go", wantErr: ErrInvalidDir, tool: ToolRead,
			path: "{home}/src/shared/lib.go", want: Ask, wantReason: reasonOutside},
		{name: "a missing folder is refused", dir: "{home}/src/missing", wantErr: ErrInvalidDir, tool: ToolRead,
			path: "{home}/src/shared/lib.go", want: Ask, wantReason: reasonOutside},
		{name: "a top folder is refused", dir: "/usr", wantErr: ErrInvalidDir, tool: ToolRead,
			path: "{home}/src/shared/lib.go", want: Ask, wantReason: reasonOutside},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, fx := loadFixture(t, fixture{mode: ModeAcceptEdits, files: map[string]string{
				"{home}/src/shared/lib.go": "package shared", "{home}/.ssh/id_rsa": "k",
				"{home}/src/shared/.git/hooks/pre-commit": "#!/bin/sh",
			}})

			err := e.AddDir(fx.expand(tt.dir))
			d, _ := e.Decide(context.Background(), "c1", Request{Tool: tt.tool, Paths: []Access{fx.access(t, tt.path, tt.tool == ToolEdit)}})

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, d.Behavior)
			require.Equal(t, tt.wantReason, d.Reason)
		})
	}
}
