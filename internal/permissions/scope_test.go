package permissions

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestScope(t *testing.T) {
	tests := []struct {
		name       string
		scope      string
		tool       ToolKind
		path       string
		want       Behavior
		wantReason string
	}{
		{name: "read in the scope is allowed", scope: "{root}/svc-a", tool: ToolRead, path: "svc-a/main.go",
			want: Allow, wantReason: "Reads inside the project folder are allowed."},
		{name: "read in the root but out of the scope asks", scope: "{root}/svc-a", tool: ToolRead, path: "svc-b/main.go",
			want: Ask, wantReason: reasonOutside},
		{name: "edit in the root but out of the scope asks", scope: "{root}/svc-a", tool: ToolEdit, path: "svc-b/main.go",
			want: Ask, wantReason: reasonProtected},
		{name: "no scope keeps the whole root", scope: "", tool: ToolRead, path: "svc-b/main.go",
			want: Allow, wantReason: "Reads inside the project folder are allowed."},
		{name: "a scope out of the root keeps the root", scope: "{home}/elsewhere", tool: ToolRead, path: "svc-b/main.go",
			want: Allow, wantReason: "Reads inside the project folder are allowed."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, fx := loadFixture(t, fixture{mode: ModeAcceptEdits, scope: tt.scope, files: map[string]string{
				"svc-a/main.go": "package a", "svc-b/main.go": "package b",
			}, dirs: []string{"{home}/elsewhere"}})

			d, _ := e.Decide(context.Background(), "c1", Request{Tool: tt.tool, Paths: []Access{fx.access(t, tt.path, tt.tool == ToolEdit)}})

			require.Equal(t, tt.want, d.Behavior)
			require.Equal(t, tt.wantReason, d.Reason)
		})
	}
}
