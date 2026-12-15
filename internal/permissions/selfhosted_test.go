package permissions

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSelfhostedDecisions(t *testing.T) {
	tests := []struct {
		name       string
		fixture    fixture
		change     bool
		want       Behavior
		wantReason string
	}{
		{name: "read runs", change: false, want: Allow},
		{name: "read runs in plan mode", fixture: fixture{mode: ModePlan}, want: Allow},
		{name: "change asks", change: true, want: Ask, wantReason: reasonSelfhostedChange},
		{name: "change asks in accept edits mode", fixture: fixture{mode: ModeAcceptEdits}, change: true, want: Ask,
			wantReason: reasonSelfhostedChange},
		{name: "change asks with a broad allow rule", fixture: fixture{user: map[string][]string{"allow": {"Bash", "Edit"}}},
			change: true, want: Ask, wantReason: reasonSelfhostedChange},
		{name: "plan mode denies a change", fixture: fixture{mode: ModePlan}, change: true, want: Deny, wantReason: planMessage},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, _ := loadFixture(t, tt.fixture)
			req := Request{Tool: ToolSelfhosted, Command: "upgrade", Change: tt.change}

			d, grant := e.Decide(context.Background(), "call-1", req)
			require.Equal(t, tt.want, d.Behavior)
			require.Equal(t, tt.wantReason, d.Reason)
			require.Empty(t, d.Suggestions)
			require.Equal(t, tt.want == Allow, grant != nil)
		})
	}
}

func TestSelfhostedApprovalGivesAGrant(t *testing.T) {
	e, _ := loadFixture(t, fixture{})
	req := Request{Tool: ToolSelfhosted, Command: "upgrade", Change: true}
	d, _ := e.Decide(context.Background(), "call-1", req)

	grant, err := e.Approve("call-1", req, d, nil)
	require.ErrorIs(t, err, nil)
	require.Equal(t, "call-1", grant.CallID())
}
