package cmd

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentlink"
)

func TestEnrolmentKindIsDecidedOnThisMachine(t *testing.T) {
	tests := []struct {
		name     string
		withCode bool
		tok      agentlink.HostToken
		wantKind string
		wantErr  error
	}{
		{name: "login enrols a laptop of its owner", withCode: false, tok: agentlink.HostToken{Kind: agentlink.KindLaptop, OwnerUserID: "user-owner"}, wantKind: agentlink.KindLaptop, wantErr: nil},
		{name: "login reply with no kind", withCode: false, tok: agentlink.HostToken{OwnerUserID: "user-owner"}, wantKind: agentlink.KindLaptop, wantErr: nil},
		{name: "login reply that names a server", withCode: false, tok: agentlink.HostToken{Kind: agentlink.KindServer, OwnerUserID: "user-owner"}, wantKind: "", wantErr: errEnrolKind},
		{name: "login reply with no owner", withCode: false, tok: agentlink.HostToken{Kind: agentlink.KindLaptop}, wantKind: "", wantErr: errEnrolKind},
		{name: "code enrols a server", withCode: true, tok: agentlink.HostToken{Kind: agentlink.KindServer}, wantKind: agentlink.KindServer, wantErr: nil},
		{name: "code reply that names a laptop", withCode: true, tok: agentlink.HostToken{Kind: agentlink.KindLaptop, OwnerUserID: "user-other"}, wantKind: "", wantErr: errEnrolKind},
		{name: "code reply that names a sandbox", withCode: true, tok: agentlink.HostToken{Kind: agentlink.KindSandbox}, wantKind: "", wantErr: errEnrolKind},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			kind, err := enrolmentKind(tc.withCode, tc.tok)
			require.ErrorIs(t, err, tc.wantErr)
			require.Equal(t, tc.wantKind, kind)
		})
	}
}
