package agentlink

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentwire"
)

func TestAuthorizeChecksTheActorForEachHostKind(t *testing.T) {
	laptop := Enrolment{Kind: KindLaptop, OwnerUserID: "user-owner"}
	ownerless := Enrolment{Kind: KindLaptop}
	server := Enrolment{Kind: KindServer}
	sandbox := Enrolment{Kind: KindSandbox}
	owner := agentwire.Actor{UserID: "user-owner"}
	admin := agentwire.Actor{UserID: "user-admin"}
	nobody := agentwire.Actor{}

	tests := []struct {
		name   string
		e      Enrolment
		action string
		actor  agentwire.Actor
		want   string
	}{
		{name: "laptop owner sends a message", e: laptop, action: actMessage, actor: owner, want: ""},
		{name: "laptop admin sends a message", e: laptop, action: actMessage, actor: admin, want: AckUnauthorized},
		{name: "laptop admin answers a request", e: laptop, action: actAnswer, actor: admin, want: AckUnauthorized},
		{name: "laptop owner answers a request", e: laptop, action: actAnswer, actor: owner, want: ""},
		{name: "laptop admin views a stream", e: laptop, action: actStreamView, actor: admin, want: AckUnauthorized},
		{name: "laptop owner views a stream", e: laptop, action: actStreamView, actor: owner, want: ""},
		{name: "laptop admin types in a stream", e: laptop, action: actStreamInput, actor: admin, want: AckUnauthorized},
		{name: "laptop admin starts a session", e: laptop, action: actStart, actor: admin, want: AckUnauthorized},
		{name: "laptop admin cancels a session", e: laptop, action: actCancel, actor: admin, want: ""},
		{name: "laptop with no owner refuses its owner claim", e: ownerless, action: actMessage, actor: owner, want: AckUnauthorized},
		{name: "laptop with no owner lets an admin cancel", e: ownerless, action: actCancel, actor: admin, want: ""},
		{name: "server operator sends a message", e: server, action: actMessage, actor: admin, want: ""},
		{name: "server operator views a stream", e: server, action: actStreamView, actor: admin, want: ""},
		{name: "server operator answers a request", e: server, action: actAnswer, actor: admin, want: ""},
		{name: "server needs a named actor", e: server, action: actCancel, actor: nobody, want: AckUnauthorized},
		{name: "sandbox user sends a message", e: sandbox, action: actMessage, actor: admin, want: ""},
		{name: "sandbox needs a named actor", e: sandbox, action: actStreamView, actor: nobody, want: AckUnauthorized},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, authorize(tc.e, tc.action, tc.actor))
		})
	}
}
