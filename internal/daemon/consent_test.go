//go:build !windows

package daemon

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/agentwire"
)

func openConsent(srv *Server, sess *managedSession, answers *[]string) {
	srv.raiseRequest(sess, agentwire.Request{RequestID: "claude_consent_1", Kind: agentwire.RequestQuestion, Title: "Consent", Question: "Consent?", AnswerType: agentwire.AnswerSingleChoice,
		Options: []agentwire.RequestOption{{ID: "option_1", Label: "No"}, {ID: "option_2", Label: "Yes"}}},
		func(_ context.Context, v agentlink.AnswerValue) error {
			*answers = append(*answers, v.OptionID)
			return nil
		})
}

func TestOnlyTheOwnerOfTheMachineConsents(t *testing.T) {
	tests := []struct {
		name, kind, owner, startedBy, by string
		wantErr                          error
		wantAnswers                      []string
	}{
		{name: "the owner of a laptop", kind: agentlink.KindLaptop, owner: "owner", by: "owner", wantAnswers: []string{"option_2"}},
		{name: "another person on a laptop", kind: agentlink.KindLaptop, owner: "owner", by: "other", wantErr: ErrInvalidAction},
		{name: "the owner of a server, for a session of another person", kind: agentlink.KindServer, owner: "owner", startedBy: "other", by: "owner", wantAnswers: []string{"option_2"}},
		{name: "the person who started the session on a server", kind: agentlink.KindServer, owner: "owner", startedBy: "other", by: "other", wantErr: ErrInvalidAction},
		{name: "another person, for a session that started at the server", kind: agentlink.KindServer, owner: "owner", by: "other", wantErr: ErrInvalidAction},
		{name: "an enrolment that names no owner", kind: agentlink.KindServer, startedBy: "other", by: "other", wantErr: ErrInvalidAction},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, host, store := newLinkTestServer(t)
			require.ErrorIs(t, store.Save(agentlink.Enrolment{Instance: testInstance, HostID: "h", Kind: tt.kind, OwnerUserID: tt.owner, Token: "t", ExpiresAt: time.Now().Add(time.Hour)}), nil)
			sess := startWaitingSession(t, srv, "work-1")
			require.ErrorIs(t, sess.journal.UpdateInfo(func(i *SessionInfo) { i.ShellOwner = tt.startedBy }), nil)
			var answers []string
			openConsent(srv, sess, &answers)

			err := host.Answer(t.Context(), "work-1", agentwire.Answer{SessionID: "r", RequestID: "claude_consent_1", Answer: agentlink.AnswerValue{OptionID: "option_2"}.RawAnswer(), Via: "web", By: tt.by})

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantAnswers, answers)
		})
	}
}

func TestOnlyTheOwnerOfTheMachineTypesAtTheConsent(t *testing.T) {
	asked := func(t *testing.T, srv *Server, sess *managedSession) { openConsent(srv, sess, new([]string)) }
	starts := func(t *testing.T, _ *Server, sess *managedSession) {
		require.ErrorIs(t, sess.journal.UpdateInfo(func(i *SessionInfo) { i.SkipPermissions = true }), nil)
	}
	tests := []struct {
		name    string
		prepare []func(*testing.T, *Server, *managedSession)
		by      string
		wantErr error
	}{
		{name: "another driver while the request is open", prepare: []func(*testing.T, *Server, *managedSession){asked}, by: "other", wantErr: ErrInvalidAction},
		{name: "the owner while the request is open", prepare: []func(*testing.T, *Server, *managedSession){asked}, by: "owner"},
		{name: "another driver while the screen shows the question", prepare: []func(*testing.T, *Server, *managedSession){
			func(t *testing.T, srv *Server, sess *managedSession) {
				hooks, err := srv.hookSocket()
				require.ErrorIs(t, err, nil)
				observer := hooks.observer("work-1")
				observer.resize(maxScreenCols, maxScreenRows)
				observer.output(claudeScreenOf(t, "screen-consent-2.1.358.txt"))
			}}, by: "other", wantErr: ErrInvalidAction},
		{name: "another driver before the question comes", prepare: []func(*testing.T, *Server, *managedSession){starts}, by: "other", wantErr: ErrInvalidAction},
		{name: "another driver after the consent was kept", prepare: []func(*testing.T, *Server, *managedSession){starts,
			func(_ *testing.T, srv *Server, _ *managedSession) { srv.rememberConsent(true) }}, by: "other"},
		{name: "another driver of a session with approvals", by: "other"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, host, store := newLinkTestServer(t)
			srv.agents = &store
			require.ErrorIs(t, store.Save(agentlink.Enrolment{Instance: testInstance, HostID: "h", Kind: agentlink.KindServer, OwnerUserID: "owner", Token: "t", ExpiresAt: time.Now().Add(time.Hour)}), nil)
			sess := startWaitingSession(t, srv, "work-1")
			for _, prepare := range tt.prepare {
				prepare(t, srv, sess)
			}
			require.ErrorIs(t, sess.journal.UpdateInfo(func(i *SessionInfo) { i.ShellOwner = "other" }), nil)
			code, _ := host.Command(t.Context(), "work-1", agentwire.Command{Kind: agentwire.CommandTakeover, Actor: agentwire.Actor{UserID: tt.by}})
			require.Empty(t, code)
			source, err := host.OpenPTY(t.Context(), "work-1", func([]byte) {})
			require.ErrorIs(t, err, nil)
			defer source.Close()

			require.ErrorIs(t, source.Input(agentwire.Actor{UserID: tt.by}, []byte("\x1b[B\r")), tt.wantErr)
		})
	}
}
