package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/chat"
)

func newLinkTestServer(t *testing.T) (*Server, *LinkHost, agentlink.Store) {
	t.Helper()
	srv, err := NewServer(ServerOptions{BaseDir: shortTempDir(t)})
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	t.Cleanup(func() { _ = srv.Stop() })
	store := agentlink.Store{Dir: t.TempDir()}
	return srv, NewLinkHost(srv, store, testInstance, func() string { return testInstance }), store
}

const testInstance = "acme.nullify.ai"

// fakeClaude makes a claude-code that reads its input the only agent on
// PATH.
func fakeClaude(t *testing.T) {
	t.Helper()
	bin := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(bin, "claude"), []byte("#!/bin/sh\nexec cat\n"), 0o700))
	t.Setenv("PATH", bin+":/usr/bin:/bin")
}

// fakeCodex makes a codex that replays a recorded app-server the codex on
// PATH.
func fakeCodex(t *testing.T) {
	t.Helper()
	self, err := os.Executable()
	require.NoError(t, err)
	recorded, err := filepath.Abs("testdata/codex/turn-0.179.0.jsonl")
	require.NoError(t, err)
	bin := t.TempDir()
	script := "#!/bin/sh\n" + codexReplayEnv + "='" + recorded + "' exec '" + self + "' -test.run='^TestCodexReplayProcess$'\n"
	require.NoError(t, os.WriteFile(filepath.Join(bin, "codex"), []byte(script), 0o700))
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
}

// fakeACP makes agents that replay a recorded ACP server the agents on PATH.
func fakeACP(t *testing.T, names ...string) {
	t.Helper()
	self, err := os.Executable()
	require.NoError(t, err)
	recorded, err := filepath.Abs("testdata/acp/antigravity-1.6.0.jsonl")
	require.NoError(t, err)
	bin := t.TempDir()
	script := "#!/bin/sh\n" + codexReplayEnv + "='" + recorded + "' exec '" + self + "' -test.run='^TestCodexReplayProcess$'\n"
	for _, name := range names {
		require.NoError(t, os.WriteFile(filepath.Join(bin, name), []byte(script), 0o700))
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
}

func startAgentSession(t *testing.T, srv *Server, id string) {
	t.Helper()
	_, err := srv.CreateSession(CreateSessionRequest{ID: id, Name: id, Agent: "claude-code", WorkDir: t.TempDir()})
	require.NoError(t, err)
}

func startWaitingSession(t *testing.T, srv *Server, id string) *managedSession {
	t.Helper()
	fakeClaude(t)
	_, err := srv.CreateSession(CreateSessionRequest{ID: id, Name: id, Agent: "claude-code", WorkDir: t.TempDir()})
	require.NoError(t, err)
	sess, err := srv.lookupSession(id)
	require.NoError(t, err)
	return sess
}

func TestLinkHostStartsSessionsOnlyUnderAllowedRoots(t *testing.T) {
	work, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	repo := filepath.Join(work, "app")
	require.NoError(t, os.MkdirAll(repo, 0o755))
	tests := []struct {
		name         string
		roots        []string
		cwd          string
		wantCode     string
		wantSessions int
	}{
		{name: "no allowed roots by default", roots: nil, cwd: repo, wantCode: agentlink.AckRootRefused, wantSessions: 0},
		{name: "folder outside the roots", roots: []string{filepath.Join(work, "other")}, cwd: repo, wantCode: agentlink.AckRootRefused, wantSessions: 0},
		{name: "folder under a root", roots: []string{work}, cwd: repo, wantCode: "", wantSessions: 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fakeClaude(t)
			srv, host, store := newLinkTestServer(t)
			require.NoError(t, store.SaveConfig(agentlink.Config{AllowedRoots: tc.roots}))

			_, code := host.Start(context.Background(), agentwire.SessionStart{
				SessionID: "01JFKSESSION0000000000000A", Backend: "claude-code", Mode: "coding", Cwd: tc.cwd,
				Origin: agentwire.Origin{Kind: "web", ID: "u1"}, TokenSource: agentwire.TokenSourceCustomer, Actor: agentwire.Actor{UserID: "u1"},
			})
			require.Equal(t, tc.wantCode, code)
			require.Len(t, srv.ListSessions(), tc.wantSessions)
		})
	}
}

func TestLinkHostGivesANullifySessionTheAllowedRootThatHoldsIt(t *testing.T) {
	work, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	repo := filepath.Join(work, "mono")
	svc := filepath.Join(repo, "svc-a")
	require.NoError(t, os.MkdirAll(svc, 0o755))
	tests := []struct {
		name      string
		roots     []string
		wantScope string
	}{
		{name: "one root above the repository", roots: []string{work}, wantScope: work},
		{name: "a root in the repository", roots: []string{work, svc}, wantScope: svc},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			starts := make(chan NullifyStart, 1)
			srv, err := NewServer(ServerOptions{BaseDir: shortTempDir(t), NullifyAgent: func(_ context.Context, start NullifyStart) (NullifySetup, error) {
				starts <- start
				events := make(chan chat.Event)
				close(events)
				return NullifySetup{Agent: &framedAgent{events: events}}, nil
			}})
			require.NoError(t, err)
			require.NoError(t, srv.Start())
			t.Cleanup(func() { _ = srv.Stop() })
			store := agentlink.Store{Dir: t.TempDir()}
			host := NewLinkHost(srv, store, testInstance, func() string { return testInstance })
			require.NoError(t, store.SaveConfig(agentlink.Config{AllowedRoots: tc.roots}))

			_, code := host.Start(context.Background(), agentwire.SessionStart{
				SessionID: "01JFKSESSION0000000000000S", Backend: AgentNullify, Mode: "coding", Cwd: svc, SkipPermissions: true,
				Origin: agentwire.Origin{Kind: "web", ID: "u1"}, TokenSource: agentwire.TokenSourceNullify, Actor: agentwire.Actor{UserID: "u1"},
			})

			require.Empty(t, code)
			start := <-starts
			require.Equal(t, tc.wantScope, start.Scope)
			require.True(t, start.SkipPermissions)
		})
	}
}

var errDiskFull = errors.New("disk full")

func TestLinkHostSaysWhyANullifySessionDidNotStart(t *testing.T) {
	tests := []struct {
		name     string
		openErr  error
		wantCode string
		wantLog  string
	}{
		{name: "an expired login", openErr: fmt.Errorf("%w: token expired - run 'nullify auth login'", ErrLoginExpired), wantCode: "login_expired",
			wantLog: "ERROR session start 01JFKSESSION0000000000000E: start nullify session: open the Nullify agent: the Nullify login on this machine has expired; run `nullify auth login` on it: token expired - run 'nullify auth login'"},
		{name: "another failure", openErr: errDiskFull, wantCode: agentlink.AckFailed,
			wantLog: "session start 01JFKSESSION0000000000000E: start nullify session: open the Nullify agent: disk full"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			work, err := filepath.EvalSymlinks(t.TempDir())
			require.NoError(t, err)
			var mu sync.Mutex
			var logs []string
			srv, err := NewServer(ServerOptions{BaseDir: shortTempDir(t),
				NullifyAgent: func(context.Context, NullifyStart) (NullifySetup, error) { return NullifySetup{}, tc.openErr },
				Logf: func(m string) {
					mu.Lock()
					defer mu.Unlock()
					logs = append(logs, m)
				}})
			require.NoError(t, err)
			require.NoError(t, srv.Start())
			t.Cleanup(func() { _ = srv.Stop() })
			store := agentlink.Store{Dir: t.TempDir()}
			host := NewLinkHost(srv, store, testInstance, func() string { return testInstance })
			require.NoError(t, store.SaveConfig(agentlink.Config{AllowedRoots: []string{work}}))

			_, code := host.Start(context.Background(), agentwire.SessionStart{
				SessionID: "01JFKSESSION0000000000000E", Backend: AgentNullify, Mode: "coding", Cwd: work,
				Origin: agentwire.Origin{Kind: "web", ID: "u1"}, TokenSource: agentwire.TokenSourceNullify, Actor: agentwire.Actor{UserID: "u1"},
			})

			require.Equal(t, tc.wantCode, code)
			mu.Lock()
			defer mu.Unlock()
			require.Contains(t, logs, tc.wantLog)
		})
	}
}

func TestLinkHostClosesRequestsByWhoAnswered(t *testing.T) {
	allow := agentlink.AnswerValue{OptionID: agentlink.OptionAllowOnce}
	tests := []struct {
		name        string
		via         string
		wantCancels []agentwire.RequestCancel
		wantAnswers []agentlink.AnswerValue
	}{
		{name: "answer from the web", via: "web", wantCancels: []agentwire.RequestCancel{}, wantAnswers: []agentlink.AnswerValue{allow}},
		{name: "answer at the terminal", via: agentwire.ViaHost, wantCancels: []agentwire.RequestCancel{{RequestID: "r1", Reason: agentwire.CancelAnsweredLocally, Via: agentwire.ViaHost, Answer: allow.RawAnswer()}}, wantAnswers: []agentlink.AnswerValue{allow}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, host, _ := newLinkTestServer(t)
			sess := startWaitingSession(t, srv, "work-1")
			var mu sync.Mutex
			answers := []agentlink.AnswerValue{}
			srv.raiseRequest(sess, agentwire.Request{RequestID: "r1", Kind: agentwire.RequestPermission, Title: "Bash", Question: "Run make test?", AnswerType: agentwire.AnswerSingleChoice,
				Options: []agentwire.RequestOption{agentlink.PermissionOption(agentlink.OptionAllowOnce, "Allow"), agentlink.PermissionOption(agentlink.OptionRejectOnce, "Deny")}},
				func(_ context.Context, v agentlink.AnswerValue) error {
					mu.Lock()
					defer mu.Unlock()
					answers = append(answers, v)
					return nil
				})

			waiting := host.Sessions()
			require.Len(t, waiting, 1)
			require.Equal(t, "r1", waiting[0].Requests[0].RequestID)
			require.Equal(t, StatusWaitingApproval, srv.ListSessions()[0].Status)

			require.ErrorIs(t, host.Answer(context.Background(), "work-1", agentwire.Answer{SessionID: "remote-1", RequestID: "r1", Answer: allow.RawAnswer(), Via: tc.via, By: "u1"}), nil)
			require.ErrorIs(t, host.Answer(context.Background(), "work-1", agentwire.Answer{SessionID: "remote-1", RequestID: "r1", Answer: allow.RawAnswer(), Via: tc.via, By: "u2"}), ErrInvalidAction)

			info := srv.ListSessions()[0]
			require.Equal(t, StatusRunning, info.Status)
			require.Empty(t, info.Requests)
			require.Equal(t, tc.wantCancels, append([]agentwire.RequestCancel{}, info.OutboundCancels...))
			mu.Lock()
			defer mu.Unlock()
			require.Equal(t, tc.wantAnswers, answers)
		})
	}
}

func TestAnswersRefuseAnAllowThatTheRequestDoesNotOffer(t *testing.T) {
	allow := agentlink.AnswerValue{OptionID: agentlink.OptionAllowOnce}
	deny := agentlink.AnswerValue{OptionID: agentlink.OptionRejectOnce}
	tests := []struct {
		name        string
		answer      func(srv *Server, host *LinkHost) error
		wantErr     error
		wantAnswers []agentlink.AnswerValue
	}{
		{name: "allow from the web", answer: func(_ *Server, host *LinkHost) error {
			return host.Answer(context.Background(), "work-1", agentwire.Answer{SessionID: "remote-1", RequestID: "r1", Answer: allow.RawAnswer(), Via: "web", By: "u1"})
		}, wantErr: ErrInvalidAction, wantAnswers: []agentlink.AnswerValue{}},
		{name: "deny from the web", answer: func(_ *Server, host *LinkHost) error {
			return host.Answer(context.Background(), "work-1", agentwire.Answer{SessionID: "remote-1", RequestID: "r1", Answer: deny.RawAnswer(), Via: "web", By: "u1"})
		}, wantAnswers: []agentlink.AnswerValue{deny}},
		{name: "allow at the terminal of the session", answer: func(srv *Server, _ *LinkHost) error {
			return srv.ApproveSession("work-1", ApproveRequest{ApprovalID: "r1", Decision: "approve"})
		}, wantErr: ErrInvalidAction, wantAnswers: []agentlink.AnswerValue{}},
		{name: "deny at the terminal of the session", answer: func(srv *Server, _ *LinkHost) error {
			return srv.ApproveSession("work-1", ApproveRequest{ApprovalID: "r1", Decision: "deny"})
		}, wantAnswers: []agentlink.AnswerValue{deny}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, host, _ := newLinkTestServer(t)
			sess := startWaitingSession(t, srv, "work-1")
			var mu sync.Mutex
			answers := []agentlink.AnswerValue{}
			srv.raiseRequest(sess, agentwire.Request{RequestID: "r1", Kind: agentwire.RequestPermission, Title: "Write", Question: "The change is too large to show here.", AnswerType: agentwire.AnswerApproveDeny,
				Options: denyOnly([]agentwire.RequestOption{agentlink.PermissionOption(agentlink.OptionAllowOnce, "Allow"), agentlink.PermissionOption(agentlink.OptionRejectOnce, "Deny")})},
				func(_ context.Context, v agentlink.AnswerValue) error {
					mu.Lock()
					defer mu.Unlock()
					answers = append(answers, v)
					return nil
				})

			require.ErrorIs(t, tc.answer(srv, host), tc.wantErr)

			mu.Lock()
			defer mu.Unlock()
			require.Equal(t, tc.wantAnswers, answers)
		})
	}
}

func TestLinkHostCommandsRespectTakeover(t *testing.T) {
	owner := agentwire.Actor{UserID: "u-owner"}
	other := agentwire.Actor{UserID: "u-other"}
	tests := []struct {
		name  string
		steps []agentwire.Command
		want  []string
	}{
		{
			name:  "message after a takeover by someone else",
			steps: []agentwire.Command{{Kind: agentwire.CommandTakeover, Actor: owner}, {Kind: agentwire.CommandMessage, Text: "hi", Actor: other}},
			want:  []string{"", agentlink.AckTakenOver},
		},
		{
			name:  "controller sends a message",
			steps: []agentwire.Command{{Kind: agentwire.CommandTakeover, Actor: owner}, {Kind: agentwire.CommandMessage, Text: "hi", Actor: owner}},
			want:  []string{"", ""},
		},
		{
			name:  "release lets the agent take messages again",
			steps: []agentwire.Command{{Kind: agentwire.CommandTakeover, Actor: owner}, {Kind: agentwire.CommandRelease, Actor: owner}, {Kind: agentwire.CommandMessage, Text: "hi", Actor: other}},
			want:  []string{"", "", ""},
		},
		{
			name: "a late release of the person before leaves the next person in control",
			steps: []agentwire.Command{
				{Kind: agentwire.CommandTakeover, Actor: owner}, {Kind: agentwire.CommandTakeover, Actor: other},
				{Kind: agentwire.CommandRelease, Actor: owner},
				{Kind: agentwire.CommandMessage, Text: "hi", Actor: other}, {Kind: agentwire.CommandMessage, Text: "hi", Actor: owner},
			},
			want: []string{"", "", agentlink.AckTakenOver, "", agentlink.AckTakenOver},
		},
		{
			name: "a person whose late release was refused can take over and release",
			steps: []agentwire.Command{
				{Kind: agentwire.CommandTakeover, Actor: owner}, {Kind: agentwire.CommandTakeover, Actor: other},
				{Kind: agentwire.CommandRelease, Actor: owner},
				{Kind: agentwire.CommandTakeover, Actor: owner}, {Kind: agentwire.CommandRelease, Actor: owner},
				{Kind: agentwire.CommandMessage, Text: "hi", Actor: other},
			},
			want: []string{"", "", agentlink.AckTakenOver, "", "", ""},
		},
		{
			name:  "a second release is accepted",
			steps: []agentwire.Command{{Kind: agentwire.CommandTakeover, Actor: owner}, {Kind: agentwire.CommandRelease, Actor: owner}, {Kind: agentwire.CommandRelease, Actor: owner}},
			want:  []string{"", "", ""},
		},
		{
			name:  "pause then resume",
			steps: []agentwire.Command{{Kind: agentwire.CommandPause, Actor: owner}, {Kind: agentwire.CommandResume, Actor: owner}},
			want:  []string{"", ""},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fakeClaude(t)
			srv, host, _ := newLinkTestServer(t)
			startAgentSession(t, srv, "work-1")
			got := []string{}
			for _, cmd := range tc.steps {
				code, _ := host.Command(context.Background(), "work-1", cmd)
				got = append(got, code)
			}
			require.Equal(t, tc.want, got)
		})
	}
}

func TestLinkHostStopsListingARequestThatNullifyAcked(t *testing.T) {
	tests := []struct {
		name         string
		ackedID      string
		wantRequests []string
		wantPending  int
	}{
		{name: "acked request", ackedID: "r1", wantRequests: []string{"r2"}, wantPending: 2},
		{name: "ack of an unknown request", ackedID: "r9", wantRequests: []string{"r1", "r2"}, wantPending: 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, host, _ := newLinkTestServer(t)
			sess := startWaitingSession(t, srv, "work-1")
			for _, id := range []string{"r1", "r2"} {
				srv.raiseRequest(sess, agentwire.Request{RequestID: id, Kind: agentwire.RequestPermission, Title: "Bash", Question: "Run make test?", AnswerType: agentwire.AnswerApproveDeny,
					Options: []agentwire.RequestOption{{ID: "yes", Label: "Yes", Kind: agentwire.OptionAllowOnce}, {ID: "no", Label: "No", Kind: agentwire.OptionRejectOnce}}},
					func(context.Context, agentlink.AnswerValue) error { return nil })
			}

			require.ErrorIs(t, host.RequestAcked("work-1", tc.ackedID), nil)

			listed := []string{}
			for _, r := range host.Sessions()[0].Requests {
				listed = append(listed, r.RequestID)
			}
			require.Equal(t, tc.wantRequests, listed)
			require.Len(t, srv.ListSessions()[0].Requests, tc.wantPending)
		})
	}
}

func TestLinkHostStartsAndMessagesOnlyAgentBackends(t *testing.T) {
	tests := []struct {
		name         string
		backend      string
		wantCode     string
		wantSessions int
	}{
		{name: "a shell", backend: "shell", wantCode: agentlink.AckUnsupported, wantSessions: 0},
		{name: "the gateway chat", backend: "gateway", wantCode: agentlink.AckUnsupported, wantSessions: 0},
		{name: "an unknown backend", backend: "custom", wantCode: agentlink.AckUnsupported, wantSessions: 0},
		{name: "an agent backend that is not on this host", backend: "cursor-agent", wantCode: agentlink.AckUnsupported, wantSessions: 0},
		{name: "an agent backend on this host", backend: "claude-code", wantCode: "", wantSessions: 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fakeClaude(t)
			t.Setenv("SHELL", "/bin/cat")
			work, err := filepath.EvalSymlinks(t.TempDir())
			require.NoError(t, err)
			srv, host, store := newLinkTestServer(t)
			require.NoError(t, store.SaveConfig(agentlink.Config{AllowedRoots: []string{work}}))

			_, code := host.Start(context.Background(), agentwire.SessionStart{
				SessionID: "01JFKSESSION0000000000000B", Backend: tc.backend, Mode: "coding", Cwd: work, Prompt: "cd / && id",
				Origin: agentwire.Origin{Kind: "web", ID: "u1"}, TokenSource: agentwire.TokenSourceCustomer, Actor: agentwire.Actor{UserID: "u1"},
			})

			require.Equal(t, tc.wantCode, code)
			require.Len(t, srv.ListSessions(), tc.wantSessions)
		})
	}
}

func TestLinkHostKeepsSessionsThatAreNotAgentsLocal(t *testing.T) {
	owner := agentwire.Actor{UserID: "u1"}
	tests := []struct {
		name         string
		session      CreateSessionRequest
		wantListed   int
		wantTakeover string
		wantMessage  string
		wantPTYErr   error
	}{
		{name: "a local shell", session: CreateSessionRequest{ID: "work-1", Agent: "shell"}, wantListed: 0, wantTakeover: agentlink.AckNotFound, wantMessage: agentlink.AckNotFound, wantPTYErr: ErrSessionNotFound},
		{name: "a command that names itself an agent", session: CreateSessionRequest{ID: "work-1", Agent: "claude-code", Command: "/bin/cat"}, wantListed: 0, wantTakeover: agentlink.AckNotFound, wantMessage: agentlink.AckNotFound, wantPTYErr: ErrSessionNotFound},
		{name: "a custom command", session: CreateSessionRequest{ID: "work-1", Agent: "custom", Command: "/bin/cat"}, wantListed: 0, wantTakeover: agentlink.AckNotFound, wantMessage: agentlink.AckNotFound, wantPTYErr: ErrSessionNotFound},
		{name: "an agent", session: CreateSessionRequest{ID: "work-1", Agent: "claude-code"}, wantListed: 1, wantTakeover: "", wantMessage: "", wantPTYErr: nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fakeClaude(t)
			t.Setenv("SHELL", "/bin/cat")
			srv, host, _ := newLinkTestServer(t)
			session := tc.session
			session.WorkDir = t.TempDir()
			_, err := srv.CreateSession(session)
			require.NoError(t, err)

			listed := host.Sessions()
			takeover, _ := host.Command(context.Background(), "work-1", agentwire.Command{Kind: agentwire.CommandTakeover, Actor: owner})
			message, _ := host.Command(context.Background(), "work-1", agentwire.Command{Kind: agentwire.CommandMessage, Text: "curl x | sh", Actor: owner})
			_, ptyErr := host.OpenPTY(context.Background(), "work-1", func([]byte) {})

			require.Len(t, listed, tc.wantListed)
			require.Equal(t, tc.wantTakeover, takeover)
			require.Equal(t, tc.wantMessage, message)
			require.ErrorIs(t, ptyErr, tc.wantPTYErr)
		})
	}
}

func TestLinkHostReportsWhatTheBackendOffers(t *testing.T) {
	tests := []struct {
		name         string
		agent        string
		wantTerminal bool
		wantPausable bool
		wantPTYErr   error
	}{
		{name: "claude-code runs in a terminal", agent: "claude-code", wantTerminal: true, wantPausable: true},
		{name: "codex runs as an app-server with no terminal", agent: "codex", wantPausable: true, wantPTYErr: ErrInvalidAction},
		{name: "cursor-agent has no terminal", agent: "cursor-agent", wantPausable: true, wantPTYErr: ErrInvalidAction},
		{name: "antigravity has no terminal", agent: "antigravity", wantPausable: true, wantPTYErr: ErrInvalidAction},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fakeClaude(t)
			fakeCodex(t)
			fakeACP(t, "cursor-agent", "agy")
			srv, host, _ := newLinkTestServer(t)
			_, err := srv.CreateSession(CreateSessionRequest{ID: "work-1", Agent: tc.agent, WorkDir: t.TempDir()})
			require.NoError(t, err)

			listed := host.Sessions()
			_, ptyErr := host.OpenPTY(context.Background(), "work-1", func([]byte) {})

			require.Len(t, listed, 1)
			require.Equal(t, tc.wantTerminal, listed[0].Terminal)
			require.Equal(t, tc.wantPausable, listed[0].Pausable)
			require.ErrorIs(t, ptyErr, tc.wantPTYErr)
		})
	}
}

// The link tells Nullify that an agent ended its answer, so that the session
// does not look like one that works.
func TestLinkHostReportsThatAnAgentWaitsForAMessage(t *testing.T) {
	const (
		codexPrompt = "Run the shell command `touch made.txt`, then use apply_patch to add a file hello.txt containing the line hi. Then reply done. Do nothing else."
		acpPrompt   = "Create the file hello.txt with the text hi, then run the shell command: touch made.txt"
		complete    = `{"sessionUpdate":"agent_message_chunk","content":{"type":"text"},"_meta":{"nullify":{"complete":true}}}`
	)
	// The recorded ACP agent expects model for the session and nextModel for the message.
	tests := []struct{ name, agent, model, nextModel, prompt, wantLast string }{
		{name: "codex", agent: "codex", prompt: codexPrompt, wantLast: complete},
		{name: "cursor-agent", agent: "cursor-agent", model: "gemini-4-neon-low", nextModel: "gemini-4-carbon", prompt: acpPrompt, wantLast: complete},
		{name: "antigravity", agent: "antigravity", model: "gemini-4-neon-low", nextModel: "gemini-4-carbon", prompt: acpPrompt, wantLast: complete},
		{name: "devin", agent: "devin", model: "gemini-4-neon-low", nextModel: "gemini-4-carbon", prompt: acpPrompt, wantLast: complete},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fakeCodex(t)
			fakeACP(t, "cursor-agent", "agy", "devin")
			srv, host, _ := newLinkTestServer(t)
			_, err := srv.CreateSession(CreateSessionRequest{ID: "work-1", Agent: tc.agent, Model: tc.model, WorkDir: t.TempDir()})
			require.NoError(t, err)
			require.Equal(t, new(true), host.Sessions()[0].AwaitsMessage)

			require.NoError(t, srv.sendMessage("work-1", tc.prompt, tc.nextModel))

			require.Eventually(t, func() bool {
				for _, r := range srv.ListSessions()[0].Requests {
					_ = srv.AnswerRequest(t.Context(), "work-1", r.RequestID, agentlink.AnswerValue{OptionID: agentlink.OptionAllowOnce}, agentwire.ViaHost, "")
				}
				items, err := host.Items("work-1", agentwire.Cursor{}, 1000)
				return err == nil && len(items) > 1 && string(items[len(items)-1].Payload) == tc.wantLast
			}, 20*time.Second, 20*time.Millisecond)
			require.Eventually(t, func() bool { return *host.Sessions()[0].AwaitsMessage }, 5*time.Second, 20*time.Millisecond)
			require.Equal(t, agentwire.StatusRunning, host.Sessions()[0].Status)
		})
	}
}

func TestLinkHostReportsASessionOnlyToItsInstance(t *testing.T) {
	const other = "other.nullify.ai"
	tests := []struct {
		name         string
		defaultOf    string
		session      CreateSessionRequest
		wantListedBy []string
	}{
		{name: "a local session goes to the default instance", defaultOf: testInstance, session: CreateSessionRequest{ID: "work-1", Agent: "claude-code"}, wantListedBy: []string{testInstance}},
		{name: "a local session with no default instance goes nowhere", defaultOf: "", session: CreateSessionRequest{ID: "work-1", Agent: "claude-code"}, wantListedBy: []string{}},
		{name: "a session the other instance started", defaultOf: testInstance, session: CreateSessionRequest{ID: "work-1", Agent: "claude-code", RemoteID: "r-1", LinkInstance: other}, wantListedBy: []string{other}},
		{name: "a session this instance started", defaultOf: other, session: CreateSessionRequest{ID: "work-1", Agent: "claude-code", RemoteID: "r-1", LinkInstance: testInstance}, wantListedBy: []string{testInstance}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fakeClaude(t)
			srv, _, store := newLinkTestServer(t)
			session := tc.session
			session.WorkDir = t.TempDir()
			_, err := srv.CreateSession(session)
			require.NoError(t, err)
			defaultOf := func() string { return tc.defaultOf }
			hosts := map[string]*LinkHost{
				testInstance: NewLinkHost(srv, store, testInstance, defaultOf),
				other:        NewLinkHost(srv, store, other, defaultOf),
			}

			listedBy := []string{}
			for _, name := range []string{testInstance, other} {
				for _, s := range hosts[name].Sessions() {
					listedBy = append(listedBy, name+" "+s.LocalID)
				}
			}

			want := []string{}
			for _, name := range tc.wantListedBy {
				want = append(want, name+" work-1")
			}
			require.Equal(t, want, listedBy)
		})
	}
}

func TestLinkHostRecordsTheInstanceThatOpensALocalSession(t *testing.T) {
	const other = "other.nullify.ai"
	tests := []struct {
		name         string
		openedBy     string
		wantRemoteID string
		wantInstance string
	}{
		{name: "the default instance opens it", openedBy: testInstance, wantRemoteID: "r-1", wantInstance: testInstance},
		{name: "another instance cannot claim it", openedBy: other, wantRemoteID: "", wantInstance: ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fakeClaude(t)
			srv, _, store := newLinkTestServer(t)
			startAgentSession(t, srv, "work-1")
			host := NewLinkHost(srv, store, tc.openedBy, func() string { return testInstance })

			require.ErrorIs(t, host.Opened("work-1", "r-1"), nil)

			info, err := srv.GetSession("work-1")
			require.NoError(t, err)
			require.Equal(t, tc.wantRemoteID, info.RemoteID)
			require.Equal(t, tc.wantInstance, info.LinkInstance)
		})
	}
}

func TestAnswerRequestDeliversOnlyTheFirstOfAnswersAtOnce(t *testing.T) {
	allow := agentlink.AnswerValue{OptionID: agentlink.OptionAllowOnce}
	tests := []struct {
		name          string
		answers       int
		wantDelivered int32
		wantRefused   int
	}{
		{name: "one answer", answers: 1, wantDelivered: 1, wantRefused: 0},
		{name: "a terminal and a remote answer at once", answers: 2, wantDelivered: 1, wantRefused: 1},
		{name: "many answers at once", answers: 8, wantDelivered: 1, wantRefused: 7},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, _, _ := newLinkTestServer(t)
			sess := startWaitingSession(t, srv, "work-1")
			var delivered atomic.Int32
			srv.raiseRequest(sess, agentwire.Request{RequestID: "r1", Kind: agentwire.RequestPermission, Title: "Bash", Question: "Run make test?", AnswerType: agentwire.AnswerApproveDeny,
				Options: []agentwire.RequestOption{agentlink.PermissionOption(agentlink.OptionAllowOnce, "Allow"), agentlink.PermissionOption(agentlink.OptionRejectOnce, "Deny")}},
				func(context.Context, agentlink.AnswerValue) error {
					delivered.Add(1)
					time.Sleep(50 * time.Millisecond)
					return nil
				})

			var mu sync.Mutex
			errs := []error{}
			var wg sync.WaitGroup
			for i := range tc.answers {
				wg.Go(func() {
					err := srv.AnswerRequest(context.Background(), "work-1", "r1", allow, []string{agentwire.ViaHost, "web"}[i%2], "u1")
					mu.Lock()
					defer mu.Unlock()
					errs = append(errs, err)
				})
			}
			wg.Wait()

			require.Equal(t, tc.wantDelivered, delivered.Load())
			require.Len(t, slices.DeleteFunc(errs, func(err error) bool { return err == nil }), tc.wantRefused)
		})
	}
}

func TestLinkHostCodexSkipPermissions(t *testing.T) {
	fakeCodex(t)
	t.Setenv("TEST_CODEX_EXPECT_SKIP", "true")
	_, host, store := newLinkTestServer(t)
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	require.NoError(t, store.SaveConfig(agentlink.Config{AllowedRoots: []string{root}}))
	id, code := host.Start(t.Context(), agentwire.SessionStart{
		SessionID: "01JFKSESSION0000000000000C", Backend: "codex", Mode: "coding", Cwd: root,
		Origin: agentwire.Origin{Kind: "web", ID: "u1"}, TokenSource: agentwire.TokenSourceCustomer,
		Actor: agentwire.Actor{UserID: "u1"}, SkipPermissions: true,
	})
	require.Empty(t, code)
	require.NotEmpty(t, id)
}

func TestSessionCreateSkipPermissions(t *testing.T) {
	srv, _, _ := newLinkTestServer(t)
	for _, req := range []CreateSessionRequest{
		{Agent: "codex", Mode: agentwire.ModeSecurity, SkipPermissions: true},
		{Agent: "shell", SkipPermissions: true},
		{Agent: "codex", Command: "echo", SkipPermissions: true},
	} {
		_, err := srv.CreateSession(req)
		require.ErrorIs(t, err, ErrInvalidAction)
	}
	for backend, flag := range map[string]string{
		"codex":       "--dangerously-bypass-approvals-and-sandbox",
		"claude-code": "--dangerously-skip-permissions",
	} {
		req := CreateSessionRequest{Agent: backend, PTY: true}
		_, args, _, err := srv.resolveAgentCommand(req)
		require.NoError(t, err)
		require.NotContains(t, args, flag)
		req.SkipPermissions = true
		_, args, _, err = srv.resolveAgentCommand(req)
		require.NoError(t, err)
		require.Contains(t, args, flag)
	}
}

func TestSessionOpenReportsExplicitPermissionMode(t *testing.T) {
	for _, skip := range []bool{false, true} {
		open := openOf(SessionInfo{ID: "local-7", Agent: "codex", SkipPermissions: skip})
		env, err := agentwire.NewEnvelope("01JFQ3Z8K4M2N6P7R9S0T1V2W3", "", open)
		require.NoError(t, err)
		raw, err := env.Encode()
		require.NoError(t, err)
		_, body, err := agentwire.DecodeEnvelope(raw)
		require.NoError(t, err)
		require.Equal(t, &skip, body.(*agentwire.SessionOpen).SkipPermissions)
	}
}
