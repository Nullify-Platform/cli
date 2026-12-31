package chat

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestTenantFromQuery(t *testing.T) {
	tests := []struct {
		name      string
		query     map[string]string
		wantID    string
		wantOwner string
		wantErr   error
	}{
		{
			name:      "github",
			query:     map[string]string{QueryGitHub: "42"},
			wantID:    "GitHub-42",
			wantOwner: `{"id":"GitHub","github":{"ownerId":42}}`,
		},
		{
			name:      "gitlab",
			query:     map[string]string{QueryGitLab: "7"},
			wantID:    "GitLab-7",
			wantOwner: `{"id":"GitLab","gitlab":{"groupId":7}}`,
		},
		{
			name:      "azure id is lower case in the tenant only",
			query:     map[string]string{QueryAzure: "AbC-1"},
			wantID:    "Azure-abc-1",
			wantOwner: `{"id":"Azure","azure":{"organizationId":"AbC-1"}}`,
		},
		{
			name:      "bitbucket braces are trimmed",
			query:     map[string]string{QueryBitbucket: "{5f2c-uuid}"},
			wantID:    "Bitbucket-5f2c-uuid",
			wantOwner: `{"id":"Bitbucket","bitbucket":{"ownerId":"5f2c-uuid"}}`,
		},
		{
			name:      "no scope",
			query:     map[string]string{},
			wantOwner: `{"id":""}`,
			wantErr:   ErrOrgRequired,
		},
		{
			name:      "two scopes",
			query:     map[string]string{QueryGitHub: "1", QueryGitLab: "2"},
			wantOwner: `{"id":""}`,
			wantErr:   ErrAmbiguousOrg,
		},
		{
			name:      "github id is not a number",
			query:     map[string]string{QueryGitHub: "acme"},
			wantOwner: `{"id":""}`,
			wantErr:   ErrUnsupportedOrg,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := TenantFromQuery(tt.query)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantID, got.ID)
			owner, err := json.Marshal(got.Owner)
			require.NoError(t, err)
			require.JSONEq(t, tt.wantOwner, string(owner))
		})
	}
}

func TestSafeText(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "plain text with newline and tab", in: "a\tb\nc", want: "a\tb\nc"},
		{name: "colour sequence", in: "\x1b[31mred\x1b[0m", want: "red"},
		{name: "clipboard write", in: "x\x1b]52;c;ZXZpbA==\x07y", want: "xy"},
		{name: "spoofed link", in: "\x1b]8;;https://evil.example\x1b\\click\x1b]8;;\x1b\\", want: "click"},
		{name: "carriage return and bell", in: "a\rb\x07", want: "ab"},
		{name: "c1 controls", in: "a\u0085b\u009bc", want: "abc"},
		{name: "bidi override", in: "user\u202egnp.exe", want: "usergnp.exe"},
		{name: "invalid utf-8", in: "a\xffb", want: "a\uFFFDb"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, SafeText(tt.in))
		})
	}
}

func TestEndOfTurn(t *testing.T) {
	tests := []struct {
		name  string
		frame Frame
		want  TurnEnd
	}{
		{
			name:  "streaming snapshot",
			frame: ResponseFrame{RequestID: "r1", Status: StatusInProgress, Message: "part"},
			want:  TurnEnd{},
		},
		{
			name:  "finished",
			frame: ResponseFrame{RequestID: "r1", Status: StatusFinished, Message: "done"},
			want:  TurnEnd{Ended: true, Status: StatusFinished, Message: "done"},
		},
		{
			name:  "another turn",
			frame: ResponseFrame{RequestID: "r2", Status: StatusFinished, Message: "other"},
			want:  TurnEnd{},
		},
		{
			name:  "cancelled",
			frame: ResponseFrame{RequestID: "r1", Status: StatusCancelled},
			want:  TurnEnd{Ended: true, Status: StatusCancelled},
		},
		{
			name:  "turn error",
			frame: ErrorFrame{RequestID: "r1", Status: StatusErrored, Message: "budget"},
			want:  TurnEnd{Ended: true, Status: StatusErrored, Message: "budget"},
		},
		{
			name:  "error with a finished status still errors",
			frame: ErrorFrame{RequestID: "r1", Status: StatusFinished, Message: "failed"},
			want:  TurnEnd{Ended: true, Status: StatusErrored, Message: "failed"},
		},
		{
			name:  "an error with no request id ends the turn as a server failure",
			frame: ErrorFrame{Status: StatusErrored, Message: "Nullify could not answer this message."},
			want:  TurnEnd{Ended: true, Status: StatusErrored, Message: "Nullify could not answer this message."},
		},
		{
			name:  "an error of another turn does not end the turn",
			frame: ErrorFrame{RequestID: "r2", Status: StatusErrored, Message: "other"},
			want:  TurnEnd{},
		},
		{
			name:  "a stop refusal with no request id does not end the turn",
			frame: ErrorFrame{CancelRequestID: "r1", Status: StatusErrored, Message: "too late"},
			want:  TurnEnd{},
		},
		{
			name:  "approval error does not end the turn",
			frame: ErrorFrame{RequestID: "r1", ActionID: "a1", Status: StatusErrored},
			want:  TurnEnd{},
		},
		{
			name:  "refused stop does not end the turn",
			frame: ErrorFrame{RequestID: "r1", CancelRequestID: "r1", Status: StatusErrored},
			want:  TurnEnd{},
		},
		{
			name:  "other frame",
			frame: StatusMessageFrame{RequestID: "r1", Status: StatusFinished},
			want:  TurnEnd{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, EndOfTurn("r1", tt.frame))
		})
	}
}

func TestCallGuard(t *testing.T) {
	type step struct {
		frame      LocalToolCallFrame
		done       []LocalToolResult
		wantAdmit  Admission
		wantResult LocalToolResult
	}
	ok := LocalToolResult{RequestID: "r1", Outcome: OutcomeOK, Output: "package main"}
	tests := []struct {
		name  string
		steps []step
	}{
		{
			name: "own call runs once and a repeat re-posts the result",
			steps: []step{
				{frame: LocalToolCallFrame{RequestID: "r1", CallID: "c1", ToolName: "read"}, wantAdmit: AdmitRun, done: []LocalToolResult{ok}},
				{frame: LocalToolCallFrame{RequestID: "r1", CallID: "c1", ToolName: "read"}, wantAdmit: AdmitRepost, wantResult: ok},
			},
		},
		{
			name: "repeat while running is ignored",
			steps: []step{
				{frame: LocalToolCallFrame{RequestID: "r1", CallID: "c1", ToolName: "read"}, wantAdmit: AdmitRun},
				{frame: LocalToolCallFrame{RequestID: "r1", CallID: "c1", ToolName: "read"}, wantAdmit: AdmitIgnore},
			},
		},
		{
			name: "another turn never runs",
			steps: []step{
				{frame: LocalToolCallFrame{RequestID: "r9", CallID: "c1", ToolName: "read"}, wantAdmit: AdmitIgnore},
			},
		},
		{
			name: "undeclared tool is rejected",
			steps: []step{
				{
					frame:      LocalToolCallFrame{RequestID: "r1", CallID: "c2", ToolName: "shell"},
					wantAdmit:  AdmitReject,
					wantResult: LocalToolResult{RequestID: "r1", Outcome: OutcomeError, Output: `The tool "shell" was not offered in this turn.`},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			guard := NewCallGuard("r1", []string{"read", "edit"})
			for _, s := range tt.steps {
				admit, result := guard.Admit(s.frame)
				require.Equal(t, s.wantAdmit, admit)
				require.Equal(t, s.wantResult, result)
				for _, result := range s.done {
					guard.Done(s.frame.CallID, result)
				}
			}
		})
	}
}

func TestCallBudget(t *testing.T) {
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	tests := []struct {
		name     string
		deadline string
		want     time.Duration
		wantErr  error
	}{
		{name: "two minutes left", deadline: "2026-12-06T10:02:00Z", want: 2 * time.Minute},
		{name: "exactly the least time left", deadline: "2026-12-06T10:00:15Z", want: 15 * time.Second},
		{name: "too little time left", deadline: "2026-12-06T10:00:14Z", wantErr: ErrCallTooLate},
		{name: "deadline now", deadline: "2026-12-06T10:00:00Z", wantErr: ErrCallExpired},
		{name: "past deadline", deadline: "2026-12-06T09:59:00Z", wantErr: ErrCallExpired},
		{name: "far deadline is capped", deadline: "2026-12-06T11:00:00Z", want: 10 * time.Minute},
		{name: "invalid deadline", deadline: "soon", want: 15 * time.Second},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := CallBudget(tt.deadline, now)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestRemoteName(t *testing.T) {
	tests := []struct {
		name   string
		remote string
		want   string
	}{
		{name: "https", remote: "https://github.com/acme/payments.git", want: "github.com/acme/payments"},
		{name: "token in url is dropped", remote: "https://x-access-token:ghs_secret@github.com/acme/payments.git", want: "github.com/acme/payments"},
		{name: "scp form", remote: "git@gitlab.com:group/sub/app.git", want: "gitlab.com/group/sub/app"},
		{name: "ssh url with port", remote: "ssh://git@bitbucket.org:22/ws/repo", want: "bitbucket.org/ws/repo"},
		{name: "azure https keeps the organization", remote: "https://acme@dev.azure.com/acme/Payments/_git/api", want: "dev.azure.com/acme/Payments/_git/api"},
		{name: "azure ssh", remote: "git@ssh.dev.azure.com:v3/acme/Payments/api", want: "dev.azure.com/acme/Payments/_git/api"},
		{name: "azure old ssh host", remote: "acme@vs-ssh.visualstudio.com:v3/acme/Payments/api", want: "dev.azure.com/acme/Payments/_git/api"},
		{name: "azure old https host", remote: "https://acme.visualstudio.com/Payments/_git/api", want: "dev.azure.com/acme/Payments/_git/api"},
		{name: "azure old host with the default collection", remote: "https://acme.visualstudio.com/DefaultCollection/Payments/_git/api", want: "dev.azure.com/acme/Payments/_git/api"},
		{name: "azure server keeps its host", remote: "https://tfs.example.com:8443/tfs/Main/Payments/_git/api", want: "tfs.example.com/tfs/Main/Payments/_git/api"},
		{name: "local path", remote: "/srv/git/repo.git", want: ""},
		{name: "windows path", remote: `C:\repos\app`, want: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, RemoteName(tt.remote))
		})
	}
}

func TestReadRepo(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		sub   string
		want  Repo
	}{
		{
			name: "branch and origin from a sub folder",
			files: map[string]string{
				".git/HEAD":   "ref: refs/heads/feat/login\n",
				".git/config": "[core]\n\tbare = false\n[remote \"upstream\"]\n\turl = https://github.com/other/x\n[remote \"origin\"]\n\turl = git@github.com:acme/payments.git\n",
			},
			sub:  "api/users",
			want: Repo{Branch: "feat/login", Remote: "github.com/acme/payments"},
		},
		{
			name: "detached head",
			files: map[string]string{
				".git/HEAD":   "4b825dc642cb6eb9a060e54bf8d69288fbee4904\n",
				".git/config": "",
			},
			want: Repo{},
		},
		{
			name: "worktree file points to its git directory",
			files: map[string]string{
				"main/.git/config":                 "[remote \"origin\"]\n\turl = https://github.com/acme/app\n",
				"main/.git/worktrees/wt/HEAD":      "ref: refs/heads/wt-branch\n",
				"main/.git/worktrees/wt/commondir": "../..\n",
				"wt/.git":                          "gitdir: ../main/.git/worktrees/wt\n",
				"wt/README.md":                     "# app\n",
				"main/.git/HEAD":                   "ref: refs/heads/main\n",
			},
			sub:  "wt",
			want: Repo{Branch: "wt-branch", Remote: "github.com/acme/app"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			for name, content := range tt.files {
				path := filepath.Join(root, name)
				require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
				require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
			}
			dir := filepath.Join(root, tt.sub)
			require.NoError(t, os.MkdirAll(dir, 0o755))

			got := ReadRepo(dir)
			got.Root = ""

			require.Equal(t, tt.want, got)
		})
	}
}

func TestExtraSystemPrompt(t *testing.T) {
	repo := Repo{Remote: "github.com/acme/payments", Branch: "main"}
	tests := []struct {
		name string
		pc   PromptContext
		want string
	}{
		{
			name: "plan mode",
			pc:   PromptContext{Cwd: "/src/payments", Repo: repo, OS: "linux", Mode: "plan", LocalTools: true},
			want: "Terminal session in the Nullify CLI. Mode: plan. " +
				"Plan mode: do not change files or run commands; read what you need and give a plan. " +
				"os=linux; repo=github.com/acme/payments branch=main; cwd=/src/payments",
		},
		{
			name: "the repository goes in its own field",
			pc:   PromptContext{Cwd: "/src/payments", Repo: repo, OS: "linux", Mode: "default", LocalTools: true, RepoSent: true},
			want: "Terminal session in the Nullify CLI. Mode: default. os=linux; cwd=/src/payments",
		},
		{
			name: "local tools off",
			pc:   PromptContext{Cwd: "/tmp", OS: "darwin", Mode: "default"},
			want: "Terminal session in the Nullify CLI. " +
				"Local tools are off in this session: you cannot read or change files on the user's computer. os=darwin; cwd=/tmp",
		},
		{
			name: "a long path is cut and plan mode stays",
			pc:   PromptContext{Cwd: "/" + strings.Repeat("é", 600), OS: "linux", Mode: "plan", LocalTools: true},
			want: truncateUTF8("Terminal session in the Nullify CLI. Mode: plan. "+
				"Plan mode: do not change files or run commands; read what you need and give a plan. "+
				"os=linux; cwd=/"+strings.Repeat("é", 600), 900),
		},
		{
			name: "a long path is cut and local tools stay off",
			pc:   PromptContext{Cwd: "/" + strings.Repeat("é", 600), OS: "linux", Mode: "default"},
			want: truncateUTF8("Terminal session in the Nullify CLI. "+
				"Local tools are off in this session: you cannot read or change files on the user's computer. "+
				"os=linux; cwd=/"+strings.Repeat("é", 600), 900),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, ExtraSystemPrompt(tt.pc))
		})
	}
}

func TestFindReply(t *testing.T) {
	sentAt := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	user := func(body, at string) HistoryMessage { return HistoryMessage{Body: body, CreatedAt: at} }
	nullify := func(body, at string) HistoryMessage {
		return HistoryMessage{Body: body, IsNullify: true, CreatedAt: at}
	}
	tests := []struct {
		name       string
		history    []HistoryMessage
		unmeasured bool
		want       HistoryProbe
	}{
		{name: "an empty history", want: HistoryProbe{}},
		{name: "the message and its reply", history: []HistoryMessage{user("hi", "2026-12-06T10:00:01Z"), nullify("hello", "2026-12-06T10:00:09Z")},
			want: HistoryProbe{Stored: true, Reply: "hello"}},
		{name: "the message with no reply yet", history: []HistoryMessage{user("hi", "2026-12-06T10:00:01Z")}, want: HistoryProbe{Stored: true}},
		{name: "an earlier answer to the same text before the message", history: []HistoryMessage{
			user("hi", "2026-12-06T09:59:58Z"), nullify("old", "2026-12-06T09:59:59Z"), user("hi", "2026-12-06T10:00:01Z"),
		}, want: HistoryProbe{Stored: true}},
		{name: "the same text an hour before is not the message", history: []HistoryMessage{user("hi", "2026-12-06T09:00:00Z"), nullify("old", "2026-12-06T09:00:05Z")},
			want: HistoryProbe{}},
		{name: "a message dated a few minutes early, by a clock offset not measured, still counts", history: []HistoryMessage{user("hi", "2026-12-06T09:57:00Z")},
			unmeasured: true, want: HistoryProbe{Stored: true}},
		{name: "a reply dated a minute early, by a clock offset not measured, is the reply", history: []HistoryMessage{
			user("hi", "2026-12-06T09:59:00Z"), nullify("hello", "2026-12-06T09:59:05Z"),
		}, unmeasured: true, want: HistoryProbe{Stored: true, Reply: "hello"}},
		{name: "a reply after another user message is not the reply", history: []HistoryMessage{
			user("hi", "2026-12-06T10:00:01Z"), user("other", "2026-12-06T10:00:02Z"), nullify("answer to other", "2026-12-06T10:00:09Z"),
		}, want: HistoryProbe{Stored: true}},
		{name: "the same text answered just before the send is not the message", history: []HistoryMessage{
			user("hi", "2026-12-06T09:59:20Z"), nullify("old", "2026-12-06T09:59:30Z"),
		}, want: HistoryProbe{}},
		{name: "a quick repeat of the same text finds the new message with no reply yet", history: []HistoryMessage{
			user("hi", "2026-12-06T09:59:20Z"), nullify("old", "2026-12-06T09:59:30Z"), user("hi", "2026-12-06T10:00:01Z"),
		}, want: HistoryProbe{Stored: true}},
		{name: "spaces around the text do not matter", history: []HistoryMessage{user(" hi\n", ""), nullify("hello", "")},
			want: HistoryProbe{Stored: true, Reply: "hello"}},
		{name: "another message is not the message", history: []HistoryMessage{user("bye", "2026-12-06T10:00:01Z"), nullify("hello", "2026-12-06T10:00:02Z")},
			want: HistoryProbe{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, FindReply(tt.history, "hi", sentAt, !tt.unmeasured))
		})
	}
}

func TestExtraSystemPromptPersonaMode(t *testing.T) {
	dev := ExtraSystemPrompt(PromptContext{Cwd: "/repo", OS: "darwin", Mode: "default", PersonaMode: "dev", LocalTools: true})
	require.Contains(t, dev, "Persona: Developer")
	require.LessOrEqual(t, len(dev), maxExtraPromptBytes)

	sec := ExtraSystemPrompt(PromptContext{Cwd: "/repo", OS: "darwin", Mode: "default", PersonaMode: "sec", LocalTools: true})
	require.Contains(t, sec, "Persona: Security Engineer")
	require.LessOrEqual(t, len(sec), maxExtraPromptBytes)

	work := ExtraSystemPrompt(PromptContext{
		Cwd:         "/repo",
		OS:          "darwin",
		Mode:        "default",
		PersonaMode: "workforce",
		UserType:    "employee",
		LeadTeamIDs: []string{"t-1", "t-2"},
		LocalTools:  true,
	})
	require.Contains(t, work, "Persona: Workforce")
	require.Contains(t, work, "Role: employee.")
	require.Contains(t, work, "LeadTeams: t-1,t-2.")
	require.LessOrEqual(t, len(work), maxExtraPromptBytes)

	require.Contains(t, PersonaSystemPrompt("dev"), "Developer Mode")
	require.Contains(t, PersonaSystemPrompt("sec"), "Security Engineer Mode")
	require.Contains(t, PersonaSystemPrompt("workforce"), "Workforce Mode")
	require.NotEqual(t, PersonaSystemPrompt("dev"), PersonaSystemPrompt("sec"))
	require.NotEqual(t, PersonaSystemPrompt("workforce"), PersonaSystemPrompt("dev"))

	enriched := PersonaSystemPromptFor("dev", "engineering_leader", []string{"team-payments"})
	require.Contains(t, enriched, "Developer Mode")
	require.Contains(t, enriched, "Caller role: Engineering leader")
	require.Contains(t, enriched, "Leads teams: team-payments")
}
