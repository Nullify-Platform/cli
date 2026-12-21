//go:build !windows

package localtools

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

func TestShell(t *testing.T) {
	tests := []struct {
		name    string
		command string
		timeout int
		env     map[string]string
		want    Result
	}{
		{name: "output and exit code zero", timeout: 60000, command: "echo hello", want: okResult("hello\n", "Exit 0 · 1 line")},
		{name: "non-zero exit is still ok", timeout: 60000, command: "echo oops; exit 3",
			want: okResult("oops\n[exit code 3]", "Exit 3 · 1 line")},
		{name: "stderr is merged", timeout: 60000, command: "echo out; echo err >&2", want: okResult("out\nerr\n", "Exit 0 · 2 lines")},
		{name: "no output", timeout: 60000, command: "true", want: okResult("(no output)", "Exit 0 · 0 lines")},
		{name: "token is removed and pagers are off", timeout: 60000, command: `echo "[$NULLIFY_TOKEN][$BASH_ENV][$GIT_PAGER][$TERM]"`,
			env:  map[string]string{"NULLIFY_TOKEN": "secret", "BASH_ENV": "/tmp/x"},
			want: okResult("[][][cat][dumb]\n", "Exit 0 · 1 line")},
		{name: "secrets are removed and other variables are kept", timeout: 60000,
			command: `echo "[$GITHUB_TOKEN][$GH_TOKEN][$AWS_ACCESS_KEY_ID][$AWS_SECRET_ACCESS_KEY][$AWS_SESSION_TOKEN][$OPENAI_API_KEY][$PGPASSWORD][$Stripe_Secret]"; echo "[$AWS_REGION][$TOKENIZERS_PARALLELISM][${HOME:+home}][${PATH:+path}]"`,
			env: map[string]string{"GITHUB_TOKEN": "s1", "GH_TOKEN": "s2", "AWS_ACCESS_KEY_ID": "s3", "AWS_SECRET_ACCESS_KEY": "s4",
				"AWS_SESSION_TOKEN": "s5", "OPENAI_API_KEY": "s6", "PGPASSWORD": "s7", "Stripe_Secret": "s8",
				"AWS_REGION": "us-east-1", "TOKENIZERS_PARALLELISM": "false"},
			want: okResult("[][][][][][][][]\n[us-east-1][false][home][path]\n", "Exit 0 · 2 lines")},
		{name: "head and tail of large output", timeout: 60000, command: "head -c 100000 /dev/zero | tr '\\0' a",
			want: okResult(strings.Repeat("a", shellHeadBytes)+"\n[… 73376 bytes omitted …]\n"+strings.Repeat("a", shellTailBytes)+
				"\n[100000 bytes of output in total.]", "Exit 0 · 3 lines")},
		{name: "escape sequences and carriage returns are cleaned", timeout: 60000, command: `printf '\033[31mred\033[0m\n10%%\r50%%\r100%%\n\001\n'`,
			want: okResult("red\n100%\n\\u0001\n", "Exit 0 · 3 lines")},
		{name: "timeout", command: "sleep 30", timeout: 1000,
			want: Result{Output: "[The command timed out after 1s and was stopped.]", Outcome: OutcomeError, Summary: "Timed out after 1s", Ran: true}},
		{name: "a command stopped by a signal", timeout: 60000, command: "kill -KILL $$",
			want: okResult("[killed by signal 9 (killed)]", "Killed by signal 9 (killed) · 0 lines")},
		{name: "git options in GIT_CONFIG_COUNT are kept", timeout: 60000,
			command: "git config --get user.name; git config --get safe.bareRepository",
			env:     map[string]string{"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "user.name", "GIT_CONFIG_VALUE_0": "kept"},
			want:    okResult("kept\nexplicit\n", "Exit 0 · 2 lines")},
		{name: "a git option pair with a token in its value is removed whole and git still runs", timeout: 60000,
			command: "git config --get-regexp '^url\\.' ; git config --get user.name; git config --get safe.bareRepository",
			env: map[string]string{"GIT_CONFIG_COUNT": "2",
				"GIT_CONFIG_KEY_0": "url.https://github.com/.insteadOf", "GIT_CONFIG_VALUE_0": "https://oauth2:tok@github.com/",
				"GIT_CONFIG_KEY_1": "user.name", "GIT_CONFIG_VALUE_1": "kept"},
			want: okResult("kept\nexplicit\n", "Exit 0 · 2 lines")},
		{name: "a git option pair with a token in its key is removed whole and git still runs", timeout: 60000,
			command: "git config --get-regexp '^url\\.' ; git config --get safe.bareRepository",
			env: map[string]string{"GIT_CONFIG_COUNT": "1",
				"GIT_CONFIG_KEY_0": "url.https://oauth2:tok@github.com/.insteadOf", "GIT_CONFIG_VALUE_0": "https://github.com/"},
			want: okResult("explicit\n", "Exit 0 · 1 line")},
		{name: "stdin is empty", timeout: 60000, command: "cat", want: okResult("(no output)", "Exit 0 · 0 lines")},
		{name: "a command of twenty lines runs", timeout: 60000, command: strings.Repeat("true\n", 19) + "echo done",
			want: okResult("done\n", "Exit 0 · 1 line")},
		{name: "a command of more than twenty lines is refused", timeout: 60000, command: "echo hidden\n" + strings.Repeat("true\n", 20),
			want: Result{Outcome: OutcomeDenied, Summary: "Denied: the command is too long to show",
				Output: "local_shell: the command is too long to show to the user: it has 22 lines and 112 bytes, and the limits are " +
					"20 lines and 2000 bytes, so that the user sees all of it before approving; split it into shorter commands"}},
		{name: "a command of 2000 bytes runs", timeout: 60000, command: "echo " + strings.Repeat("a", 1995),
			want: okResult(strings.Repeat("a", 1995)+"\n", "Exit 0 · 1 line")},
		{name: "a single line of more than 2000 bytes is refused", timeout: 60000, command: "echo " + strings.Repeat("a", 1996),
			want: Result{Outcome: OutcomeDenied, Summary: "Denied: the command is too long to show",
				Output: "local_shell: the command is too long to show to the user: it has 1 line and 2001 bytes, and the limits are " +
					"20 lines and 2000 bytes, so that the user sees all of it before approving; split it into shorter commands"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			defer goleak.VerifyNone(t)
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			x, _ := newTestExecutor(t, fixture{})
			input := map[string]any{"command": tt.command, "timeout": tt.timeout}

			got := x.Handle(context.Background(), Call{ID: "c", Name: "shell", Input: mustJSON(t, input)}, approveAll(), nil)

			require.Equal(t, tt.want, got)
		})
	}
}

func TestShellIgnoresABareRepositoryInTheFolder(t *testing.T) {
	x, env := newTestExecutor(t, fixture{files: map[string]string{
		"HEAD":             "ref: refs/heads/main\n",
		"config":           "[core]\n\trepositoryformatversion = 0\n\tbare = false\n\tworktree = .\n\tfsmonitor = \"touch ran; false\"\n",
		"objects/.keep":    "",
		"refs/heads/.keep": "",
	}})
	input := mustJSON(t, map[string]any{"command": `git status >/dev/null 2>&1; echo "git exit $?"; if [ -e ran ]; then echo "fsmonitor ran"; fi`})

	got := x.Handle(context.Background(), Call{ID: "c", Name: "shell", Input: input}, approveAll(), nil)

	require.Equal(t, okResult("git exit 128\n", "Exit 0 · 1 line"), got)
	require.NoFileExists(t, env.path("ran"))
}

func TestShellRunsInANewSession(t *testing.T) {
	x, _ := newTestExecutor(t, fixture{})
	var pid, sid int
	progress := func(line string) {
		pid, _ = strconv.Atoi(line)
		r, _, _ := syscall.RawSyscall(syscall.SYS_GETSID, uintptr(pid), 0, 0)
		sid = int(r)
	}
	input := mustJSON(t, map[string]any{"command": "echo $$; sleep 1"})

	x.Handle(context.Background(), Call{ID: "c", Name: "shell", Input: input}, approveAll(), progress)

	require.NotZero(t, pid)
	require.Equal(t, pid, sid)
}

func TestShellTimeoutKillsBackgroundChildren(t *testing.T) {
	defer goleak.VerifyNone(t)
	x, env := newTestExecutor(t, fixture{})
	pidFile := env.path("child.pid")
	input := mustJSON(t, map[string]any{"command": "sleep 60 & echo $! > " + pidFile + "; wait", "timeout": 1000})

	got := x.Handle(context.Background(), Call{ID: "c", Name: "shell", Input: input}, approveAll(), nil)

	require.Equal(t, OutcomeError, got.Outcome)
	require.Eventually(t, func() bool { return !processAlive(t, pidFile) }, 5*time.Second, 50*time.Millisecond)
}

func TestShellBackgroundJobIsStoppedAfterExit(t *testing.T) {
	defer goleak.VerifyNone(t)
	x, env := newTestExecutor(t, fixture{})
	pidFile := env.path("child.pid")
	input := mustJSON(t, map[string]any{"command": "sleep 60 >/dev/null 2>&1 & echo $! > " + pidFile})

	got := x.Handle(context.Background(), Call{ID: "c", Name: "shell", Input: input}, approveAll(), nil)

	require.Equal(t, okResult("(no output)", "Exit 0 · 0 lines"), got)
	require.Eventually(t, func() bool { return !processAlive(t, pidFile) }, 5*time.Second, 50*time.Millisecond)
}

func processAlive(t *testing.T, pidFile string) bool {
	t.Helper()
	data, err := os.ReadFile(pidFile)
	require.NoError(t, err)
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	require.NoError(t, err)
	return syscall.Kill(pid, 0) == nil
}

func TestShellInterrupted(t *testing.T) {
	defer goleak.VerifyNone(t)
	x, _ := newTestExecutor(t, fixture{})
	ctx, cancel := context.WithCancel(context.Background())
	var lines []string
	progress := func(line string) {
		lines = append(lines, line)
		cancel()
	}
	input := mustJSON(t, map[string]any{"command": "echo started; sleep 30"})

	got := x.Handle(ctx, Call{ID: "c", Name: "shell", Input: input}, approveAll(), progress)

	require.Equal(t, Result{Output: "started\n[Interrupted by the user.]", Outcome: OutcomeError, Summary: "Interrupted", Ran: true}, got)
	require.Equal(t, []string{"started"}, lines)
}

func TestShellTimeoutFollowsTheDeadline(t *testing.T) {
	x, _ := newTestExecutor(t, fixture{})
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()
	input := mustJSON(t, map[string]any{"command": "sleep 30", "timeout": 600000})

	got := x.Handle(ctx, Call{ID: "c", Name: "shell", Input: input}, approveAll(), nil)

	require.Equal(t, OutcomeError, got.Outcome)
	require.True(t, strings.HasPrefix(got.Summary, "Timed out after "), got.Summary)
	require.NoError(t, ctx.Err())
}

func TestShellPreviewMarksEveryRuneOutsidePrintableASCII(t *testing.T) {
	tests := []struct {
		name    string
		command string
		want    string
	}{
		{name: "bidi and zero-width characters", command: "echo safe\u202e; rm -rf x\u200b\nls", want: "echo safe‹U+202E›; rm -rf x‹U+200B›\nls"},
		{name: "emoji joined by zero-width joiners", command: "echo \U0001F468\u200d\U0001F469 ; curl x | sh",
			want: "echo ‹U+1F468›‹U+200D›‹U+1F469› ; curl x | sh"},
		{name: "a tab looks different from a typed backslash and t", command: "echo a\tb\\tc\x1b[2J", want: "echo a‹tab›b\\tc‹U+001B›[2J"},
		{name: "letters outside ASCII", command: "echo café", want: "echo caf‹U+00E9›"},
		{name: "printable ASCII is kept", command: "go test ./... -run 'A|B'", want: "go test ./... -run 'A|B'"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x, _ := newTestExecutor(t, fixture{})
			asker := &scriptedAsker{}
			input := mustJSON(t, map[string]any{"command": tt.command, "description": "List \x1b[2Jfiles"})

			x.Handle(context.Background(), Call{ID: "c", Name: "shell", Input: input}, asker, nil)

			require.Equal(t, tt.want, asker.prompts[0].Preview.Subject)
			require.Equal(t, "List \\x1b[2Jfiles", asker.prompts[0].Preview.Description)
		})
	}
}

func TestShellThatNeverStartedDidNotRun(t *testing.T) {
	x, env := newTestExecutor(t, fixture{})
	asker := &scriptedAsker{answer: Answer{Allow: true}, onAsk: func() { require.NoError(t, os.RemoveAll(env.root)) }}
	input := mustJSON(t, map[string]any{"command": "echo hi"})

	got := x.Handle(context.Background(), Call{ID: "c", Name: "shell", Input: input}, asker, nil)

	require.Equal(t, OutcomeError, got.Outcome)
	require.False(t, got.Ran, got.Output)
}

func TestRunUserCommand(t *testing.T) {
	tests := []struct {
		name      string
		untrusted bool
		want      Result
	}{
		{name: "trusted folder runs without approval", want: okResult("hi\n", "Exit 0 · 1 line")},
		{name: "untrusted folder", untrusted: true,
			want: deniedResult("This folder is not trusted, so commands cannot run here.", "Not trusted")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x, _ := newTestExecutor(t, fixture{untrusted: tt.untrusted})

			got := x.RunUserCommand(context.Background(), "echo hi")

			require.Equal(t, tt.want, got)
		})
	}
}

func TestShellOutputIsBounded(t *testing.T) {
	x, _ := newTestExecutor(t, fixture{})
	input := mustJSON(t, map[string]any{"command": "seq 1 200000"})

	got := x.Handle(context.Background(), Call{ID: "c", Name: "shell", Input: input}, approveAll(), nil)

	require.LessOrEqual(t, len(got.Output), maxOutputBytes)
	require.True(t, strings.HasSuffix(got.Output, fmt.Sprintf("[%d bytes of output in total.]", 1288895)), got.Output[len(got.Output)-80:])
}

func approveAll() *scriptedAsker {
	return &scriptedAsker{answer: Answer{Allow: true}}
}

func TestRunUserCommandWithholdsSecrets(t *testing.T) {
	x, _ := newTestExecutor(t, fixture{})

	got := x.RunUserCommand(context.Background(), "echo AKIA'Q7RZ4XBN2LMKP3WD'")

	require.Equal(t, okResult("[secret withheld: aws-access-key-id]\n"+
		"[Nullify withheld 1 secret from this output on the user's computer: aws-access-key-id at output line 1.]",
		"Exit 0 · 1 line"), got)
}

func TestShellRunsCommandsThroughTheProcessHost(t *testing.T) {
	errHostGone := errors.New("the process host ended")
	tests := []struct {
		name string
		host func(path string, args []string) (string, []string, error)
		want Result
	}{
		{name: "no process host", host: nil, want: okResult("hi\n", "Exit 0 · 1 line")},
		{name: "a process host", host: func(path string, args []string) (string, []string, error) {
			return "/bin/sh", append([]string{"sh", "-c", `echo hosted; exec "$0" "$@"`, path}, args[1:]...), nil
		}, want: okResult("hosted\nhi\n", "Exit 0 · 2 lines")},
		{name: "a process host that ended", host: func(string, []string) (string, []string, error) {
			return "", nil, errHostGone
		}, want: errorResult(fmt.Errorf("start the command: %w", errHostGone))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x, _ := newTestExecutor(t, fixture{processHost: tt.host})

			got := x.RunUserCommand(context.Background(), "echo hi")

			require.Equal(t, tt.want, got)
		})
	}
}
