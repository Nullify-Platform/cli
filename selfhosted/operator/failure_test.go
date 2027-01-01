package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/release"
	"github.com/nullify-platform/cli/selfhosted/trust"
)

const (
	kubectlNoise  = "E1222 01:02:03.000004   42 memcache.go:381] \"Unhandled Error\" err=\"couldn't get current server API group list: dial tcp 192.0.2.1:443\"\n"
	kubectlDown   = kubectlNoise + kubectlNoise + "Unable to connect to the server: dial tcp 192.0.2.1:443: i/o timeout\n"
	kubectlSignIn = kubectlNoise + "Unable to connect to the server: getting credentials: exec: executable aws failed with exit code 255\n"
)

// leafCommands returns the commands of the group that run something.
func leafCommands(cmd *cobra.Command) []*cobra.Command {
	if !cmd.HasSubCommands() {
		return []*cobra.Command{cmd}
	}
	var leaves []*cobra.Command
	for _, child := range cmd.Commands() {
		leaves = append(leaves, leafCommands(child)...)
	}
	return leaves
}

var placeholder = regexp.MustCompile(`<[^ ]+>`)

// machineArgs is a command line of cmd with a value for each required
// argument, with --apply when the command has it.
func machineArgs(cmd *cobra.Command) []string {
	args := strings.Fields(cmd.CommandPath())[1:]
	use, _, _ := strings.Cut(cmd.Use, "[")
	for range placeholder.FindAllString(use, -1) {
		args = append(args, "advanced.x=1")
	}
	args = append(args, "--output", "json", "--kube-context", "west")
	if cmd.Flags().Lookup("tenant") != nil {
		args = append(args, "--tenant", "GitHub-1234")
	}
	if cmd.Flags().Lookup("apply") != nil {
		args = append(args, "--apply")
	}
	return args
}

// TestEveryCommandServesAMachine runs every command without a terminal, with
// a standard input that never ends, against a cluster that does not answer.
func TestEveryCommandServesAMachine(t *testing.T) {
	documented := []int{0, ExitFailed, ExitSignIn, ExitUnreachable, ExitUsage, ExitNeedsPerson, ExitBusy}
	t.Setenv("HOME", t.TempDir())
	t.Chdir(t.TempDir())
	leaves := leafCommands(New(Options{}))
	require.Greater(t, len(leaves), 60)

	for _, leaf := range leaves {
		args := machineArgs(leaf)
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			fakeTools(t, []response{
				{match: "helm*", exit: 1, stderr: "Error: Kubernetes cluster unreachable: Get \"https://192.0.2.1\": dial tcp: i/o timeout\n"},
				{match: "kubectl*", exit: 1, stderr: kubectlDown},
			})
			in, keepOpen, err := os.Pipe()
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, errors.Join(keepOpen.Close(), in.Close())) })
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()

			var stdout, stderr bytes.Buffer
			group := New(Options{})
			group.SilenceErrors = true
			group.SetIn(in)
			group.SetOut(&stdout)
			group.SetErr(&stderr)
			group.SetArgs(args)
			err = group.ExecuteContext(ctx)

			require.NoError(t, ctx.Err(), "the command waits for an answer")
			var e Envelope
			require.NoError(t, json.Unmarshal(stdout.Bytes(), &e), "stdout: %s", stdout.String())
			require.Equal(t, EnvelopeSchema, e.Schema)
			require.Equal(t, err == nil, e.OK)
			require.Equal(t, err != nil, e.ErrorCode != "", "every error has a code")
			require.Equal(t, err != nil, e.RetrySafe != nil, "every error says if a retry is safe")
			require.Contains(t, documented, exitCode(err))
			require.NotContains(t, stdout.String()+stderr.String(), "memcache.go")
		})
	}
}

// TestAClusterThatDoesNotAnswerIsNotOK runs the commands that also have an
// answer without the cluster.
func TestAClusterThatDoesNotAnswerIsNotOK(t *testing.T) {
	for _, command := range []string{"version", "registry status"} {
		t.Run(command, func(t *testing.T) {
			testHome(t)
			fakeTools(t, []response{
				{match: "helm*", exit: 1, stderr: "Error: Kubernetes cluster unreachable: Get \"https://192.0.2.1\": dial tcp: i/o timeout\n"},
				{match: "kubectl*", exit: 1, stderr: kubectlDown},
			})

			stdout, _, err := runSelfhosted(t, Options{}, append(strings.Fields(command), "--kube-context", "west", "--output", "json")...)

			require.Equal(t, ExitUnreachable, exitCode(err))
			require.Equal(t, "cluster-unreachable", decodeEnvelope(t, stdout).ErrorCode)
		})
	}
}

func exitCode(err error) int {
	var coded interface{ ExitCode() int }
	switch {
	case err == nil:
		return 0
	case errors.As(err, &coded):
		return coded.ExitCode()
	}
	return -1
}

func TestFailuresOfACommand(t *testing.T) {
	const target = " --kube-context west --namespace team --release acme"
	wrap := func(err error) error { return fmt.Errorf("upgrade release acme: %w", err) }
	tests := []struct {
		name      string
		flags     []string
		err       error
		code      string
		exit      int
		retrySafe bool
		next      string
	}{
		{name: "another run holds the lock", err: wrap(ErrMaintenanceLocked), code: "locked", exit: 6, retrySafe: true, next: "nullify selfhosted maintenance status" + target},
		{name: "an unfinished upgrade", err: wrap(ErrUnfinishedUpgrade), code: "unfinished-upgrade", exit: 6, next: "nullify selfhosted doctor" + target},
		{name: "an unfinished run", err: wrap(ErrUnfinishedJournal), code: "unfinished-operation", exit: 6, next: "nullify selfhosted maintenance status" + target},
		{name: "a helm command that was killed", err: wrap(ErrHelmPending), code: "helm-pending", exit: 6, next: "nullify selfhosted doctor --fix" + target},
		{name: "a helm command that was killed while its hook Job works", err: fmt.Errorf("%w: %w", ErrHelmPending, errHookJobRuns), code: "helm-pending", exit: 6, retrySafe: true, next: "nullify selfhosted upgrade --apply" + target + " --to 1.2.3"},
		{name: "a hook Job that works stops a confirmed command, whose preview prints the confirmation", flags: []string{"--confirm-release", "team/acme@3f2a9c1b"},
			err: fmt.Errorf("%w: %w", ErrHelmPending, errHookJobRuns), code: "helm-pending", exit: 6, retrySafe: true, next: "nullify selfhosted upgrade" + target + " --to 1.2.3"},
		{name: "a migration Job that runs", err: wrap(ErrMigrationRunning), code: "migration-running", exit: 6, retrySafe: true, next: "nullify selfhosted logs migrate" + target},
		{name: "nothing to resume", err: wrap(ErrNoJournal), code: "nothing-to-resume", exit: 1, next: "nullify selfhosted maintenance status" + target},
		{name: "a rolled back upgrade that a check failed", err: errors.Join(ErrRolledBack, ErrChecksFailed), code: "rolled-back", exit: 1, next: "nullify selfhosted health" + target},
		{name: "a backup of another install", err: fmt.Errorf("%w: the backup is of install a", ErrSecretConflict), code: "secret-conflict", exit: ExitFailed},
		{name: "a rollback that was not made", err: errors.Join(ErrNoAutoRollback, ErrTimeout), code: "not-rolled-back", exit: 1, next: "nullify selfhosted maintenance status" + target},
		{name: "no confirmation", err: wrap(ErrNotConfirmed), code: "confirmation-needed", exit: 5, next: "nullify selfhosted upgrade --apply" + target + " --to 1.2.3 --yes"},
		{name: "not confirmable", err: wrap(ErrNotConfirmable), code: "confirmation-needed", exit: 5, next: "nullify selfhosted upgrade" + target + " --to 1.2.3"},
		{name: "an unreachable cluster in an upgrade that keeps the lock", err: errors.Join(ErrClusterUnreachable, wrap(ErrMaintenanceKept)), code: "maintenance-kept", exit: ExitFailed, next: "nullify selfhosted maintenance status" + target},
		{name: "an interrupted upgrade that keeps the lock", err: errors.Join(ErrInterrupted, wrap(ErrMaintenanceKept)), code: "interrupted", exit: ExitFailed, next: "nullify selfhosted maintenance status" + target},
		{name: "a cluster that does not answer", err: wrap(ErrClusterUnreachable), code: "cluster-unreachable", exit: 3, retrySafe: true, next: "kubectl --context west cluster-info"},
		{name: "an expired cloud sign-in", err: fmt.Errorf("executable aws failed: %w", ErrSignInExpired), code: "cluster-sign-in", exit: 2, next: "aws sso login"},
		{name: "a refused licence", err: wrap(release.ErrForbidden), code: "licence-refused", exit: 2, next: "nullify selfhosted license show" + target},
		{name: "a service that does not answer", err: wrap(&url.Error{Op: "Get", URL: "https://distribution.example.com", Err: errors.New("no such host")}), code: "service-unreachable", exit: 3, retrySafe: true},
		{name: "a wrong value", err: wrap(ErrInvalidOption), code: "invalid-option", exit: 4, next: "nullify selfhosted upgrade --help"},
		{name: "a CLI without release keys", err: wrap(trust.ErrNoReleaseKeys), code: "no-release-keys", exit: 1},
		{name: "failed checks", err: ErrChecksFailed, code: "checks-failed", exit: 1, retrySafe: true, next: "nullify selfhosted doctor --fix" + target},
		{name: "an unknown error of a change", err: errors.New("boom"), code: "failed", exit: 1, next: "nullify selfhosted doctor" + target},
		{name: "an update that is available", err: &outcomeError{code: ExitUpdateAvailable, err: errors.New("release 1.3.0 is available")}, code: "update-available", exit: 10},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &settings{}
			var apply bool
			var to string
			cmd := &cobra.Command{Use: "upgrade"}
			cmd.Flags().BoolVar(&apply, "apply", false, "")
			cmd.Flags().StringVar(&s.kubeContext, "kube-context", "", "")
			cmd.Flags().StringVar(&s.namespace, "namespace", "", "")
			cmd.Flags().StringVar(&s.release, "release", "", "")
			cmd.Flags().StringVar(&to, "to", "", "")
			cmd.Flags().String("confirm-release", "", "")
			group := &cobra.Command{Use: "selfhosted"}
			group.AddCommand(cmd)
			require.NoError(t, cmd.ParseFlags(append([]string{"--apply", "--kube-context", "west", "--namespace", "team", "--release", "acme", "--to", "1.2.3"}, tt.flags...)))

			var got *failure
			require.ErrorAs(t, s.failed(cmd, nil, tt.err), &got)
			got.text = nil

			require.Equal(t, failure{err: tt.err, code: tt.code, exit: tt.exit, retrySafe: tt.retrySafe, next: tt.next}, *got)
			require.ErrorIs(t, got, tt.err)
		})
	}
}

func TestUsageErrorsNameTheRightWord(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	tests := []struct {
		name string
		args []string
		code string
		want string
	}{
		{name: "a mistyped command", args: []string{"upgarde"}, code: "unknown-command", want: `unknown command "upgarde" for "selfhosted". Did you mean upgrade?`},
		{name: "a mistyped subcommand", args: []string{"backup", "crate"}, code: "unknown-command", want: `unknown command "crate" for "selfhosted backup". Did you mean create?`},
		{name: "a command that does not exist", args: []string{"zzzzzz"}, code: "unknown-command", want: `unknown command "zzzzzz" for "selfhosted"`},
		{name: "a mistyped flag", args: []string{"health", "--wathc", "1m"}, code: "invalid-option", want: "invalid option: unknown flag: --wathc. Did you mean --watch?"},
		{name: "--json", args: []string{"health", "--json"}, code: "invalid-option", want: "invalid option: unknown flag: --json: use --output json"},
		{name: "a missing argument", args: []string{"config", "unset"}, code: "invalid-option", want: "invalid option: requires at least 1 arg(s), only received 0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := append(tt.args, "--output", "json")
			processArgs := os.Args
			t.Cleanup(func() { os.Args = processArgs })
			os.Args = append([]string{"nullify", "selfhosted"}, args...)
			var stdout, stderr bytes.Buffer
			group := New(Options{})
			group.SetOut(&stdout)
			group.SetErr(&stderr)
			group.SetArgs(args)

			err := group.Execute()

			require.Equal(t, ExitUsage, exitCode(err))
			var e Envelope
			require.NoError(t, json.Unmarshal(stdout.Bytes(), &e), "stdout: %s", stdout.String())
			require.Equal(t, tt.code, e.ErrorCode)
			require.Equal(t, tt.want, e.Error)
			require.NotContains(t, stderr.String(), "Usage:")
		})
	}
}

// TestSecretFlagsTakeReferences checks every flag of every command that can
// hold a secret.
func TestSecretFlagsTakeReferences(t *testing.T) {
	const canary = "private-canary"
	secretName := regexp.MustCompile(`password$|token$|api-key$|client-secret$|private-key$|webhook-secret$|secret-access-key$|tls-key$|-signing-secret$`)
	names := map[string]bool{"signing-secret": true, "rotate-webhook-secret": true}
	checked := 0

	for _, leaf := range leafCommands(New(Options{})) {
		leaf.Flags().VisitAll(func(f *pflag.Flag) {
			isSecret := secretName.MatchString(f.Name) && !names[f.Name]
			require.False(t, isSecret && f.Annotations[annotationSecret] == nil, "%s --%s takes a secret value", leaf.CommandPath(), f.Name)
			if f.Annotations[annotationSecret] == nil {
				return
			}
			checked++
			for value, wantErr := range map[string]error{canary + "\n" + canary: ErrInvalidOption, "file:key.txt": nil, "env:KEY": nil} {
				require.NoError(t, leaf.Flags().Set(f.Name, value))
				err := checkSecretReferences(leaf)
				require.ErrorIs(t, err, wantErr)
				require.NotContains(t, fmt.Sprint(err), canary)
			}
			f.Changed = false
			require.NoError(t, f.Value.Set(""))
		})
	}
	require.Greater(t, checked, 20)
}

func TestToolErrorKeepsTheCause(t *testing.T) {
	tests := []struct {
		name   string
		stderr string
		want   string
		wantIs error
		next   string
	}{
		{name: "a cluster that does not answer", stderr: kubectlDown, want: "Unable to connect to the server: dial tcp 192.0.2.1:443: i/o timeout", wantIs: ErrClusterUnreachable},
		{name: "an expired sign-in", stderr: kubectlSignIn, want: "Unable to connect to the server: getting credentials: exec: executable aws failed with exit code 255", wantIs: ErrSignInExpired, next: "aws sso login"},
		{name: "a refused object", stderr: `The Secret "a" is invalid: patch: Invalid value: "{\"stringData\":{\"password\":\"private-canary\"}}"`,
			want: `The Secret "a" is invalid: patch: Invalid value: "{\"stringData\":{\"password\":\"[REDACTED]\"}}"`, wantIs: ErrCommand},
		{name: "a program in a Pod that a database does not answer", stderr: "psql: dial tcp 192.0.2.7:5432: i/o timeout", want: "psql: dial tcp 192.0.2.7:5432: i/o timeout", wantIs: ErrCommand},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, toolError(tt.stderr))
			err := clusterError(fmt.Errorf("%w: kubectl get: exit 1: %s", ErrCommand, toolError(tt.stderr)))
			require.ErrorIs(t, err, tt.wantIs)
			require.Equal(t, tt.next, signInCommand(err.Error()))
		})
	}
}

// TestConfirmDoesNotWaitWithoutATerminal gives confirm a standard input that
// stays open and sends nothing, as a script or an AI tool has.
func TestConfirmDoesNotWaitWithoutATerminal(t *testing.T) {
	in, keepOpen, err := os.Pipe()
	require.NoError(t, err)
	file, err := os.Create(filepath.Join(t.TempDir(), "answers"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, errors.Join(keepOpen.Close(), in.Close(), file.Close())) })

	require.ErrorIs(t, confirm(in, "acme"), ErrNotConfirmed)
	require.ErrorIs(t, confirm(file, "acme"), ErrNotConfirmed)
	require.NoError(t, confirm(strings.NewReader("acme\n"), "acme"))
}

// TestTheNextCommandHidesSettings prints no value of config set, which can be
// a credential.
func TestTheNextCommandHidesSettings(t *testing.T) {
	s := &settings{}
	cmd := &cobra.Command{Use: "set"}
	config := &cobra.Command{Use: "config"}
	config.AddCommand(cmd)
	group := &cobra.Command{Use: "selfhosted"}
	group.AddCommand(config)
	for _, tt := range []struct{ name, arg, want string }{
		{name: "a setting", arg: "advanced.x.password=private-canary", want: "nullify selfhosted config set 'advanced.x.password=<value>'"},
		{name: "a value with an equals sign", arg: "advanced.x.url=https://a.example/?token=private-canary", want: "nullify selfhosted config set 'advanced.x.url=<value>'"},
		{name: "a name", arg: "advanced.x", want: "nullify selfhosted config set advanced.x"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var got *failure
			require.ErrorAs(t, s.failed(cmd, []string{tt.arg}, ErrNotConfirmable), &got)

			require.Equal(t, tt.want, got.next)
		})
	}
}

// TestDestructiveCommandsDoNotWaitForAnAnswer runs the changes that cannot be
// undone against a cluster that answers, with a standard input that stays open
// and sends nothing.
func TestDestructiveCommandsDoNotWaitForAnAnswer(t *testing.T) {
	restored, key := backupFixture(t)
	for _, tt := range []struct {
		name  string
		args  []string
		lease string
	}{
		{name: "uninstall", args: []string{"uninstall"}},
		{name: "uninstall with the data", args: []string{"uninstall", "--purge", "--chart", "/chart"}},
		{name: "restore", args: []string{"restore", "--from", restored, "--secrets-key", key, "--chart", "/chart"}},
		{name: "forced restore of the Secrets", args: []string{"restore", "--from", restored, "--secrets-key", key, "--secrets-only", "--force"}},
		{name: "rollback", args: []string{"rollback", "--backup", rollbackBackup(t)}},
		{name: "unlock", args: []string{"maintenance", "unlock", "--force"}, lease: leaseJSON(t, "other@laptop", time.Now())},
		{name: "upgrade without a backup", args: []string{"upgrade", "--no-backup", "--skip-verify", "--skip-preflight", "--chart", "/chart"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			calls := fakeTools(t, upgradeResponses(t, "me@host/run-1",
				response{match: "helm*history*", out: `[{"revision":3,"status":"superseded","chart":"nullify-1.2.0"},{"revision":4,"status":"deployed","chart":"nullify-1.3.0"}]`},
				response{match: "helm*show chart*", out: "version: 1.2.0\n"},
				response{match: "kubectl*get configmap nullify-operator*", out: `{"data":{"facts.json":"{\"version\":\"1.2.0\",\"databases\":[\"nullify\"]}"}}`},
				response{match: "kubectl*get deployment nullify-api*", out: `{"spec":{"template":{"spec":{"initContainers":[{"name":"wait-for-schema","image":"schema-runner"}]}}}}`},
				response{match: "kubectl*pg_restore --list*", out: tocAnswer("", 0)},
				response{match: "kubectl*get lease*", out: tt.lease},
				response{match: "helm*get manifest*", out: "kind: ConfigMap\nmetadata: {name: a}\n"},
				response{match: "kubectl*get priorityclasses*", out: `{"items":[]}`},
			))
			in, keepOpen, err := os.Pipe()
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, errors.Join(keepOpen.Close(), in.Close())) })
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()

			var stdout, stderr bytes.Buffer
			group := New(Options{})
			group.SilenceErrors = true
			group.SetIn(in)
			group.SetOut(&stdout)
			group.SetErr(&stderr)
			group.SetArgs(append(tt.args, "--apply", "--yes", "--kube-context", "prod", "--output", "json"))
			err = group.ExecuteContext(ctx)

			require.NoError(t, ctx.Err(), "the command waits for an answer")
			require.Equal(t, ExitNeedsPerson, exitCode(err), "%v", err)
			require.Equal(t, "confirmation-needed", decodeEnvelope(t, stdout.String()).ErrorCode)
			require.NotRegexp(t, ` (patch|delete|create|apply|replace|rollback|uninstall) `, strings.Join(loggedCalls(t, calls), "\n"))
		})
	}
}
