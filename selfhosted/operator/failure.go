package operator

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/nullify-platform/cli/selfhosted/profile"
	"github.com/nullify-platform/cli/selfhosted/release"
	"github.com/nullify-platform/cli/selfhosted/trust"
)

// Exit codes of the command group. ExitUpdateAvailable, ExitValuesRefused and
// ExitNeedsAction are the results that are not failures.
const (
	// ExitFailed is a check or an operation that failed.
	ExitFailed = 1
	// ExitSignIn is a sign-in or a licence that expired or that a service refuses.
	ExitSignIn = 2
	// ExitUnreachable is a cluster or a service that does not answer.
	ExitUnreachable = 3
	// ExitUsage is a wrong command, flag or value, or an answer that is missing.
	ExitUsage = 4
	// ExitNeedsPerson is a change that needs a confirmation, or a step that
	// only a person can do.
	ExitNeedsPerson = 5
	// ExitBusy is a release that another operation changes, or left unfinished.
	ExitBusy = 6
)

// exitCodeHelp documents the exit codes in the help of the group.
const exitCodeHelp = `Exit codes:
  0   done, or nothing to do
  1   a check or the operation failed
  2   a sign-in or the licence expired, or a service refuses it
  3   the cluster or a service does not answer
  4   wrong command, flag or value, or a missing answer
  5   a confirmation (--confirm-release) or a step of a person is needed
  6   another operation changes the release, or stopped before its end
  10  upgrade --check, update check: a newer release is available
  11  upgrade --check: a newer release is available and refuses the values
  12  the change is done and the release serves, but a check needs an action`

// failureClass is what a script needs to know about one kind of error.
type failureClass struct {
	err  error
	code string
	exit int
	// retrySafe is true when the same command, repeated without a change, can
	// succeed later and does no harm.
	retrySafe bool
	// next is the command to run next, after "nullify selfhosted ", without
	// the flags that select the release. Empty names none.
	next string
}

// failureClasses are in order: an error that wraps several of them has the
// first one.
var failureClasses = []failureClass{
	{err: ErrGitHubAppPending, code: "github-app-pending", exit: ExitFailed},
	{err: ErrNoAutoRollback, code: "not-rolled-back", exit: ExitFailed, next: "maintenance status"},
	{err: ErrRolledBack, code: "rolled-back", exit: ExitFailed, next: "health"},
	{err: ErrLeaseLost, code: "lock-lost", exit: ExitBusy, next: "maintenance status"},
	{err: ErrReleaseChanged, code: "release-changed", exit: ExitBusy, retrySafe: true},
	{err: errStoppedEarly, code: "interrupted", exit: ExitFailed, retrySafe: true},
	{err: ErrInterrupted, code: "interrupted", exit: ExitFailed, next: "maintenance status"},
	{err: ErrMaintenanceKept, code: "maintenance-kept", exit: ExitFailed, next: "maintenance status"},
	{err: ErrMaintenanceLocked, code: "locked", exit: ExitBusy, retrySafe: true, next: "maintenance status"},
	{err: ErrUnfinishedJournal, code: "unfinished-operation", exit: ExitBusy, next: "maintenance status"},
	{err: ErrUnfinishedUpgrade, code: "unfinished-upgrade", exit: ExitBusy, next: "doctor"},
	{err: errHookJobRuns, code: "helm-pending", exit: ExitBusy, retrySafe: true},
	{err: ErrNoJournal, code: "nothing-to-resume", exit: ExitFailed, next: "maintenance status"},
	{err: ErrHelmPending, code: "helm-pending", exit: ExitBusy, next: "doctor --fix"},
	{err: ErrMigrationRunning, code: "migration-running", exit: ExitBusy, retrySafe: true, next: "logs migrate"},
	{err: ErrFirstImportRuns, code: "first-import-running", exit: ExitBusy, retrySafe: true, next: "vulndata status"},
	{err: ErrWorkRuns, code: "work-running", exit: ExitBusy, retrySafe: true, next: "health"},
	{err: ErrNotConfirmable, code: "confirmation-needed", exit: ExitNeedsPerson},
	{err: ErrNotConfirmed, code: "confirmation-needed", exit: ExitNeedsPerson},
	{err: ErrPersonNeeded, code: "person-needed", exit: ExitNeedsPerson, retrySafe: true},
	{err: ErrSignInExpired, code: "cluster-sign-in", exit: ExitSignIn},
	{err: ErrContextNotFound, code: "context-not-found", exit: ExitUsage, next: "install list"},
	{err: ErrNoKubeContext, code: "context-needed", exit: ExitUsage, next: "install list"},
	{err: ErrClusterMismatch, code: "cluster-mismatch", exit: ExitUsage, next: "install list"},
	{err: ErrClusterUnreachable, code: "cluster-unreachable", exit: ExitUnreachable, retrySafe: true},
	{err: ErrConnectionLost, code: "connection-lost", exit: ExitUnreachable, next: "health"},
	{err: ErrAPIAuth, code: "api-sign-in", exit: ExitSignIn},
	{err: release.ErrUnauthorized, code: "licence-refused", exit: ExitSignIn, next: "license show"},
	{err: release.ErrForbidden, code: "licence-refused", exit: ExitSignIn, next: "license show"},
	{err: release.ErrQuotaExceeded, code: "quota-exceeded", exit: ExitFailed, retrySafe: true},
	{err: trust.ErrNoReleaseKeys, code: "no-release-keys", exit: ExitFailed},
	{err: release.ErrCLITooOld, code: "cli-too-old", exit: ExitFailed},
	{err: ErrNamespaceMissing, code: "namespace-missing", exit: ExitUsage},
	{err: ErrKeysLost, code: "keys-lost", exit: ExitFailed, next: "doctor --fix"},
	{err: ErrSetupIncomplete, code: "setup-incomplete", exit: ExitFailed, retrySafe: true},
	{err: ErrChecksFailed, code: "checks-failed", exit: ExitFailed, retrySafe: true, next: "doctor --fix"},
	{err: ErrPodRefused, code: "pod-refused", exit: ExitFailed, next: "doctor"},
	{err: ErrPodBlocked, code: "pod-blocked", exit: ExitFailed, retrySafe: true, next: "doctor"},
	{err: ErrTimeout, code: "timed-out", exit: ExitFailed, retrySafe: true, next: "health"},
	{err: ErrToolMissing, code: "tool-missing", exit: ExitUsage},
	{err: ErrReleaseMissing, code: "release-missing", exit: ExitUsage, next: "status"},
	{err: ErrReleaseExists, code: "release-exists", exit: ExitUsage, next: "upgrade"},
	{err: ErrSecretConflict, code: "secret-conflict", exit: ExitFailed},
	{err: ErrBackupNotFit, code: "backup-does-not-fit", exit: ExitNeedsPerson, retrySafe: true},
	{err: ErrDatabaseMissing, code: "database-missing", exit: ExitNeedsPerson, retrySafe: true},
	{err: ErrObjectStorePath, code: "object-store-path", exit: ExitFailed, retrySafe: true},
	{err: ErrRestoreNeeds, code: "restore-needs-objects", exit: ExitNeedsPerson, retrySafe: true},
	{err: ErrSecretIncomplete, code: "secret-incomplete", exit: ExitFailed, next: "secrets init"},
	{err: ErrChartRefuses, code: "values-refused", exit: ExitUsage},
	{err: errAirgapped, code: "airgapped", exit: ExitUsage, next: "bundle import --help"},
	{err: errNoLicense, code: "licence-needed", exit: ExitUsage},
	{err: ErrNoChart, code: "chart-needed", exit: ExitUsage},
	{err: ErrOutputExists, code: "output-exists", exit: ExitUsage},
	{err: profile.ErrNotFound, code: "profile-not-found", exit: ExitUsage, next: "install list"},
	{err: profile.ErrInvalidConfig, code: "profile-invalid", exit: ExitUsage},
	{err: ErrUnknownCommand, code: "unknown-command", exit: ExitUsage},
	{err: ErrInvalidOption, code: "invalid-option", exit: ExitUsage},
}

// failure is an error of a command with its class and the command to run
// next.
type failure struct {
	err       error
	code      string
	exit      int
	retrySafe bool
	next      string
	// text adds the target to the commands that the cause names.
	text func(string) string
}

// Error returns the cause, then the next command when the cause does not
// name it.
func (f *failure) Error() string {
	text := f.err.Error()
	if f.text != nil {
		text = f.text(text)
	}
	if f.next == "" || strings.Contains(text, f.next) {
		return text
	}
	return text + "\nNext: " + f.next
}

func (f *failure) Unwrap() error { return f.err }

// ExitCode returns the exit code of the command.
func (f *failure) ExitCode() int { return f.exit }

// failed returns the failure of err. A nil error stays nil.
func (s *settings) failed(cmd *cobra.Command, args []string, err error) error {
	if err == nil {
		return nil
	}
	var outcome *outcomeError
	if errors.As(err, &outcome) {
		return &failure{err: err, code: outcomeCodes[outcome.code], exit: outcome.code, text: s.commandText}
	}

	var network *url.Error
	class := failureClass{code: "failed", exit: ExitFailed, retrySafe: !s.changesCluster(cmd), next: "doctor"}
	if i := slices.IndexFunc(failureClasses, func(c failureClass) bool { return errors.Is(err, c.err) }); i >= 0 {
		class = failureClasses[i]
	} else if errors.As(err, &network) {
		class = failureClass{code: "service-unreachable", exit: ExitUnreachable, retrySafe: true}
	}

	f := &failure{err: err, code: class.code, exit: class.exit, retrySafe: class.retrySafe, text: s.commandText}
	var outdated *release.OutdatedCLIError
	if errors.As(err, &outdated) {
		f.next, f.err = s.cliUpdate(err, outdated.Version)
		return f
	}
	var tooNew *release.TooNewCLIError
	if errors.As(err, &tooNew) {
		f.next, f.err = s.cliUpdate(err, tooNew.Version)
		return f
	}
	switch class.err {
	case ErrNotConfirmable:
		f.next = s.sameCommand(cmd, args, "apply", "yes")
	case ErrNotConfirmed:
		if cmd.Flags().Lookup("confirm-release") != nil && strings.Contains(err.Error(), "typed text is not the value") {
			f.next = s.sameCommand(cmd, args, "apply", "yes")
			break
		}
		f.next = s.sameCommand(cmd, args, "yes") + " --yes"
	case errHookJobRuns:
		if flag := cmd.Flags().Lookup("confirm-release"); flag != nil && flag.Changed {
			f.next = s.sameCommand(cmd, args, "apply", "yes")
			break
		}
		f.next = s.sameCommand(cmd, args)
	case ErrGitHubAppPending:
		var pending *githubAppPending
		_ = errors.As(err, &pending)
		f.next = pending.next
		if f.next == "" {
			f.next = s.sameCommand(cmd, args, append(pending.without, "replace")...)
		}
		if errors.Is(err, ErrPersonNeeded) {
			f.exit = ExitNeedsPerson
		}
	case ErrSetupIncomplete:
		f.next = s.sameCommand(cmd, args)
	case ErrInterrupted:
		var run *interruptedRun
		if errors.As(err, &run) {
			for _, name := range run.flags {
				_ = cmd.Flags().Set(name, "true")
			}
			f.next, f.retrySafe = s.sameCommand(cmd, args), run.next == ""
			if run.next != "" {
				f.next = "nullify selfhosted " + run.next + s.targetFlags()
			}
			break
		}
		if s.changesCluster(cmd) && s.commandName(cmd) != "selfhosted doctor" {
			f.next = "nullify selfhosted " + class.next + s.targetFlags()
			break
		}
		f.next, f.retrySafe = s.sameCommand(cmd, args), true
	case ErrClusterUnreachable:
		f.next = "kubectl" + s.kubeFlags("--context") + " cluster-info"
	case ErrSignInExpired:
		f.next = signInCommand(err.Error())
	case ErrAPIAuth:
		f.next = "nullify auth login"
	case ErrInvalidOption, ErrUnknownCommand, ErrChartRefuses, ErrNoChart, ErrOutputExists, errNoLicense:
		f.next = "nullify " + s.commandName(cmd) + " --help"
	default:
		if class.next != "" && s.commandName(cmd) != "selfhosted "+class.next {
			f.next = "nullify selfhosted " + class.next + s.targetFlags()
		}
	}
	return f
}

// outcomeCodes are the error codes of the results that are not failures.
var outcomeCodes = map[int]string{
	ExitUpdateAvailable: "update-available",
	ExitValuesRefused:   "update-refuses-values",
	ExitNeedsAction:     "needs-action",
}

// kubeFlags are the flags that select the cluster for a tool whose context
// flag is contextFlag.
func (s *settings) kubeFlags(contextFlag string) string {
	k := kube{context: settingFromEnv(s.kubeContext, "K8S_CONTEXT", ""), kubeconfig: s.kubeconfig}
	return k.clusterFlags(contextFlag)
}

// targetFlags are the flags that select the release of this command, so that
// the next command does not act on another one.
func (s *settings) targetFlags() string {
	flags := s.kubeFlags("--kube-context")
	for _, target := range []struct{ flag, value string }{
		{"--namespace", settingFromEnv(s.namespace, "K8S_NAMESPACE", "")},
		{"--release", settingFromEnv(s.release, "K8S_RELEASE", "")},
	} {
		if target.value != "" {
			flags += " " + target.flag + " " + shellWord(target.value)
		}
	}
	return flags
}

// sameCommand is the command line of cmd, without the flags of without. It
// holds no secret: commandLine hides what is not known to be safe, and the
// one-time GitHub code is left out.
func (s *settings) sameCommand(cmd *cobra.Command, args []string, without ...string) string {
	command := "nullify " + s.commandName(cmd)
	for _, arg := range args {
		if key, _, isSetting := strings.Cut(arg, "="); isSetting {
			arg = key + "=" + hiddenValue
		}
		command += " " + shellWord(arg)
	}
	return commandLine(command, cmd.Flags(), append(without, "code", "github-code")...)
}

// usageFailure prints the envelope of a command line that did not parse when
// --output json is on it, and returns the failure. The usage of the command
// is not printed: it would bury the error.
func (s *settings) usageFailure(cmd *cobra.Command, err error) error {
	cmd.SilenceUsage = true
	failed := s.failed(cmd, nil, err)
	if s.g.output != OutputJSON && !jsonRequested(os.Args) {
		return failed
	}
	return errors.Join(failed, writeEnvelope(cmd.OutOrStdout(), (&jsonSink{}).envelope(s.commandName(cmd), failed)))
}

// jsonRequested reports --output json on a command line. The flags after a
// flag that does not parse are not read, so the command line decides.
func jsonRequested(args []string) bool {
	for i, arg := range args {
		if arg == "--output="+OutputJSON || arg == "-o="+OutputJSON || arg == "-o"+OutputJSON ||
			((arg == "--output" || arg == "-o") && i+1 < len(args) && args[i+1] == OutputJSON) {
			return true
		}
	}
	return false
}

// flagError explains a flag that does not parse.
func (s *settings) flagError(cmd *cobra.Command, err error) error {
	if errors.Is(err, pflag.ErrHelp) {
		return err
	}
	text := err.Error()
	if strings.HasPrefix(text, "unknown flag: --json") {
		text += ": use --output json"
	} else if name, ok := strings.CutPrefix(text, "unknown flag: --"); ok {
		text += didYouMean(name, namesOfFlags(cmd), "--")
	}
	return s.usageFailure(cmd, fmt.Errorf("%w: %s", ErrInvalidOption, text))
}

// argsError explains arguments that the command does not take.
func (s *settings) argsError(cmd *cobra.Command, args []string, err error) error {
	if !cmd.HasSubCommands() || len(args) == 0 {
		return s.usageFailure(cmd, fmt.Errorf("%w: %w", ErrInvalidOption, err))
	}
	var names []string
	for _, child := range cmd.Commands() {
		if child.IsAvailableCommand() {
			names = append(names, child.Name())
		}
	}
	return s.usageFailure(cmd, fmt.Errorf("%w %q for %q%s", ErrUnknownCommand, args[0], cmd.CommandPath(), didYouMean(args[0], names, "")))
}

func namesOfFlags(cmd *cobra.Command) []string {
	var names []string
	cmd.Flags().VisitAll(func(f *pflag.Flag) {
		if !f.Hidden {
			names = append(names, f.Name)
		}
	})
	return names
}

// didYouMean names the closest of names to word, or "" when none is close.
func didYouMean(word string, names []string, prefix string) string {
	best, distance := "", len(word)/3+2
	for _, name := range names {
		if d := editDistance(word, name); d < distance {
			best, distance = name, d
		}
	}
	if best == "" {
		return ""
	}
	return ". Did you mean " + prefix + best + "?"
}

// editDistance is the number of letters to add, remove or change to make b
// of a.
func editDistance(a, b string) int {
	row := make([]int, len(b)+1)
	for j := range row {
		row[j] = j
	}
	for i := range len(a) {
		diagonal := row[0]
		row[0] = i + 1
		for j := range len(b) {
			change := diagonal
			if a[i] != b[j] {
				change++
			}
			diagonal = row[j+1]
			row[j+1] = min(change, diagonal+1, row[j]+1)
		}
	}
	return row[len(b)]
}

// annotationSecret marks a flag that names a secret by reference.
const annotationSecret = "nullify.ai/selfhosted-secret"

// The forms that a secret flag takes. secretFormPath also takes the path of a
// PEM file without file:.
const (
	secretFormReference = "file:<path> or env:<variable>"
	secretFormPath      = "<path>, file:<path> or env:<variable>"
)

// pemFlags are the secret flags that name a PEM file.
var pemFlags = []string{"github-private-key", "tls-cert", "tls-key"}

// secretFlag adds a flag that names a secret by reference. A value on the
// command line shows in the shell history, the process list and the transcript
// of an AI tool.
func secretFlag(f *pflag.FlagSet, value *string, name, usage string) {
	form := secretFormReference
	if slices.Contains(pemFlags, name) {
		form = secretFormPath
	}
	f.StringVar(value, name, "", usage+" ("+form+")")
	f.Lookup(name).Annotations = map[string][]string{annotationSecret: {form}}
}

// isSecretReference reports a value that names a secret and does not hold it.
func isSecretReference(value string) bool {
	return strings.HasPrefix(value, "file:") || strings.HasPrefix(value, "env:")
}

// checkSecretReferences refuses a secret flag that holds a value and not a
// reference. The error does not repeat the value.
func checkSecretReferences(cmd *cobra.Command) error {
	var refused error
	cmd.Flags().Visit(func(f *pflag.Flag) {
		form := f.Annotations[annotationSecret]
		value := f.Value.String()
		if refused != nil || form == nil || value == "" || isSecretReference(value) {
			return
		}
		if form[0] == secretFormPath && !strings.ContainsAny(value, "\n\r") {
			return
		}
		refused = fmt.Errorf("%w: --%s takes %s, not the value itself, which would show in the shell history and the process list. Nothing changed", ErrInvalidOption, f.Name, form[0])
	})
	return refused
}
