package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/nullify-platform/cli/selfhosted/profile"
	"github.com/nullify-platform/cli/selfhosted/release"
	"github.com/nullify-platform/cli/selfhosted/trust"
)

// EnvelopeSchema is the schema of the JSON that every command prints with
// --output json.
const EnvelopeSchema = "nullify.selfhosted/v1"

// Output formats of --output.
const (
	OutputText = "text"
	OutputJSON = "json"
)

// annotationProfile set to profileSkip marks a command that manages the
// install profiles and so does not apply one. profileExplicit marks a command
// that applies only the profile of --install or $NULLIFY_SELFHOSTED_INSTALL.
const (
	annotationProfile = "nullify.ai/selfhosted-profile"
	profileSkip       = "skip"
	profileExplicit   = "explicit"
)

// maxCapturedOutput is the most command text that a JSON envelope keeps.
const maxCapturedOutput = 1 << 20

// Envelope is the JSON that a command prints with --output json. It is a
// stable interface for scripts and tools: fields are only added.
type Envelope struct {
	// Schema is EnvelopeSchema.
	Schema string `json:"schema"`
	// Command is the command path without the CLI name, for example
	// "selfhosted health".
	Command string `json:"command"`
	// OK is false when the command failed. Error then tells why.
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	// ErrorCode is a stable name of the kind of error, such as locked or
	// cluster-unreachable. It is set when Error is set.
	ErrorCode string `json:"errorCode,omitempty"`
	// RetrySafe is true when the same command, repeated without a change, can
	// succeed later and does no harm. It is set when Error is set.
	RetrySafe *bool `json:"retrySafe,omitempty"`
	// NextCommand is the command to run next, when one is known.
	NextCommand string `json:"nextCommand,omitempty"`
	// Checks are the PASS, WARN, FAIL, SKIP and NOT CHECKED rows of doctor, health and
	// the other checks.
	Checks []Check `json:"checks,omitempty"`
	// Pods are the Pods that were not ready when the wait for the workloads
	// failed, as in the data of diagnose. A rollback removes these Pods.
	Pods []PodProblem `json:"pods,omitempty"`
	// Data is the result of the command. Each command documents its shape.
	Data any `json:"data,omitempty"`
	// Output is the text that the command printed and that is not in Data,
	// one line for each entry.
	Output []string `json:"output,omitempty"`
	// Truncated is true when Output was cut at 1 MiB.
	Truncated bool `json:"truncated,omitempty"`
}

// Check is one row of a check report.
type Check struct {
	Check  string `json:"check"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
	Fix    string `json:"fix,omitempty"`
}

// APICredentials returns the API base URL of an install host and the bearer
// token for it.
type APICredentials func(ctx context.Context, host string) (baseURL, token string, err error)

// DistributionOptions change how the commands reach the distribution service
// and the registries. The zero value uses the defaults.
type DistributionOptions struct {
	// HTTPClient calls the distribution service. Nil uses a client with a 5
	// minute timeout.
	HTTPClient *http.Client
	// Registry turns a registry token into a registry. Nil uses
	// release.RegistryFromToken.
	Registry func(release.RegistryToken) release.Registry
	// Keys are the trusted release signing keys. Nil uses the keys that the
	// CLI embeds.
	Keys trust.KeySet
	// Now is the clock. Nil uses time.Now.
	Now func() time.Time
	// CacheDir is the release cache. Empty uses ~/.nullify/selfhosted/releases.
	CacheDir string
}

// globalOptions are the flags of every command of the group that select the
// install, the output format and the confirmation.
type globalOptions struct {
	install string
	host    string
	distURL string
	license string
	output  string
	yes     bool
	// releaseKeyFile is --release-key-file: release keys of a Nullify test
	// install that replace the keys of the build.
	releaseKeyFile string

	profile            profile.Install
	hasProfile         bool
	licenseFromProfile bool
	distURLFromProfile bool
}

func addGlobalFlags(cmd *cobra.Command, s *settings) {
	flags := cmd.PersistentFlags()
	flags.StringVar(&s.g.install, "install", "", "install profile to use (default $"+profile.EnvInstall+", else the current profile of nullify selfhosted install use)")
	flags.StringVar(&s.g.host, "host", "", "API address of the install, for example https://nullify.example.com/api (default the profile's)")
	flags.StringVar(&s.g.distURL, "dist-url", "", "HTTPS address of the Nullify distribution service (default from the install profile, then release settings if available, then the licence or profile region)")
	flags.StringVar(&s.g.license, "license", "", "licence bundle file ("+LicenseFileName+") (default the profile's)")
	flags.StringVarP(&s.g.output, "output", "o", OutputText, "output format: text or json (json prints one envelope, schema "+EnvelopeSchema+")")
	flags.BoolVar(&s.g.yes, "yes", false, "do not ask for confirmation")
	flags.StringVar(&s.g.releaseKeyFile, "release-key-file", "", "release signing keys of a Nullify test install, which replace the keys of this CLI; refused with a licence that is not a Nullify test licence (default $"+EnvReleaseKeyFile+")")
}

// registerSurface adds the commands of the operator surface and makes every
// command of the group select its install profile and honour --output.
func registerSurface(cmd *cobra.Command, s *settings) {
	cmd.AddCommand(
		versionCommand(s),
		updateCommand(s),
		releaseCommand(s),
		bundleCommand(s),
		imagesCommand(s),
		registryCommand(s),
		configCommand(s),
		diagnoseCommand(s),
		eventsCommand(s),
		rolloutCommand(s),
		certsCommand(s),
		domainsCommand(s),
		vulndataCommand(s),
	)
	for _, child := range cmd.Commands() {
		switch child.Name() {
		case "install":
			addProfileCommands(child, s)
		case "license":
			addLicenseCommands(child, s)
		}
	}
	wrapCommands(cmd, s)
}

func wrapCommands(cmd *cobra.Command, s *settings) {
	cmd.SetFlagErrorFunc(s.flagError)
	if run := cmd.RunE; run != nil {
		cmd.RunE = func(cmd *cobra.Command, args []string) error {
			return s.run(cmd, args, run)
		}
	} else if cmd.Run == nil && cmd.HasSubCommands() {
		cmd.Args = cobra.NoArgs
		cmd.RunE = func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		}
	}
	if check := cmd.Args; check != nil {
		cmd.Args = func(cmd *cobra.Command, args []string) error {
			if err := check(cmd, args); err != nil {
				return s.argsError(cmd, args, err)
			}
			return nil
		}
	}
	for _, child := range cmd.Commands() {
		wrapCommands(child, s)
	}
}

// run selects the install profile and runs the command. With --output json
// it captures the text, the checks and the data of the command and prints
// one Envelope.
func (s *settings) run(cmd *cobra.Command, args []string, run func(*cobra.Command, []string) error) error {
	if s.opts.RootFlags != nil {
		rootHost, rootOutput := s.opts.RootFlags()
		if !cmd.Flags().Changed("output") && rootOutput != "" {
			s.g.output = rootOutput
		}
		if !cmd.Flags().Changed("host") && rootHost != "" {
			s.g.host = rootHost
		}
	}
	switch s.g.output {
	case OutputText, OutputJSON:
	default:
		return s.usageFailure(cmd, fmt.Errorf("%w: --output %q: use text or json", ErrInvalidOption, s.g.output))
	}
	cmd.SilenceUsage = true
	s.targetGiven = settingFromEnv(s.kubeContext, "K8S_CONTEXT", "")+s.kubeconfig+settingFromEnv(s.namespace, "K8S_NAMESPACE", "")+settingFromEnv(s.release, "K8S_RELEASE", "") != ""
	stdout, stderr := cmd.OutOrStdout(), cmd.ErrOrStderr()
	defer func() {
		cmd.SetOut(nil)
		cmd.SetErr(nil)
	}()
	cmd.SetErr(targetWriter{out: sharedWriter(stderr), s: s})
	if s.g.output == OutputJSON {
		stdout = targetWriter{out: stdout, s: s, json: true, keepData: slices.Contains(dataCommands, s.commandName(cmd))}
	} else if !slices.Contains(dataCommands, s.commandName(cmd)) {
		cmd.SetOut(targetWriter{out: stdout, s: s})
	}
	s.errOut = cmd.ErrOrStderr()
	s.printedContext = ""
	s.warnedReleaseKeyFile = ""
	s.warnedServedReleaseKey = ""
	start := func() error {
		if err := checkSecretReferences(cmd); err != nil {
			return err
		}
		if cmd.Annotations[annotationProfile] != profileSkip {
			if err := s.applyProfile(cmd.Annotations[annotationProfile] == profileExplicit); err != nil {
				return err
			}
		}
		if s.g.host != "" && s.opts.PrepareHost != nil {
			if err := s.opts.PrepareHost(cmd.Context(), s.g.host); err != nil {
				return err
			}
		}
		restore, err := s.copyPipes(cmd)
		defer restore()
		if err != nil {
			return err
		}
		if err := refuseMaskedInput(s.values, setFlag(cmd)); err != nil {
			return err
		}
		return run(cmd, args)
	}
	if s.g.output != OutputJSON {
		return s.failed(cmd, args, start())
	}

	sink := &jsonSink{stdout: stdout}
	cmd.SetOut(sink)
	err := s.failed(cmd, args, start())
	if sink.streamed {
		return err
	}
	if encodeErr := writeEnvelope(stdout, sink.envelope(s.commandName(cmd), err)); encodeErr != nil && err == nil {
		err = encodeErr
	}
	return err
}

// commandName returns the command path from the group name, for example
// "selfhosted health".
func (s *settings) commandName(cmd *cobra.Command) string {
	path := strings.Fields(cmd.CommandPath())
	group := firstNonEmpty(s.opts.Use, "selfhosted")
	for i, word := range path {
		if word == group {
			return strings.Join(path[i:], " ")
		}
	}
	return cmd.CommandPath()
}

func writeEnvelope(w io.Writer, e Envelope) error {
	encoder := json.NewEncoder(w)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(e); err != nil {
		return fmt.Errorf("write the JSON output: %w", err)
	}
	return nil
}

// jsonSink stands in for the standard output of a command with --output
// json. It keeps the text, the check rows and the data of the command.
type jsonSink struct {
	stdout    io.Writer
	text      bytes.Buffer
	truncated bool
	checks    []Check
	data      any
	hasData   bool
	// streamed is true when the command printed its own envelopes, for
	// example health --watch.
	streamed bool
}

func (j *jsonSink) Write(p []byte) (int, error) {
	room := maxCapturedOutput - j.text.Len()
	if room < len(p) {
		j.truncated = true
		if room > 0 {
			j.text.Write(p[:room])
		}
		return len(p), nil
	}
	return j.text.Write(p)
}

func (j *jsonSink) addCheck(result checkResult) {
	j.checks = append(j.checks, Check{Check: result.check, Status: result.status, Detail: result.detail, Fix: result.fix})
}

func (j *jsonSink) envelope(command string, err error) Envelope {
	e := Envelope{Schema: EnvelopeSchema, Command: command, OK: err == nil || isOutcome(err), Checks: j.checks, Truncated: j.truncated}
	if err != nil {
		e.Error = err.Error()
	}
	var failed *failure
	if errors.As(err, &failed) {
		e.Error, e.ErrorCode, e.RetrySafe, e.NextCommand = failed.err.Error(), failed.code, new(failed.retrySafe), failed.next
	}
	var unready *failedPodsError
	if errors.As(err, &unready) {
		e.Pods = unready.pods
	}
	text := bytes.TrimSpace(j.text.Bytes())
	switch {
	case j.hasData:
		e.Data = j.data
		e.Output = lines(text)
	case len(text) > 0 && json.Valid(text):
		e.Data = json.RawMessage(text)
	default:
		e.Output = lines(text)
	}
	return e
}

func lines(text []byte) []string {
	if len(text) == 0 {
		return nil
	}
	return strings.Split(string(text), "\n")
}

// jsonOutput returns the sink of a command that runs with --output json.
func jsonOutput(cmd *cobra.Command) (*jsonSink, bool) {
	sink, ok := cmd.OutOrStdout().(*jsonSink)
	return sink, ok
}

// setData sets the data of the JSON envelope when w is the standard output
// of a command with --output json.
func setData(w io.Writer, data any) {
	if sink, ok := w.(*jsonSink); ok {
		sink.data, sink.hasData = data, true
	}
}

// emit gives the result of a command: the data in the JSON envelope, or the
// text that text prints.
func emit(cmd *cobra.Command, data any, text func(w io.Writer) error) error {
	if sink, ok := jsonOutput(cmd); ok {
		sink.data, sink.hasData = data, true
		return nil
	}
	return text(cmd.OutOrStdout())
}

// applyProfile reads the install profile of --install, $NULLIFY_SELFHOSTED_INSTALL
// or the current profile, and fills the settings that no flag and no
// environment variable set. The current profile does not apply to a command that
// is for another kube context, or that takes only an explicit profile.
func (s *settings) applyProfile(explicit bool) error {
	if s.g.hasProfile {
		return nil
	}
	store, err := profile.Default()
	if err != nil {
		return err
	}
	f, err := store.Load()
	if err != nil {
		return err
	}
	selected := firstNonEmpty(s.g.install, os.Getenv(profile.EnvInstall))
	if selected == "" && explicit {
		return nil
	}
	p, ok, err := f.Select(selected)
	if err != nil || !ok {
		return err
	}
	kubeContext := settingFromEnv(s.kubeContext, "K8S_CONTEXT", "")
	if selected == "" && kubeContext != "" && kubeContext != p.KubeContext {
		return nil
	}
	s.g.profile, s.g.hasProfile = p, true

	fill := func(value *string, env, fromProfile string) {
		if *value == "" && (env == "" || os.Getenv(env) == "") {
			*value = fromProfile
		}
	}
	if kubeContext == "" {
		s.profileContext = p.KubeContext
	}
	fill(&s.kubeContext, "K8S_CONTEXT", p.KubeContext)
	fill(&s.kubeconfig, "", p.Kubeconfig)
	fill(&s.namespace, "K8S_NAMESPACE", p.Namespace)
	fill(&s.release, "K8S_RELEASE", p.Release)
	fill(&s.g.host, "", p.Host)
	if s.g.distURL == "" && p.DistURL != "" {
		s.g.distURLFromProfile = true
	}
	fill(&s.g.distURL, "", p.DistURL)
	if s.g.license == "" && p.License != "" {
		s.g.licenseFromProfile = true
	}
	fill(&s.g.license, "", p.License)
	return nil
}

// errAirgapped is returned when a command needs Nullify and the install
// profile or the licence is air-gapped.
var errAirgapped = errors.New("the install is air-gapped: this command calls Nullify; use the offline bundle (nullify selfhosted bundle import) instead, or nullify selfhosted release download --bundle --arch <amd64|arm64> on a connected machine")
