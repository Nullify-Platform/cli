package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/nullify-platform/cli/selfhosted/redact"
)

// kube runs kubectl and helm against one kubeconfig context, namespace and
// release. An empty context uses the current context of the kubeconfig.
type kube struct {
	context    string
	kubeconfig string
	namespace  string
	release    string
	stdout     io.Writer
	stderr     io.Writer
	opts       Options
	// licenseSecret names the licence Secret of a release that is not installed
	// yet, when its values do not use the default name.
	licenseSecret string
	// nodeAutoscaler is set when the operator says that the cluster adds
	// nodes for Pending Pods (--node-autoscaler).
	nodeAutoscaler bool
	// blockLimit is how long a wait goes on with a Pod that can still start.
	// Zero is the usual limit.
	blockLimit time.Duration
	// command is the command line of the running command, without its flags.
	command string
	// commandLine is command with the flags of the operator, except
	// --confirm-release. It never has the value of a --set.
	commandLine string
	// confirmValue keeps the result of confirmation.
	confirmValue string
	// jobsNamespace is the Job namespace of the release, which also runs
	// workloads of the chart. Empty when it is the release namespace or not
	// known.
	jobsNamespace string
	// directReads reads the cluster in this process (readCluster).
	directReads bool
}

// withJobs returns k with the Job namespace of the release values.
func (k *kube) withJobs(values *chartValues) *kube {
	other := *k
	if jobs := values.jobsNamespace(k.namespace); jobs != k.namespace {
		other.jobsNamespace = jobs
	}
	return &other
}

// licenseAuthority returns the injected LicenseAuthority, else the Job of the
// release.
func (k *kube) licenseAuthority() LicenseAuthority {
	if k.opts.License != nil {
		return k.opts.License
	}
	return clusterLicenseAuthority{k: k}
}

// catalog returns the Catalog of the Options, which setup takes from its chart,
// else DefaultCatalog.
func (k *kube) catalog() *Catalog {
	if k.opts.Catalog != nil {
		return k.opts.Catalog
	}
	return DefaultCatalog()
}

func (k *kube) kubectlArgs(args []string) []string {
	var global []string
	if k.context != "" {
		global = append(global, "--context", k.context)
	}
	if k.kubeconfig != "" {
		global = append(global, "--kubeconfig", k.kubeconfig)
	}
	return append(global, args...)
}

func (k *kube) helmArgs(args []string) []string {
	var global []string
	if k.context != "" {
		global = append(global, "--kube-context", k.context)
	}
	if k.kubeconfig != "" {
		global = append(global, "--kubeconfig", k.kubeconfig)
	}
	return append(append(global, "--namespace", k.namespace), args...)
}

// clientSideApply is the flag of Helm 4 for changes that the client computes.
// Helm 3 does not know it.
const clientSideApply = "--server-side=false"

// helmMajor returns the major version of helm and its version text. The major
// version is 0 when the text holds no version.
func helmMajor(ctx context.Context) (int, string, error) {
	out, err := capture(ctx, nil, "helm version", "helm", "version", "--short")
	if err != nil {
		return 0, "", err
	}
	version := strings.TrimSpace(string(out))
	match := helmVersionPattern.FindStringSubmatch(version)
	if match == nil {
		return 0, version, nil
	}
	major, err := strconv.Atoi(match[1])
	return major, version, err
}

// helmHint is a helm command for the operator to run. It names the cluster
// and the namespace of the release, because the current context of the
// operator can be another cluster.
func (k *kube) helmHint(command string) string {
	hint := "helm " + command + " --namespace " + k.namespace + k.clusterFlags("--kube-context")
	if strings.HasPrefix(command, "rollback ") {
		hint += " (with Helm 4, add " + clientSideApply + ")"
	}
	return hint
}

// kubectlHint is a kubectl command for the operator to run, as helmHint.
func (k *kube) kubectlHint(command string) string {
	return "kubectl" + k.clusterFlags("--context") + " --namespace " + k.namespace + " " + command
}

func (k *kube) clusterFlags(contextFlag string) string {
	var flags string
	if k.context != "" {
		flags += " " + contextFlag + " " + shellWord(k.context)
	}
	if k.kubeconfig != "" {
		flags += " --kubeconfig " + shellWord(k.kubeconfig)
	}
	return flags
}

var plainShellWord = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./-]+$`)

// shellWord quotes word for a POSIX shell when it needs quotes.
func shellWord(word string) string {
	if plainShellWord.MatchString(word) {
		return word
	}
	return "'" + strings.ReplaceAll(word, "'", `'\''`) + "'"
}

// kubectl runs kubectl and returns its stdout.
func (k *kube) kubectl(ctx context.Context, args ...string) ([]byte, error) {
	if k.directReads && slices.Contains(verbArgs(args)[:1], "get") {
		return readCluster(ctx, k.kubectlArgs(args))
	}
	return capture(ctx, nil, label("kubectl", verbArgs(args)), "kubectl", k.kubectlArgs(args)...)
}

// kubectlIn runs kubectl in the release namespace and returns its stdout.
func (k *kube) kubectlIn(ctx context.Context, args ...string) ([]byte, error) {
	run := func(ctx context.Context) ([]byte, error) {
		return k.kubectl(ctx, append([]string{"--namespace", k.namespace}, args...)...)
	}
	if !slices.Contains(repeatableCalls, args[0]) {
		return run(ctx)
	}
	return reconnect(ctx, run)
}

// repeatableCalls are the kubectl calls of kubectlIn that have the same result
// when they run twice: reads, waits and merge patches.
var repeatableCalls = []string{"get", "rollout", "patch"}

// reconnectLimit is how long an operation that holds the maintenance lock
// tries again when it cannot reach the cluster, and reconnectDelay the time
// between two tries. Tests replace them.
var (
	reconnectLimit = 3 * time.Minute
	reconnectDelay = 5 * time.Second
)

// reconnectKey marks the context of an operation that holds the maintenance
// lock.
type reconnectKey struct{}

// reconnect runs a repeatable call. In an operation that holds the maintenance
// lock, it runs the call again while the cluster cannot be reached, so a short
// loss of the connection does not end the operation. The calls that call makes
// with its context are not tried again on their own.
func reconnect(ctx context.Context, call func(context.Context) ([]byte, error)) ([]byte, error) {
	once := context.WithValue(ctx, reconnectKey{}, nil)
	out, err := call(once)
	for deadline := time.Now().Add(reconnectLimit); err != nil && ctx.Value(reconnectKey{}) != nil && connectionLost(err) && time.Now().Before(deadline); {
		if sleep(ctx, reconnectDelay) != nil {
			break
		}
		out, err = call(once)
	}
	return out, err
}

// lostConnections are the texts of kubectl and helm for a cluster that did not
// answer at all.
var lostConnections = []string{"cluster unreachable", "failed to download openapi", "Unable to connect to the server", "The connection to the server", "no such host", "i/o timeout"}

// connectionLost reports the error of a call that did not reach the cluster.
func connectionLost(err error) bool {
	return slices.ContainsFunc(lostConnections, func(sign string) bool { return strings.Contains(err.Error(), sign) })
}

// kubectlStream runs kubectl in the release namespace with the given streams.
func (k *kube) kubectlStream(ctx context.Context, stdin io.Reader, stdout io.Writer, args ...string) error {
	return k.kubectlStreamEnv(ctx, nil, stdin, stdout, args...)
}

// kubectlStreamEnv runs kubectl in the release namespace with extra environment
// overrides and the given streams.
func (k *kube) kubectlStreamEnv(ctx context.Context, env map[string]string, stdin io.Reader, stdout io.Writer, args ...string) error {
	if args[0] == "logs" {
		masked := &logWriter{out: stdout}
		defer masked.flush()
		stdout = masked
	}
	return streamEnv(ctx, stdin, stdout, k.stderr, mergeEnvironment(nil, env), label("kubectl", args), "kubectl", k.kubectlArgs(append([]string{"--namespace", k.namespace}, args...))...)
}

// helm runs helm in the release namespace and returns its stdout.
func (k *kube) helm(ctx context.Context, args ...string) ([]byte, error) {
	return capture(ctx, nil, label("helm", args), "helm", k.helmArgs(args)...)
}

// helmStream runs helm in the release namespace with its output on the
// command's streams, for long operations the operator watches.
func (k *kube) helmStream(ctx context.Context, args ...string) error {
	return stream(ctx, nil, k.stdout, k.stderr, label("helm", args), "helm", k.helmArgs(args)...)
}

// apply applies a manifest in the release namespace.
func (k *kube) apply(ctx context.Context, manifest []byte) error {
	_, err := capture(ctx, bytes.NewReader(manifest), "kubectl apply", "kubectl", k.kubectlArgs([]string{"--namespace", k.namespace, "apply", "-f", "-"})...)
	return err
}

// create creates the objects of a manifest in the release namespace and
// fails when one exists. flags are more flags of kubectl create.
func (k *kube) create(ctx context.Context, manifest []byte, flags ...string) error {
	args := append([]string{"--namespace", k.namespace, "create", "-f", "-"}, flags...)
	_, err := capture(ctx, bytes.NewReader(manifest), "kubectl create", "kubectl", k.kubectlArgs(args)...)
	return err
}

// replace replaces the existing objects of a manifest.
func (k *kube) replace(ctx context.Context, manifest []byte) error {
	_, err := capture(ctx, bytes.NewReader(manifest), "kubectl replace", "kubectl", k.kubectlArgs([]string{"--namespace", k.namespace, "replace", "-f", "-"})...)
	return err
}

// getJSON reads one object or list from the release namespace into out.
func (k *kube) getJSON(ctx context.Context, out any, args ...string) error {
	data, err := k.kubectlIn(ctx, append(append([]string{"get"}, args...), "-o", "json")...)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("decode kubectl get %s: %w", strings.Join(args, " "), err)
	}
	return nil
}

// getRelease reads the objects that the chart made, in the release namespace
// and in the Job namespace, into the list out.
func (k *kube) getRelease(ctx context.Context, out any, resources string) error {
	selector := []string{resources, "--selector", releaseSelector(k.release)}
	if k.jobsNamespace == "" {
		return k.getJSON(ctx, out, selector...)
	}

	var list struct {
		Items []json.RawMessage `json:"items"`
	}
	if err := k.getJSON(ctx, &list, selector...); err != nil {
		return err
	}
	items := list.Items
	list.Items = nil
	if err := k.in(k.jobsNamespace).getJSON(ctx, &list, selector...); err != nil {
		return err
	}
	list.Items = append(items, list.Items...)
	data, err := json.Marshal(list)
	if err != nil {
		return fmt.Errorf("encode the %s of release %s: %w", resources, k.release, err)
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("decode the %s of release %s: %w", resources, k.release, err)
	}
	return nil
}

// getAny reads objects of any namespace or of the cluster into out.
func (k *kube) getAny(ctx context.Context, out any, args ...string) error {
	data, err := k.kubectl(ctx, append(append([]string{"get"}, args...), "-o", "json")...)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("decode kubectl get %s: %w", strings.Join(args, " "), err)
	}
	return nil
}

// contextName returns the kubeconfig context the commands use.
func (k *kube) contextName(ctx context.Context) (string, error) {
	if k.context != "" {
		return k.context, nil
	}
	out, err := k.kubectl(ctx, "config", "current-context")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// helmListAnyStatus are the helm list flags that select a release in any
// status. Helm 3 has --all for this, and Helm 4 removed it; both versions
// accept the status flags.
var helmListAnyStatus = []string{"--deployed", "--failed", "--pending", "--superseded", "--uninstalling", "--uninstalled"}

// releaseInstalled reports whether helm has a revision of the release in any
// status.
func (k *kube) releaseInstalled(ctx context.Context) (bool, error) {
	args := append(append([]string{"list"}, helmListAnyStatus...), "--filter", "^"+k.release+"$", "--output", "json")
	out, err := k.helm(ctx, args...)
	if err != nil {
		return false, unreachable(err)
	}
	var releases []struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(out, &releases); err != nil {
		return false, fmt.Errorf("decode helm list: %w", err)
	}
	return len(releases) > 0, nil
}

// installRecord tells what the cluster knows of a release.
type installRecord int

const (
	// recordNone means that the release is not installed.
	recordNone installRecord = iota
	// recordHelm means that helm has a revision of the release.
	recordHelm
	// recordFacts means that the chart is applied and helm has no revision: another
	// tool, such as Argo CD, rendered it.
	recordFacts
)

// installRecord reads what the cluster knows of the release. releaseInstalled
// answers only for a command that needs a revision of helm.
func (k *kube) installRecord(ctx context.Context) (installRecord, error) {
	installed, err := k.releaseInstalled(ctx)
	if err != nil {
		return recordNone, err
	}
	if installed {
		return recordHelm, nil
	}

	out, err := k.kubectlIn(ctx, "get", "configmaps", "--field-selector", "metadata.name="+name(k.release, "operator"), "--output=name")
	if err != nil {
		return recordNone, fmt.Errorf("read the facts of release %s: %w", k.release, unreachable(err))
	}
	if strings.TrimSpace(string(out)) == "" {
		return recordNone, nil
	}
	return recordFacts, nil
}

// helmKnowsNoRelease reports whether err is the answer of helm for a release
// without a revision.
func helmKnowsNoRelease(err error) bool {
	return err != nil && strings.Contains(err.Error(), "release: not found")
}

// missingContext matches the kubectl and helm error for a context that the
// kubeconfig does not have.
var missingContext = regexp.MustCompile(`context "[^"]*" does not exist`)

// unreachable adds the way out to the error of a call that could not reach
// the cluster. Other errors pass unchanged.
func unreachable(err error) error {
	if errors.Is(err, ErrContextNotFound) || errors.Is(err, ErrClusterUnreachable) || errors.Is(err, ErrSignInExpired) {
		return err
	}
	text := err.Error()
	if strings.Contains(text, "context was not found") || missingContext.MatchString(text) {
		return fmt.Errorf("%w (%w)", err, ErrContextNotFound)
	}
	if connectionLost(err) || strings.Contains(text, "context deadline exceeded") || strings.Contains(text, "Client.Timeout") {
		return fmt.Errorf("%w (%w)", err, ErrClusterUnreachable)
	}
	return err
}

// noAnswer reports an error of a cluster that cannot be reached or refuses
// the sign-in, so that nothing is known about the release.
func noAnswer(err error) bool {
	if err == nil {
		return false
	}
	err = unreachable(err)
	return errors.Is(err, ErrClusterUnreachable) || errors.Is(err, ErrSignInExpired)
}

// requireTools checks that helm and kubectl are on PATH.
func requireTools(names ...string) error {
	for _, name := range names {
		if _, err := exec.LookPath(name); err != nil {
			return fmt.Errorf("%w: %s (install it on PATH: https://helm.sh/docs/intro/install/ and https://kubernetes.io/docs/tasks/tools/)", ErrToolMissing, name)
		}
	}
	return nil
}

func capture(ctx context.Context, stdin io.Reader, what, name string, args ...string) ([]byte, error) {
	var stdout, stderr bytes.Buffer
	if err := stream(ctx, stdin, &stdout, &stderr, what, name, args...); err != nil {
		return stdout.Bytes(), clusterError(fmt.Errorf("%w: %s", err, toolError(stderr.String())))
	}
	return stdout.Bytes(), nil
}

// clientNoise matches the lines that kubectl logs before its error, one for
// each attempt.
var clientNoise = regexp.MustCompile(`(?m)^[EWI][0-9]{4} .*(?:memcache|request)\.go:[0-9]+\].*\n?`)

// toolError is the error text of helm or kubectl without its log lines and
// without credentials: an error of the API server can repeat the object that
// it refuses.
func toolError(stderr string) string {
	text := strings.TrimSpace(clientNoise.ReplaceAllString(stderr, ""))
	return redact.Text(firstNonEmpty(text, strings.TrimSpace(stderr)))
}

// clusterSigns are the errors of helm and kubectl for a cluster that they
// cannot use. No program in a Pod prints them.
var clusterSigns = []struct {
	text string
	err  error
}{
	{"getting credentials: exec", ErrSignInExpired},
	{"You must be logged in to the server", ErrSignInExpired},
	{"the server has asked for the client to provide credentials", ErrSignInExpired},
	{`cluster unreachable: context "`, ErrContextNotFound},
	{`error: context "`, ErrContextNotFound},
	{"context was not found for specified context", ErrContextNotFound},
	{"Unable to connect to the server", ErrClusterUnreachable},
	{"cluster unreachable", ErrClusterUnreachable},
	{"The connection to the server", ErrClusterUnreachable},
}

// clusterError adds the way out to the error of any call that says itself
// that the cluster or its sign-in is the cause.
func clusterError(err error) error {
	text := err.Error()
	for _, sign := range clusterSigns {
		if strings.Contains(text, sign.text) {
			return fmt.Errorf("%w (%w)", err, sign.err)
		}
	}
	return err
}

// signInCommand is the command that renews the sign-in of the cloud that the
// error text names, or "".
func signInCommand(text string) string {
	for _, cloud := range []struct{ sign, command string }{
		{"aws", "aws sso login"},
		{"gcloud", "gcloud auth login"},
		{"kubelogin", "az login"},
	} {
		if strings.Contains(text, cloud.sign) {
			return cloud.command
		}
	}
	return ""
}

func stream(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer, what, name string, args ...string) error {
	return streamEnv(ctx, stdin, stdout, stderr, mergeEnvironment(nil, nil), what, name, args...)
}

// commandWaitDelay is how long a command whose context ends can keep its
// output open before the CLI stops to wait for it.
const commandWaitDelay = 5 * time.Second

// streamEnv runs a command with the given environment; nil keeps the
// environment of this process.
func streamEnv(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer, env []string, what, name string, args ...string) error {
	command := exec.CommandContext(ctx, name, args...)
	command.WaitDelay = commandWaitDelay
	if name == "helm" {
		// helm install and helm upgrade record the revision as failed when they get
		// this signal. A killed helm leaves the release pending.
		command.Cancel = func() error {
			return command.Process.Signal(syscall.SIGTERM)
		}
	}
	command.Env = env
	command.Stdin = stdin
	command.Stdout = stdout
	command.Stderr = stderr
	err := command.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return fmt.Errorf("%w: %s: exit %d", ErrCommand, what, exit.ExitCode())
	}
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrCommand, what, err)
	}
	return nil
}

// label names a call by its tool and first two words, never by flag values
// that may hold long manifests.
func label(tool string, args []string) string {
	words := []string{tool}
	for _, arg := range args[:min(2, len(args))] {
		if strings.HasPrefix(arg, "-") {
			break
		}
		words = append(words, arg)
	}
	return strings.Join(words, " ")
}
