package operator

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"

	"github.com/spf13/cobra"
	"k8s.io/cli-runtime/pkg/genericclioptions"
	"k8s.io/cli-runtime/pkg/genericiooptions"
	_ "k8s.io/client-go/plugin/pkg/client/auth" // the sign-in methods that kubectl has
	"k8s.io/client-go/rest"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
	"k8s.io/klog/v2"
	"k8s.io/kubectl/pkg/cmd/get"
	cmdutil "k8s.io/kubectl/pkg/cmd/util"
)

// directReadCommands are the commands that read the cluster in this process
// (readCluster). Each kubectl call signs in to the cluster again, and these
// commands make many of them.
var directReadCommands = []string{"selfhosted doctor", "selfhosted health"}

// readCluster runs a kubectl get command in this process and returns its
// output. The sign-in of the kubeconfig runs once and again when it expires.
// Tests replace it.
var readCluster = kubectlGet

// readFailure is the text and the exit code of a kubectl command that failed.
type readFailure struct {
	text string
	code int
}

// embedKubectl sets the process-wide behaviour of the kubectl packages: a fatal
// error returns to kubectlGet, and nothing writes a log to the terminal.
var embedKubectl = sync.OnceFunc(func() {
	cmdutil.BehaviorOnFatal(func(text string, code int) { panic(readFailure{text: text, code: code}) })
	logs := flag.NewFlagSet("klog", flag.ContinueOnError)
	klog.InitFlags(logs)
	for name, value := range map[string]string{"logtostderr": "false", "stderrthreshold": "FATAL"} {
		if err := logs.Set(name, value); err != nil {
			panic(fmt.Sprintf("set the klog flag %s: %v", name, err))
		}
	}
	klog.SetOutput(io.Discard)
})

// kubectlGet runs the get command of the kubectl packages with the arguments of
// kubectl, the global flags included. It returns when ctx ends; a request that
// still runs then ends on its own.
func kubectlGet(ctx context.Context, args []string) ([]byte, error) {
	embedKubectl()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrCommand, label("kubectl", verbArgs(args)), err)
	}

	type result struct {
		out []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		out, err := runKubectlGet(ctx, args)
		done <- result{out: out, err: err}
	}()

	select {
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: %s: %w", ErrCommand, label("kubectl", verbArgs(args)), ctx.Err())
	case r := <-done:
		return r.out, r.err
	}
}

func runKubectlGet(ctx context.Context, args []string) (out []byte, err error) {
	var stdout, stderr bytes.Buffer
	flags := genericclioptions.NewConfigFlags(true).WithDiscoveryBurst(300).WithDiscoveryQPS(50).WithWrapConfigFn(signInConfig)
	root := &cobra.Command{Use: "kubectl", SilenceUsage: true, SilenceErrors: true}
	flags.AddFlags(root.PersistentFlags())
	command := get.NewCmdGet("kubectl", cmdutil.NewFactory(cmdutil.NewMatchVersionFlags(flags)),
		genericiooptions.IOStreams{In: new(bytes.Buffer), Out: &stdout, ErrOut: &stderr})
	root.AddCommand(command)
	command.SetContext(ctx)

	failed := func(code int, text string) error {
		return clusterError(fmt.Errorf("%w: %s: exit %d: %s", ErrCommand, label("kubectl", verbArgs(args)), code, toolError(stderr.String()+text)))
	}
	defer func() {
		switch fatal := recover().(type) {
		case nil:
		case readFailure:
			out, err = stdout.Bytes(), failed(fatal.code, fatal.text)
		default:
			panic(fatal)
		}
	}()
	// Execute would run the initializers of the whole CLI again for each read.
	verb := len(args) - len(verbArgs(args))
	if err := command.ParseFlags(slices.Delete(slices.Clone(args), verb, verb+1)); err != nil {
		return stdout.Bytes(), failed(1, "error: "+err.Error())
	}
	command.Run(command, command.Flags().Args())
	return stdout.Bytes(), nil
}

// signInConfig keeps the credentials of Nullify and GitHub from the sign-in
// program of the kubeconfig, gives it no terminal input, and drops the warnings
// of the API server.
func signInConfig(config *rest.Config) *rest.Config {
	config.WarningHandler = rest.NoWarnings{}
	if config.ExecProvider == nil {
		return config
	}
	program := config.ExecProvider.DeepCopy()
	program.StdinUnavailable = true
	for _, name := range credentialVariables {
		if !slices.ContainsFunc(program.Env, func(v clientcmdapi.ExecEnvVar) bool { return v.Name == name }) {
			program.Env = append(program.Env, clientcmdapi.ExecEnvVar{Name: name})
		}
	}
	config.ExecProvider = program
	return config
}

// verbArgs returns args from the verb on, without the global flags before it.
func verbArgs(args []string) []string {
	for len(args) > 1 && strings.HasPrefix(args[0], "--") {
		args = args[2:]
	}
	return args
}
