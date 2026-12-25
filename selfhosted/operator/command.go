// Package operator implements `nullify selfhosted`: install, operate and
// check the Nullify Helm chart on any Kubernetes cluster from a kubeconfig
// context, with helm and kubectl on PATH.
package operator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// settings are the flags shared by every subcommand, and the options of the
// build.
type settings struct {
	kubeContext string
	kubeconfig  string
	namespace   string
	release     string
	values      []string
	timeout     string
	chart       string
	version     string
	opts        Options
	g           globalOptions
	// nodeAutoscaler is --node-autoscaler.
	nodeAutoscaler bool
	// targetGiven is true when a flag or the environment, and not only the
	// current profile, selects the cluster, the namespace or the release.
	targetGiven bool
	// profileContext is the kube context of the install profile when no flag
	// and no environment variable names one.
	profileContext string
	// removeChart removes the private chart copy of licensedChart.
	removeChart func()
	// installLicense is the licence that setup or install keeps
	// (resolveInstallLicense). Nil reads --license.
	installLicense *installLicenseFile
	// errOut is the error stream of the running command.
	errOut io.Writer
	// signedChart is true when chart is the signed release chart that
	// licensedChart pulled, not a chart that the operator named.
	signedChart bool
	// printedContext is the last context banner written during this command.
	printedContext string
	// warnedReleaseKeyFile is the --release-key-file path warned during this command.
	warnedReleaseKeyFile string
	// warnedServedReleaseKey is the served release key fingerprint logged during this command.
	warnedServedReleaseKey string
}

func settingFromEnv(flag, env, fallback string) string {
	return firstNonEmpty(flag, os.Getenv(env), fallback)
}

// kube returns the cluster client for a command and prints its target. A
// command that changes the cluster needs an explicit kubeconfig context
// (--kube-context, $K8S_CONTEXT or the install profile), and with --host it
// refuses a release that serves another API address.
func (s *settings) kube(cmd *cobra.Command) (*kube, error) {
	if err := requireTools("helm", "kubectl"); err != nil {
		return nil, err
	}
	k := &kube{
		context:     settingFromEnv(s.kubeContext, "K8S_CONTEXT", ""),
		kubeconfig:  s.kubeconfig,
		namespace:   settingFromEnv(s.namespace, "K8S_NAMESPACE", "nullify"),
		release:     settingFromEnv(s.release, "K8S_RELEASE", "nullify"),
		stdout:      cmd.OutOrStdout(),
		stderr:      sharedWriter(cmd.ErrOrStderr()),
		opts:        s.opts,
		command:     "nullify " + s.commandName(cmd),
		commandLine: commandLine("nullify "+s.commandName(cmd), cmd.Flags()),

		nodeAutoscaler: s.nodeAutoscaler,
		blockLimit:     s.blockLimit(),
		directReads:    slices.Contains(directReadCommands, s.commandName(cmd)),
	}
	name, err := k.contextName(cmd.Context())
	if err != nil {
		return nil, fmt.Errorf("read the kubeconfig context: %w", err)
	}
	writes := s.changesCluster(cmd)
	if writes && k.context == "" {
		return nil, fmt.Errorf("%w: %s changes the cluster; pass --kube-context (the current context is %s), set K8S_CONTEXT, or select an install profile with a kube context (nullify selfhosted install add)",
			ErrNoKubeContext, s.commandName(cmd), name)
	}
	k.context = name
	banner := fmt.Sprintf("nullify selfhosted: context %s, namespace %s, release %s\n", k.context, k.namespace, k.release)
	if k.stderr != nil && k.stderr != io.Discard && s.printedContext != banner {
		s.printedContext = banner
		_, _ = io.WriteString(k.stderr, banner)
	}
	if err := s.checkCluster(cmd, k); err != nil {
		return nil, err
	}
	if writes && s.g.host != "" {
		if err := s.checkReleaseHost(cmd.Context(), k); err != nil {
			return nil, err
		}
	}
	return k, nil
}

// checkReleaseHost refuses a release that serves another API address than
// --host. A release without its facts ConfigMap is not installed yet and
// passes. Facts that cannot be read refuse the command, because the check
// cannot tell that --host and the context are the same install.
func (s *settings) checkReleaseHost(ctx context.Context, k *kube) error {
	info, err := releaseInfo(ctx, k)
	if err != nil {
		if strings.Contains(err.Error(), "NotFound") {
			return nil
		}
		return fmt.Errorf("%w: cannot read the API address of release %s from ConfigMap %s to compare it with --host: %w. Nothing changed. "+
			"Check that the context can read ConfigMaps in namespace %s, or run the command without --host",
			ErrInvalidOption, k.release, name(k.release, "operator"), err, k.namespace)
	}
	return s.checkHost(info.PublicURL.API)
}

// checkCluster refuses the context of the selected install profile when it
// now points at another cluster than the one that the profile records. A
// profile records its cluster when setup makes it, or when install add
// reads it. A cluster identity that cannot be read is a warning.
func (s *settings) checkCluster(cmd *cobra.Command, k *kube) error {
	want := s.g.profile.ClusterID
	if !s.g.hasProfile || want == "" || k.context != s.g.profile.KubeContext || cmd.Annotations[annotationProfile] == profileSkip {
		return nil
	}
	got, err := clusterID(cmd.Context(), k)
	if err != nil {
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: cannot check that context %s is the cluster of install profile %s: %v\n", k.context, s.g.profile.Name, err)
		return nil
	}
	if got != want {
		return fmt.Errorf("%w: context %s points to cluster %s, but install profile %s is on cluster %s. Nothing changed. Select the context of that install with --kube-context, "+
			"or another install with --install (nullify selfhosted install list shows them)", ErrClusterMismatch, k.context, got, s.g.profile.Name, want)
	}
	return nil
}

// changesCluster reports a command that changes the cluster: --apply or
// --drain-workers is set.
func (s *settings) changesCluster(cmd *cobra.Command) bool {
	for _, flag := range []string{"apply", "drain-workers"} {
		if f := cmd.Flags().Lookup(flag); f != nil && f.Value.String() == "true" {
			return true
		}
	}
	return false
}

// blockLimit is how long a wait goes on with a Pod that can still start: longer
// than usual when --timeout or K8S_TIMEOUT asks for a longer wait.
func (s *settings) blockLimit() time.Duration {
	given, err := time.ParseDuration(settingFromEnv(s.timeout, "K8S_TIMEOUT", ""))
	if err != nil {
		return blockLimit
	}
	return max(blockLimit, given)
}

func (s *settings) timeoutValue() string {
	return settingFromEnv(s.timeout, "K8S_TIMEOUT", "45m")
}

func (s *settings) timeoutGiven() bool {
	return settingFromEnv(s.timeout, "K8S_TIMEOUT", "") != ""
}

// credentialVariables are the variables of Nullify and GitHub credentials,
// which helm, kubectl and their plugins never get.
var credentialVariables = []string{"NULLIFY_TOKEN", "GITHUB_TOKEN"}

func filteredEnvironmentFromEnv(env []string, values map[string]string) []string {
	if env == nil {
		env = os.Environ()
	}

	result := make([]string, 0, len(env)+len(values))
	for _, entry := range env {
		key, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(key, "HELM_KUBE") || key == "HELM_NAMESPACE" || slices.Contains(credentialVariables, strings.ToUpper(key)) {
			continue
		}
		if value, ok := values[key]; ok && value != "" {
			continue
		}
		result = append(result, entry)
	}
	return result
}

func mergeEnvironment(env []string, values map[string]string) []string {
	result := filteredEnvironmentFromEnv(env, values)
	for key, value := range values {
		if value != "" {
			result = append(result, key+"="+value)
		}
	}
	return result
}

// New returns the `nullify selfhosted` command group.
func New(opts Options) *cobra.Command {
	s := &settings{opts: opts}
	cmd := &cobra.Command{
		Use:     firstNonEmpty(opts.Use, "selfhosted"),
		Aliases: opts.Aliases,
		Short:   "Install, operate and check a self-hosted Nullify release on Kubernetes",
		Long: `selfhosted installs and operates the Nullify platform on any Kubernetes cluster from
the Helm chart, with helm and kubectl on PATH. It uses the kubeconfig context of
--kube-context, else the current context. A command that changes the cluster
needs --kube-context, $K8S_CONTEXT or an install profile with a kube context,
and stops when --host names another install than the release.

Start here: nullify selfhosted setup --license <licence file> takes a new
install from nothing to a healthy release, and is safe to run again. A licence
for one install works only on the cluster that made its install id: run
nullify selfhosted license request --apply on that cluster, send the token,
and run setup with the licence file that Nullify sends for it.

Commands: setup, config, install (-f values and --license), secrets init,
doctor, health, bootstrap, test, status, info, logs, upgrade, backup, restore,
support-bundle, license, uninstall, and integrations and sso for the optional
apps. Every command that changes the cluster prints a preview and writes
nothing without --apply. The chart is --chart, else the recorded chart source
of the installed release.

A script or an AI tool gives --output json: one JSON document on standard
output, with errorCode, retrySafe and nextCommand on a failure, and the
progress on standard error. Nothing asks a question without a terminal.

` + exitCodeHelp + `

Guide: https://docs.nullify.ai/self-hosted`,
	}
	flags := cmd.PersistentFlags()
	flags.StringVar(&s.kubeContext, "kube-context", "", "kubeconfig context (default the current context; a command that changes the cluster needs it, $K8S_CONTEXT or an install profile)")
	flags.StringVar(&s.kubeconfig, "kubeconfig", "", "kubeconfig file (default $KUBECONFIG or ~/.kube/config)")
	flags.StringVar(&s.namespace, "namespace", "", "release namespace (default nullify)")
	flags.StringVar(&s.release, "release", "", "Helm release name (default nullify)")
	flags.StringVar(&s.chart, "chart", "", "chart directory, archive or OCI reference (default the recorded chart source of the release)")
	flags.StringVar(&s.version, "version", "", "chart version of an OCI chart")
	flags.StringArrayVarP(&s.values, "values", "f", nil, "values file, repeatable")
	flags.StringVar(&s.timeout, "timeout", "", "how long to wait for the workloads and Jobs of the release after a helm change (default 45m)")
	flags.BoolVar(&s.nodeAutoscaler, "node-autoscaler", false, "the cluster adds nodes for Pending Pods with a node autoscaler that the CLI does not detect: a node capacity shortfall then warns and does not stop the command")
	addGlobalFlags(cmd, s)

	cmd.AddCommand(
		setupCommand(s),
		secretsCommand(s),
		githubCommand(s),
		integrationsCommand(s),
		ssoCommand(s),
		doctorCommand(s),
		healthCommand(s),
		installCommand(s),
		upgradeCommand(s),
		statusCommand(s),
		infoCommand(s),
		guideCommand(),
		logsCommand(s),
		bootstrapCommand(s),
		testCommand(s),
		backupCommand(s),
		restoreCommand(s),
		uninstallCommand(s),
		supportBundleCommand(s),
		licenseCommand(s),
	)
	cmd.AddCommand(maintenanceCommands(s)...)
	cmd.AddCommand(opts.Extra...)
	registerSurface(cmd, s)
	return cmd
}

func doctorCommand(s *settings) *cobra.Command {
	var inCluster, noPods, drain, fix, apply bool
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Check that the cluster can run the release, and the health of an installed release",
		Long: "doctor checks the tools, the Kubernetes version, Pod Security, NetworkPolicy enforcement, storage,\n" +
			"RuntimeClasses, ingress and the Secrets and ConfigMaps the values name, with the values of -f files\n" +
			"or of the installed release; with -f, helm renders the chart, which refuses wrong values. It checks the platform\n" +
			"value and that every Secret of nullify selfhosted secrets init has its keys. It sends each AI provider with an API key\n" +
			"Secret a model list request from this machine, which costs nothing, to catch a rejected key. On an installed release it also checks\n" +
			"the release, workloads (with those of the features the values turn on), migrations, wrapping key and the age of the vulnerability data.\n" +
			"It checks PostgreSQL from a temporary Pod: the version, TLS, the extensions (pgvector, pg_trgm, btree_gin, btree_gist), a query with\n" +
			"vector, the rights of the owner role, the connections, and long or blocked transactions. Before an install it checks an external\n" +
			"database. It also proves that the cloud accepts each ServiceAccount with a cloud identity, and tests\n" +
			"that a Pod with the labels of a sandbox cannot reach the Kubernetes API, the nodes or the metadata service. --no-pods leaves them out.\n" +
			"--in-cluster also probes the other dependencies from a Pod, and downloads a signed object store URL from a Pod of each kind.\n" +
			"--drain-workers deletes the pipeline worker Deployments of old builds whose Temporal Worker Deployment\n" +
			"version is drained (it runs the local temporal CLI) and reports the builds that still have pinned runs.\n" +
			"--fix lists the fix of each problem with its command. With --fix --apply it makes the safe fixes, which change\n" +
			"no workload and lose no data: new image pull Secrets, the licence Secret from a newer --license file, and the\n" +
			"Secrets that secrets init makes. It prints the other fixes (a pending helm revision, a stale maintenance lock).\n" +
			"The exit code is that of the checks before the fixes: run doctor again to check the result of the fixes.",
		Example: "  nullify selfhosted doctor\n" +
			"  nullify selfhosted doctor --fix\n" +
			"  nullify selfhosted doctor --fix --apply --license " + LicenseFileName,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) (err error) {
			ctx, stop := interruptible(cmd.Context())
			defer stop()
			interrupted := func() error { return interruption(ctx) }
			checked := false
			defer func() {
				if cause := checksInterrupted(ctx); cause != nil && !checked {
					err = cause
				}
			}()
			if apply && !fix {
				return fmt.Errorf("%w: --apply needs --fix", ErrInvalidOption)
			}
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			installed, err := k.releaseInstalled(ctx)
			if err != nil {
				r := &report{out: k.stdout, interrupted: interrupted}
				if checkCluster(ctx, k, r) {
					r.fail("release", err.Error())
				}
				return r.result()
			}
			var values *chartValues
			if installed && len(s.values) == 0 {
				values, err = installedRelease(ctx, k)
			} else {
				var options releaseOptions
				var existing *kube
				if installed {
					existing = k
				}
				if options, err = s.releaseOptions(cmd, releaseOptions{}, existing); err == nil {
					values, err = plannedRelease(ctx, k, options, installed)
				}
			}
			if s.removeChart != nil {
				defer s.removeChart()
			}
			r := &report{out: k.stdout, interrupted: interrupted}
			if err != nil {
				checkCluster(ctx, k, r)
				r.fail("chart values", err.Error())
				return r.result()
			}
			s.checkLicenseFile(r)
			if installed {
				s.checkWithdrawn(ctx, k, r)
			}
			preflight(ctx, k, values, r)
			checkLicense(ctx, k, values, r)
			checkAIKeys(ctx, k, values, r)
			checkGitHubApp(ctx, k, values, r)
			checkSignatureNamespaces(ctx, k, values, installed, r)
			if noPods {
				r.notChecked(plannedCheck, "--no-pods", "run doctor without --no-pods")
				r.notChecked(identityCheck, "--no-pods", "run doctor without --no-pods")
			} else if !installed || len(s.values) > 0 {
				checkPlannedPods(ctx, k, values, installed, r)
			}
			checkSessionScopes(ctx, values, r)
			if installed {
				if len(s.values) > 0 {
					if values, err = installedRelease(ctx, k); err != nil {
						return err
					}
				}
				health(ctx, k, values, r)
				if values.Advanced.VulnDatabase.Enabled {
					checkVulnDatabase(ctx, k, r)
				}
				if !noPods {
					checkInstalledDatabase(ctx, k, values, r)
					checkInstalledPods(ctx, k, values, len(s.values) == 0, r)
				}
				if inCluster && !noPods {
					probeDependencies(ctx, k, values, r)
					checkBlobStore(ctx, k, values, r)
					checkObjectStorePaths(ctx, k, values, r)
				}
				if drain && interrupted() == nil {
					// A row can name a Deployment that is deleted: no signal hides it.
					r.interrupted = nil
					drainWorkers(ctx, k, values, r)
					r.interrupted = interrupted
				}
			}
			if noPods || !installed {
				why, next := "--no-pods", "run doctor without --no-pods"
				if !installed {
					why, next = "the release is not installed", "run doctor after the install"
				}
				sandboxesNotChecked(r, why, next)
				if installed {
					r.notChecked(sandboxStartsCheck, why, next)
				}
				if inCluster {
					r.notChecked("in-cluster dependencies", why, next+", with --in-cluster")
				}
			}
			checked = interrupted() == nil
			if !fix || !checked {
				return r.result()
			}
			r.flush()
			fixes, fixErr := s.doctorFixes(ctx, k, values, r, apply)
			if err := emit(cmd, fixes, func(w io.Writer) error { printFixes(w, fixes, apply); return nil }); err != nil {
				return err
			}
			return errors.Join(interrupted(), fixErr, r.result())
		},
	}
	cmd.Flags().BoolVar(&fix, "fix", false, "also list the fixes of the problems found: each with its command")
	cmd.Flags().BoolVar(&apply, "apply", false, "with --fix, make the safe fixes: new image pull Secrets, the licence Secret from a newer --license file, the Secrets of secrets init")
	cmd.Flags().BoolVar(&drain, "drain-workers", false, "also delete the pipeline worker Deployments of old builds that Temporal reports drained")
	cmd.Flags().BoolVar(&noPods, "no-pods", false, "create no Pod in the cluster: the database, the cloud identities, the isolation of the sandboxes and the probes of --in-cluster are then not checked")
	cmd.Flags().BoolVar(&inCluster, "in-cluster", false, "also probe PostgreSQL, the object store, Temporal, the issuer, SMTP and the AI provider from a toolbox Pod, and check object store conditional writes and presigned URLs, and the way to the object store from a workload Pod, a task Job Pod and a sandbox Pod")
	return cmd
}

// checkWithdrawn warns when the cached release index withdraws the installed
// release.
func (s *settings) checkWithdrawn(ctx context.Context, k *kube, r *report) {
	version, err := installedVersion(ctx, k)
	if err != nil {
		return
	}
	if err := s.cachedWithdrawal(version); err != nil {
		r.add(checkResult{check: "release", status: statusWarn, detail: err.Error(),
			fix: "nullify selfhosted upgrade shows the upgrade to another release; the install continues to work until then"})
	}
}

func healthCommand(s *settings) *cobra.Command {
	var watch time.Duration
	cmd := &cobra.Command{
		Use:   "health",
		Short: "Check that the installed release is healthy, as one table; exit 1 on any failure",
		Long: "health checks the rollout of every Deployment and StatefulSet, crash loops, PostgreSQL (version, TLS,\n" +
			"pgvector and the other extensions, privileges, connections), the migrations and every bucket with\n" +
			"k8s-preflight in a toolbox Pod, the AI providers, Temporal and its namespace, the freshness of the\n" +
			"vulnerability data, the AI gateway, certificate expiry, Jobs pending over 10 minutes, volume usage\n" +
			"and the gitmirror volumes. In relay mode it also reads the webhook and the recorded deliveries of the\n" +
			"GitHub App from GitHub. --watch runs the checks again at that interval until interrupted; with\n" +
			"--output json it prints one envelope per run.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			ctx, stop := interruptible(cmd.Context())
			defer stop()
			if watch > 0 {
				return s.watchHealth(ctx, cmd, k, watch)
			}
			return healthCheck(ctx, k, checkGitHubRelay)
		},
	}
	cmd.Flags().DurationVar(&watch, "watch", 0, "run the checks again at this interval, for example 1m")
	return cmd
}

func releaseFlags(cmd *cobra.Command, o *releaseOptions) {
	cmd.Flags().StringArrayVar(&o.set, "set", nil, "value override key=value, repeatable")
	cmd.Flags().BoolVar(&o.skipPreflight, "skip-preflight", false, "do not run the doctor preflight first")
}

func (s *settings) releaseOptions(cmd *cobra.Command, o releaseOptions, existing *kube) (releaseOptions, error) {
	var chart chartSource
	var err error
	if existing == nil {
		chart, err = resolveChart(s.chart, s.version, s.opts.DefaultChart)
	} else {
		chart, s.removeChart, err = s.installedChart(cmd, existing)
	}
	if err != nil {
		return releaseOptions{}, err
	}
	o.chart = chart
	o.values = s.values
	o.timeout = s.timeoutValue()
	return o, nil
}

func installCommand(s *settings) *cobra.Command {
	o := releaseOptions{}
	a := &answers{catalog: s.opts.Catalog}
	var apply bool
	cmd := &cobra.Command{
		Use:   "install",
		Short: "Preview an install of the release, or install it with --apply",
		Long: "install without -f asks the install questions on a terminal (a flag answers each one). With --apply it writes\n" +
			"the values file (--values-output) and, with --create-secrets, creates the Secrets it names: random values for\n" +
			"what Nullify owns, your input for the rest (GitHub App, AI keys, OIDC client, database and object store\n" +
			"credentials). With -f it uses those files. Then it renders the chart, runs nullify selfhosted secrets init and\n" +
			"the doctor preflight, installs the release, waits for it and runs helm test. A secret flag takes\n" +
			"file:<path> or env:<variable>, not the value itself.\n" +
			"--license " + LicenseFileName + " writes the licence bundle to the Secret <release>-license and sets the\n" +
			"values that the licence decides (billing mode, region and origin, AI mode). Values that conflict with the\n" +
			"licence stop the install. Without --chart it logs in to the registry with the licence credential, pulls the\n" +
			"signed chart of the release (--version, default the newest release the licence allows) by digest and checks\n" +
			"it against the signed release.json. When that chart pulls from the Nullify registry, install turns on\n" +
			"advanced.images.pullCredentials and writes the image pull Secret, as setup does, unless a values file sets\n" +
			"another way to pull. With the pull credentials on, also with --chart, install writes a new registry login each\n" +
			"time and stops when it gets none. After the install, the release verifies the licence.\n" +
			"Without --apply, install renders the chart and prints the namespace and Secrets it would write and the\n" +
			"preflight verdict; it writes nothing.\n" +
			"The subcommands use, add, list and remove keep the install profiles of ~/.nullify/selfhosted/installs.yaml.",
		Example: "  nullify selfhosted install --license " + LicenseFileName + " -f values.yaml\n" +
			"  nullify selfhosted install --license " + LicenseFileName + " -f values.yaml --apply",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			var lic *installLicenseFile
			if s.g.license != "" {
				if lic, err = readInstallLicense(s.g.license); err != nil {
					return err
				}
				if err := resolveInstallLicense(cmd.Context(), k, s, lic, s.values); err != nil {
					return err
				}
				if err := s.newInstallChart(cmd, lic); err != nil {
					return err
				}
				if s.removeChart != nil {
					defer s.removeChart()
				}
			}
			options, err := s.releaseOptions(cmd, o, nil)
			if err != nil {
				return err
			}
			options.license = lic
			var claims *LicenseClaims
			if lic != nil {
				claims = &lic.claims
				a.licensePentests = slices.Contains(lic.claims.Products, productPentest)
				if s.installProfileFor(lic.claims).CanCallDistribution() {
					options.managedPullValues = func(values *chartValues, files map[string]any) (map[string]any, error) {
						return s.managedPullValues(lic.claims, values, files)
					}
					options.writePullSecrets = s.refreshPullSecrets
				}
			}
			a.applyInstallProfile(s.installProfileWith(claims))
			p := newPrompter(cmd.InOrStdin(), cmd.ErrOrStderr())
			if !apply {
				plan, err := previewInstall(cmd.Context(), k, p, options, a)
				setData(k.stdout, plan)
				return err
			}
			return install(cmd.Context(), k, p, options, a)
		},
	}
	releaseFlags(cmd, &o)
	f := cmd.Flags()
	f.BoolVar(&apply, "apply", false, "install the release (default: preview only)")
	f.StringVar(&o.testTimeout, "test-timeout", "10m", "helm test timeout")
	f.StringVar(&a.output, "values-output", "nullify-values.yaml", "without -f: the values file to write")
	f.BoolVar(&a.force, "force", false, "overwrite the values file")
	f.BoolVar(&a.createSecrets, "create-secrets", false, "with the wizard (no -f), create the Secrets the written values file names that do not exist")
	f.StringVar(&o.replaceInstallation, "replace-installation", "", replaceInstallationUsage)
	answerFlags(f, a)
	secretInputFlags(f, a)
	return cmd
}

func infoCommand(s *settings) *cobra.Command {
	return &cobra.Command{
		Use:   "info",
		Short: "Print the licensed products and limits, the public API URL and the AI and billing modes of the release as JSON",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			info, err := releaseInfo(cmd.Context(), k)
			if err != nil {
				return err
			}
			if err := s.checkHost(info.PublicURL.API); err != nil {
				return err
			}
			return json.NewEncoder(k.stdout).Encode(info)
		},
	}
}

func logsCommand(s *settings) *cobra.Command {
	var tail int
	var since time.Duration
	cmd := &cobra.Command{
		Use:   "logs <component> [-- kubectl logs flags...]",
		Short: "Show the logs of one chart component, e.g. api or pipelineworker",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if tail < 1 || tail > 2000 {
				return fmt.Errorf("%w: --tail %d: use 1 to 2000", ErrInvalidOption, tail)
			}
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			extra := args[1:]
			if !slices.ContainsFunc(extra, func(arg string) bool { return strings.HasPrefix(arg, "--tail") }) {
				extra = append([]string{fmt.Sprintf("--tail=%d", tail)}, extra...)
			}
			if since > 0 {
				extra = append(extra, "--since="+since.String())
			}
			return logs(cmd.Context(), k, args[0], extra)
		},
	}
	cmd.Flags().IntVar(&tail, "tail", 200, "lines of each Pod to show, 1 to 2000")
	cmd.Flags().DurationVar(&since, "since", 0, "show only lines newer than this, for example 1h")
	return cmd
}

func bootstrapCommand(s *settings) *cobra.Command {
	var wait time.Duration
	cmd := &cobra.Command{
		Use:   "bootstrap",
		Short: "Check the first-run path of the install, and print the webhook URL, redirect URIs and next steps",
		Long: "bootstrap checks that the release is ready, sign-in and the first administrator are configured, the\n" +
			"GitHub App Secret is complete and the App installation has registered the tenant owner, and prints the\n" +
			"webhook URL, redirect URIs and next steps.",
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			testInstall, err := isTestInstall(cmd.Context(), k)
			if err != nil {
				return err
			}
			if testInstall {
				if s.opts.TestInstall == nil {
					return ErrTestInstall
				}
				return s.opts.TestInstall.Bootstrap(cmd, k.context, args)
			}
			values, err := installedRelease(cmd.Context(), k)
			if err != nil {
				return err
			}
			ctx, stop := interruptible(cmd.Context())
			defer stop()
			return bootstrap(ctx, k, values, wait)
		},
	}
	cmd.Flags().DurationVar(&wait, "wait", 0, "wait this long for the GitHub App installation to register the tenant owner")
	return cmd
}

func testCommand(s *settings) *cobra.Command {
	var smoke bool
	var timeout string
	cmd := &cobra.Command{
		Use:   "test",
		Short: "Smoke-test the release in the cluster",
		Long: "test checks that the release and its workloads are ready and the migrations of the installed chart are\n" +
			"done, then runs helm test (the chart's health Pod).",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			testInstall, err := isTestInstall(cmd.Context(), k)
			if err != nil {
				return err
			}
			if testInstall && !smoke {
				if s.opts.TestInstall == nil {
					return ErrTestInstall
				}
				return s.opts.TestInstall.Test(cmd, k.context, args)
			}
			return smokeTest(cmd.Context(), k, timeout)
		},
	}
	cmd.Flags().BoolVar(&smoke, "smoke", false, "run the smoke test on a test install too")
	cmd.Flags().StringVar(&timeout, "test-timeout", "10m", "helm test timeout")
	return cmd
}

// restoreRepeatFlags are the flags that a repeat of a restore needs again.
var restoreRepeatFlags = []string{"chart", "version", "secrets-key", "rehearsal", "force", "replace-installation", "license", "release-key-file", "dist-url"}

func restoreCommand(s *settings) *cobra.Command {
	o := restoreOptions{}
	var apply bool
	var confirmRelease string
	cmd := &cobra.Command{
		Use:   "restore",
		Short: "Restore a release from a nullify selfhosted backup directory (with --apply)",
		Long: "restore --from decrypts and applies the saved key Secrets, installs the release with the saved values\n" +
			"when it is absent, then restores the database dumps. Restore the object store buckets first.\n" +
			"Without --secrets-key it looks for the private key that setup saved on this machine and names the file it uses.\n" +
			"restore --stamp restores an in-cluster backup with the chart's restore Job.\n" +
			"Use --from with --secrets-only to apply only the key Secrets before a provider snapshot recovery.\n" +
			"Both suspend the CronJobs, stop the Deployments, Jobs and an in-cluster Temporal that keeps its data in\n" +
			"PostgreSQL, restore, upgrade the release so the migrations bring the schema forward, and put the\n" +
			"CronJobs and replicas back. A restore that failed continues when you run it again: it keeps databases that\n" +
			"it already restored, unless you add --restore-again.\n" +
			"Without --apply, restore only reads the backup and prints what it would restore. A restore of the databases\n" +
			"and --secrets-only --force replace data: they need --confirm-release with the value that the preview\n" +
			"prints, or that value typed on a terminal; --yes does not confirm them. --secrets-only --only-missing adds\n" +
			"the Secrets and keys that the cluster lacks and replaces nothing. It needs the value only when nothing in the\n" +
			"cluster shows that the backup is of this install: no install id, no encryption key and no licence to compare.\n" +
			"With an external PostgreSQL, restore first asks the databases whether another installation uses them. It always\n" +
			"refuses while that installation is connected. Data that is not of this release needs --replace-installation.\n" +
			"For a test on another cluster, use --rehearsal with -f and the address of another database server.",
		Example: "  nullify selfhosted restore --from ./backup-1.3.2\n" +
			"  nullify selfhosted restore --from ./backup-1.3.2 --secrets-key ./key.pem --confirm-release nullify/nullify@3f2a9c1b --apply",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			k, err := s.destructiveKube(cmd)
			if err != nil {
				return err
			}
			if (o.from == "") == (o.stamp == "") {
				return fmt.Errorf("%w: give one of --from and --stamp", ErrInvalidOption)
			}
			if o.rehearsal && (o.from == "" || o.secretsOnly || o.replaceInstallation != "") {
				return fmt.Errorf("%w: --rehearsal restores the data of --from into other databases, so it goes with no --stamp, --secrets-only or --replace-installation", ErrInvalidOption)
			}
			if len(s.values) > 0 && !o.rehearsal {
				return fmt.Errorf("%w: restore uses the values of the backup, or those of the installed release. Values files (-f) go only with --rehearsal", ErrInvalidOption)
			}
			if o.onlyMissing && (!o.secretsOnly || o.force) {
				return fmt.Errorf("%w: --only-missing goes with --secrets-only and without --force", ErrInvalidOption)
			}
			if err := fullPaths(cmd.Flags(), "chart", "secrets-key", "values", "license", "release-key-file"); err != nil {
				return err
			}
			o.values, o.license = s.values, s.g.license
			o.installedFlags = repeatFlags(cmd.Flags(), restoreRepeatFlags...)
			o.repeatFlags = repeatFlags(cmd.Flags(), append(restoreRepeatFlags, "values")...)
			if o.secretsOnly {
				if o.from == "" {
					return fmt.Errorf("%w: --secrets-only requires --from", ErrInvalidOption)
				}
			} else {
				chart, cleanup, err := s.chartOfRestore(cmd, k, o)
				if err != nil {
					return err
				}
				defer cleanup()
				o.chart = chart
			}
			if !apply {
				return previewRestore(cmd, k, o)
			}
			o.timeout = s.timeoutValue()
			o.yes = s.g.yes
			o.confirmRelease = confirmRelease
			o.refreshPullSecrets = s.refreshPullSecrets
			if !o.needsNoConfirmation() {
				if err := refuseUnconfirmed(cmd.Context(), k, cmd.InOrStdin(), o.yes, confirmRelease, "A restore replaces data"); err != nil {
					return err
				}
			}
			return restore(cmd.Context(), k, cmd.InOrStdin(), o)
		},
	}
	f := cmd.Flags()
	f.BoolVar(&apply, "apply", false, "restore (default: print what would be restored)")
	f.StringVar(&o.from, "from", "", "directory that nullify selfhosted backup wrote")
	f.StringVar(&o.secretsKey, "secrets-key", "", "with --from, the private key (PEM) of the backup's --recipient certificate (default: the key that setup saved on this machine)")
	f.BoolVar(&o.secretsOnly, "secrets-only", false, "with --from, restore only the key Secrets without installing, upgrading or stopping workloads")
	f.BoolVar(&o.onlyMissing, "only-missing", false, "with --secrets-only, add only the Secrets and keys that the cluster lacks, and keep every value that it has")
	f.StringVar(&o.stamp, "stamp", "", "restore the in-cluster backup of this CronJob run (a folder of <backup.bucket>/snapshots/) with the chart's restore Job")
	f.BoolVar(&o.restoreAgain, "restore-again", false, "restore the databases although an earlier run of this restore did: the data written since then is lost")
	f.BoolVar(&o.force, "force", false, "replace Secrets whose data differs from the backup")
	f.BoolVar(&o.rehearsal, "rehearsal", false, "with --from, restore a copy for a test: -f adds values files over the saved values, and the restore refuses a database server or a bucket of the backup's installation")
	f.StringVar(&o.replaceInstallation, "replace-installation", "", "replace the data that another installation has in the target databases: the install id or the server that the refusal names")
	confirmReleaseFlag(f, &confirmRelease)
	return cmd
}

// restorePreview is the data of restore without --apply.
type restorePreview struct {
	Apply       bool            `json:"apply"`
	Context     string          `json:"context"`
	Release     string          `json:"release"`
	Namespace   string          `json:"namespace"`
	From        string          `json:"from,omitempty"`
	Stamp       string          `json:"stamp,omitempty"`
	SecretsOnly bool            `json:"secretsOnly,omitempty"`
	Backup      *backupManifest `json:"backup,omitempty"`
	// KeepsDatabases is true when an earlier run of this restore already
	// restored the databases.
	KeepsDatabases bool `json:"keepsDatabases,omitempty"`
	// Target names the cluster and the database servers.
	Target string `json:"target,omitempty"`
	// Note tells that the backup does not hold a separate runtime database.
	Note string `json:"note,omitempty"`
	// MissingDatabases do not exist: the restore makes them.
	MissingDatabases []string `json:"missingDatabases,omitempty"`
	// MissingObjects are the Secrets and ConfigMaps to make before the restore.
	MissingObjects []missingObject `json:"missingObjects,omitempty"`
	// Warning names the backup stores that the restored release would share
	// with the installation of the backup, or tells why nothing shows that the
	// backup of a restore with --only-missing is of this install.
	Warning string `json:"warning,omitempty"`
	// SecretsKeyChecked is true when a private key decrypted the Secrets, and
	// SecretsKey is the file of that key.
	SecretsKeyChecked bool   `json:"secretsKeyChecked,omitempty"`
	SecretsKey        string `json:"secretsKey,omitempty"`
	// ConfirmRelease is the value of --confirm-release that confirms the
	// restore of this install.
	// It is empty when the restore replaces nothing and needs no value.
	ConfirmRelease string `json:"confirmRelease,omitempty"`
}

// previewRestore reads the backup of a restore and prints what restore
// --apply would do. It changes nothing.
func previewRestore(cmd *cobra.Command, k *kube, o restoreOptions) error {
	confirmation, addsOnly := "", o.onlyMissing
	if !addsOnly {
		var err error
		confirmation, err = k.confirmation(cmd.Context())
		addsOnly = o.secretsOnly && !o.force && errors.Is(err, ErrNamespaceMissing)
		if err != nil && !addsOnly {
			return err
		}
	}
	preview := restorePreview{Context: k.context, ConfirmRelease: confirmation, Release: k.release, Namespace: k.namespace, From: o.from, Stamp: o.stamp, SecretsOnly: o.secretsOnly}
	text := fmt.Sprintf("dry run: would restore release %s in namespace %s from the in-cluster backup %s\n", k.release, k.namespace, o.stamp)
	unproved := ""
	var secrets []savedSecret
	if o.from != "" {
		manifest, err := checkBackupFiles(k, o)
		if err != nil {
			return err
		}
		preview.Backup = &manifest
		var key string
		secrets, key, err = openRestoreSecrets(cmd.Context(), k, o)
		if errors.Is(err, errNoSavedKey) && !o.onlyMissing {
			_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: the private key is not checked: %v\n", err)
		} else if err != nil {
			return err
		}
		preview.SecretsKeyChecked, preview.SecretsKey = key != "", key
		what := "the key Secrets and the databases " + strings.Join(manifest.Databases, ", ")
		if o.secretsOnly {
			what = "the key Secrets"
		}
		if o.onlyMissing {
			what = "the key Secrets and keys that the cluster lacks"
			if unproved, err = previewMissingSecrets(cmd.Context(), k, manifest, secrets); err != nil {
				return err
			}
			addsOnly = unproved == ""
		}
		text = fmt.Sprintf("dry run: would restore %s of release %s in namespace %s from %s (revision %d, chart %s)\n",
			what, k.release, k.namespace, o.from, manifest.Revision, manifest.ChartVersion)
		if unproved != "" {
			if preview.ConfirmRelease, err = k.confirmation(cmd.Context()); err != nil {
				return err
			}
			text += unproved + "\n"
			preview.Warning = unproved
		}
	}
	keepData, prior, err := planRepeat(cmd.Context(), k, o)
	if err != nil {
		return err
	}
	if keepData {
		preview.KeepsDatabases = true
		text = fmt.Sprintf("dry run: would keep the databases of release %s in namespace %s, because an earlier run of this restore restored them at %s, and finish the other steps\n",
			k.release, k.namespace, prior.step(stepRestore).At.Format(time.RFC3339))
	}
	if !o.secretsOnly {
		if err := previewRestoreTarget(cmd.Context(), k, o, secrets, &preview); err != nil {
			return err
		}
		text += preview.Target + "\n"
		if preview.Note != "" {
			text += "note: " + preview.Note + "\n"
		}
		if preview.Warning != "" {
			text += preview.Warning + "\n"
		}
		if len(preview.MissingObjects) > 0 {
			text += describeMissing(k, preview.MissingObjects) + "\n"
		}
	}
	return emit(cmd, preview, func(w io.Writer) error {
		if _, err := io.WriteString(w, text); err != nil {
			return err
		}
		if addsOnly {
			_, err := fmt.Fprintln(w, "It replaces nothing. To make the change, run the same command with --yes --apply")
			return err
		}
		return k.printConfirmation(cmd.Context(), w)
	})
}

// previewMissingSecrets returns why a restore of only the missing Secrets needs
// a confirmation, or "".
func previewMissingSecrets(ctx context.Context, k *kube, manifest backupManifest, secrets []savedSecret) (string, error) {
	secrets, err := keepNewerSecrets(ctx, k, secrets)
	if err != nil {
		return "", err
	}
	plan, err := planMissingSecrets(ctx, k, manifest, secrets)
	return plan.unproved, err
}

// previewRestoreTarget names in preview the databases that a restore would
// replace or make, and the shared backup stores. It checks the values of a
// rehearsal. For an installed release a short-lived Pod asks the servers which
// databases exist.
func previewRestoreTarget(ctx context.Context, k *kube, o restoreOptions, secrets []savedSecret, preview *restorePreview) error {
	installed, err := k.releaseInstalled(ctx)
	if err != nil {
		return err
	}
	if installed && len(o.values) > 0 {
		return errRehearsalInstalled(k)
	}
	if !installed && o.stamp != "" {
		return fmt.Errorf("%w: %s in namespace %s", ErrReleaseMissing, k.release, k.namespace)
	}
	if backup := preview.Backup; backup != nil {
		if o.chart, err = restoreChart(ctx, k, o.chart, backup.ChartVersion, installed); err != nil {
			return err
		}
	}
	values, err := restoreTarget(ctx, k, installed, restoreInstallArgs(k, o, o.values))
	if err != nil {
		return err
	}
	if o.rehearsal {
		if err := planRehearsal(ctx, k, o, values, secrets); err != nil {
			return err
		}
	}

	if !installed && preview.SecretsKeyChecked {
		preview.MissingObjects, err = missingForRestore(ctx, k, o, values, secrets)
		if err != nil && !refusedByRBAC(err) {
			return err
		}
	}
	unread := err
	if !installed && !o.rehearsal {
		preview.Warning = sharedBackupWarning(k, values)
	}
	if server := values.runtimeServer(); server != "" {
		preview.Note = runtimeRestoreNote(server, installed)
	}
	preview.Target = databaseTarget(k, values)
	if unread != nil {
		preview.Target += ". This account cannot read every object that the values name, so the list of missing objects can be too short: " + unread.Error()
	}
	if values.UsesExternalPostgres() {
		preview.Target += ". With --apply, the restore first asks these databases whether another installation uses them"
	}

	if !installed || o.stamp != "" || preview.KeepsDatabases || values.facts.ReadonlyPostgres.TokenAuth {
		return nil
	}
	missing, err := missingDatabases(ctx, k, values, o.from)
	if refusedByRBAC(err) {
		preview.Target += ". This account cannot start a Pod, so nothing checked whether the databases exist"
		return nil
	}
	if err != nil {
		return err
	}
	for _, database := range missing {
		preview.MissingDatabases = append(preview.MissingDatabases, database.name)
	}
	if len(missing) > 0 {
		preview.Target += ". These databases do not exist, and the restore makes them: " + strings.Join(preview.MissingDatabases, ", ")
	}
	return nil
}

func uninstallCommand(s *settings) *cobra.Command {
	o := uninstallOptions{}
	var apply, keepData bool
	var confirmRelease string
	cmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Uninstall the release; --purge also deletes the kept Secrets, volumes and namespaces",
		Long: "uninstall without --apply prints what it would delete and changes nothing. With --apply it removes the\n" +
			"release and keeps the generated Secrets, the volumes and the Job namespace (--keep-data, the default), so a\n" +
			"new install with the same values finds its data. --purge --apply also deletes them. Every uninstall --apply\n" +
			"needs --confirm-release with the value that the preview prints, or that value typed on a terminal; --yes does\n" +
			"not confirm it.\n" +
			"Data encrypted under the deleted keys of a purge cannot be read again.",
		Example: "  nullify selfhosted uninstall --confirm-release nullify/nullify@3f2a9c1b --apply\n" +
			"  nullify selfhosted uninstall --purge --confirm-release nullify/nullify@3f2a9c1b --apply",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if keepData && o.purge {
				return fmt.Errorf("%w: give one of --keep-data and --purge", ErrInvalidOption)
			}
			if o.deleteDatabase && o.purge {
				return fmt.Errorf("%w: --purge already deletes the database; give one of --delete-database and --purge", ErrInvalidOption)
			}
			if o.deleteNamespace && !o.purge {
				return fmt.Errorf("%w: --delete-namespace needs --purge", ErrInvalidOption)
			}
			k, err := s.destructiveKube(cmd)
			if err != nil {
				return err
			}
			if apply {
				if err := refuseUnconfirmed(cmd.Context(), k, cmd.InOrStdin(), s.g.yes, confirmRelease, "Uninstall stops the service"); err != nil {
					return err
				}
			}
			if o.purge {
				chart, cleanup, err := s.chartOfPurge(cmd, k)
				switch {
				case err == nil:
					defer cleanup()
					o.chart = chart
				case apply:
					return err
				default:
					_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "nullify selfhosted: with --apply, the purge stops before it changes anything: %v\n", err)
				}
			}
			if !apply {
				return previewUninstall(cmd, k, o.purge, o.deleteNamespace, o.deleteDatabase)
			}
			o.yes, o.confirmRelease, o.timeout = s.g.yes, confirmRelease, s.timeoutValue()
			return uninstall(cmd.Context(), k, cmd.InOrStdin(), o)
		},
	}
	f := cmd.Flags()
	f.BoolVar(&apply, "apply", false, "uninstall (default: print what would be deleted)")
	f.BoolVar(&keepData, "keep-data", false, "keep the generated Secrets, volumes and the Job namespace (the default without --purge)")
	f.BoolVar(&o.purge, "purge", false, "also delete the generated Secrets, PVCs, the Job namespace and the recipe sandbox namespace")
	confirmReleaseFlag(f, &confirmRelease)
	f.StringVar(&o.jobsNamespace, "jobs-namespace", "", "with --purge, the Job namespace of a release that is not installed, when the chart did not make it")
	f.BoolVar(&o.deleteDatabase, "delete-database", false, "without --purge, uninstall also when the chart version deletes the CloudNativePG database at an uninstall")
	f.BoolVar(&o.deleteNamespace, "delete-namespace", false, "with --purge, also delete the release namespace; refused when it holds another Helm release or Pod")
	return cmd
}

func supportBundleCommand(s *settings) *cobra.Command {
	var output, since string
	var full bool
	cmd := &cobra.Command{
		Use:   "support-bundle",
		Short: "Write a tar.gz for Nullify support: pod health counts, or with --full the release state and redacted logs",
		Long: "support-bundle writes the aggregate pod health counts of the release namespace (the default). --full also\n" +
			"writes the release state, the objects of the release and the last --since of the logs of each pod, with\n" +
			"credentials redacted and no Secret data. With bundled monitoring it starts a short-lived Pod to add the rule,\n" +
			"severity and times of the alerts. Read the bundle before you send it.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !full && cmd.Flags().Changed("since") {
				return fmt.Errorf("%w: --since needs --full", ErrInvalidOption)
			}
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			if output == "" {
				output = "nullify-support-" + time.Now().UTC().Format("20060102T150405Z") + ".tar.gz"
			}
			if err := supportBundle(cmd.Context(), k, output, since, !full); err != nil {
				return err
			}
			return emit(cmd, map[string]any{"file": output, "full": full}, func(io.Writer) error { return nil })
		},
	}
	cmd.Flags().StringVar(&output, "file", "", "bundle file (default nullify-support-<timestamp>.tar.gz)")
	cmd.Flags().StringVar(&since, "since", "2h", "with --full, the log window of each pod")
	cmd.Flags().BoolVar(&full, "full", false, "also write the release state, the objects and the redacted logs of each pod")
	return cmd
}
