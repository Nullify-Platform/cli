// Package operator implements `nullify selfhosted`: install, operate and
// check the Nullify Helm chart on any Kubernetes cluster from a kubeconfig
// context, with helm and kubectl on PATH.
package operator

import (
	"encoding/json"
	"fmt"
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
}

func settingFromEnv(flag, env, fallback string) string {
	return firstNonEmpty(flag, os.Getenv(env), fallback)
}

// kube returns the cluster client for a command and prints its target.
func (s *settings) kube(cmd *cobra.Command) (*kube, error) {
	if err := requireTools("helm", "kubectl"); err != nil {
		return nil, err
	}
	k := &kube{
		context:    settingFromEnv(s.kubeContext, "K8S_CONTEXT", ""),
		kubeconfig: s.kubeconfig,
		namespace:  settingFromEnv(s.namespace, "K8S_NAMESPACE", "nullify"),
		release:    settingFromEnv(s.release, "K8S_RELEASE", "nullify"),
		stdout:     cmd.OutOrStdout(),
		stderr:     cmd.ErrOrStderr(),
		opts:       s.opts,
	}
	name, err := k.contextName(cmd.Context())
	if err != nil {
		return nil, fmt.Errorf("read the kubeconfig context: %w", err)
	}
	k.context = name
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: context %s, namespace %s, release %s\n", k.context, k.namespace, k.release)
	return k, nil
}

func (s *settings) timeoutValue() string {
	return settingFromEnv(s.timeout, "K8S_TIMEOUT", "45m")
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
--kube-context, else the current context.

Commands: install (the wizard, or -f values and --license), values init, secrets
init, doctor, health, bootstrap, test, status, info, logs, upgrade, backup,
restore, support-bundle, license, uninstall. The chart is --chart, else the
recorded chart source of the installed release.

Guide: https://docs.nullify.ai/self-hosted`,
	}
	flags := cmd.PersistentFlags()
	flags.StringVar(&s.kubeContext, "kube-context", "", "kubeconfig context (default the current context)")
	flags.StringVar(&s.kubeconfig, "kubeconfig", "", "kubeconfig file (default $KUBECONFIG or ~/.kube/config)")
	flags.StringVar(&s.namespace, "namespace", "", "release namespace (default nullify)")
	flags.StringVar(&s.release, "release", "", "Helm release name (default nullify)")
	flags.StringVar(&s.chart, "chart", "", "chart directory, archive or OCI reference (default the recorded chart source of the release)")
	flags.StringVar(&s.version, "version", "", "chart version of an OCI chart")
	flags.StringArrayVarP(&s.values, "values", "f", nil, "values file, repeatable")
	flags.StringVar(&s.timeout, "timeout", "", "helm wait timeout (default 45m)")

	cmd.AddCommand(
		valuesCommand(s),
		secretsCommand(s),
		doctorCommand(s),
		healthCommand(s),
		installCommand(s),
		upgradeCommand(s),
		statusCommand(s),
		infoCommand(s),
		logsCommand(s),
		bootstrapCommand(s),
		testCommand(s),
		backupCommand(s),
		restoreCommand(s),
		uninstallCommand(s),
		supportBundleCommand(s),
		licenseCommand(s),
	)
	cmd.AddCommand(opts.Extra...)
	return cmd
}

func valuesCommand(s *settings) *cobra.Command {
	cmd := &cobra.Command{Use: "values", Short: "Write values files for the chart"}
	a := &answers{catalog: s.opts.Catalog}
	initCmd := &cobra.Command{
		Use:   "init",
		Short: "Write a values file from the install questions, without installing",
		Long: "init asks the platform (eks, gke, aks or onprem) and the other questions of nullify selfhosted install (on a\n" +
			"terminal; a flag answers each one) for a minimal\n" +
			"(internal PostgreSQL and object store), production (your PostgreSQL and object store) or airgapped\n" +
			"install, writes the values file and prints the Secrets to create before nullify selfhosted doctor and install.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return valuesInit(newPrompter(cmd.InOrStdin(), cmd.OutOrStdout()), cmd.OutOrStdout(), a)
		},
	}
	f := initCmd.Flags()
	f.StringVarP(&a.output, "output", "o", "nullify-values.yaml", "values file to write")
	f.BoolVar(&a.force, "force", false, "overwrite the values file")
	f.StringVar(&a.keysSecret, "keys-secret", "", "also write a Secret manifest with a new wrapping key to this file and use it")
	answerFlags(f, a)
	cmd.AddCommand(initCmd)
	return cmd
}

func doctorCommand(s *settings) *cobra.Command {
	var inCluster, drain bool
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Check that the cluster can run the release, and the health of an installed release",
		Long: "doctor checks the tools, the Kubernetes version, Pod Security, NetworkPolicy enforcement, storage,\n" +
			"RuntimeClasses, ingress and the Secrets and ConfigMaps the values name, with the values of -f files\n" +
			"or of the installed release; with -f, helm renders the chart, which refuses wrong values. It checks the platform\n" +
			"value and that every Secret of nullify selfhosted secrets init has its keys. On an installed release it also checks\n" +
			"the release, workloads (with those of the features the values turn on), migrations and wrapping key. --in-cluster also probes the dependencies from a Pod.\n" +
			"--drain-workers deletes the pipeline worker Deployments of old builds whose Temporal Worker Deployment\n" +
			"version is drained (it runs the local temporal CLI) and reports the builds that still have pinned runs.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			installed, err := k.releaseInstalled(ctx)
			if err != nil {
				r := &report{out: k.stdout}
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
			r := &report{out: k.stdout}
			if err != nil {
				checkCluster(ctx, k, r)
				r.fail("chart values", err.Error())
				return r.result()
			}
			preflight(ctx, k, values, r)
			if installed {
				if len(s.values) > 0 {
					if values, err = installedRelease(ctx, k); err != nil {
						return err
					}
				}
				health(ctx, k, values, r)
				if inCluster {
					probeDependencies(ctx, k, values, r)
					checkBlobStore(ctx, k, values, r)
				}
				if drain {
					drainWorkers(ctx, k, values, r)
				}
			}
			return r.result()
		},
	}
	cmd.Flags().BoolVar(&drain, "drain-workers", false, "also delete the pipeline worker Deployments of old builds that Temporal reports drained")
	cmd.Flags().BoolVar(&inCluster, "in-cluster", false, "also probe PostgreSQL, the object store, Temporal, the issuer, SMTP and the AI provider from a toolbox Pod, and check object store conditional writes and presigned URLs from this machine")
	return cmd
}

func healthCommand(s *settings) *cobra.Command {
	return &cobra.Command{
		Use:   "health",
		Short: "Check that the installed release is healthy, as one table; exit 1 on any failure",
		Long: "health checks the rollout of every Deployment and StatefulSet, crash loops, PostgreSQL (version, TLS,\n" +
			"pgvector and the other extensions, privileges, connections), the migrations and every bucket with\n" +
			"k8s-preflight in a toolbox Pod, the AI providers, Temporal and its namespace, the freshness of the\n" +
			"vulnerability data, the AI gateway, certificate expiry, Jobs pending over 10 minutes, volume usage\n" +
			"and the gitmirror volumes.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			return healthCheck(cmd.Context(), k)
		},
	}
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
		chart, err = resolveInstalledChart(cmd.Context(), existing, s.chart, s.version)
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
	var licensePath string
	cmd := &cobra.Command{
		Use:   "install",
		Short: "Ask the install questions, write the values file, create the Secrets and install the release",
		Long: "install without -f asks the install questions on a terminal (a flag answers each one), writes the values\n" +
			"file (--output) and, with --create-secrets, creates the Secrets it names: random values for what Nullify\n" +
			"owns, your input for the rest (GitHub App, AI keys, OIDC client, database and object store credentials).\n" +
			"With -f it uses those files. Then it renders the chart, runs nullify selfhosted secrets init and the doctor\n" +
			"preflight, installs the release,\n" +
			"waits for it and runs helm test. A secret flag takes a value, file:<path> or env:<variable>.\n" +
			"--license " + LicenseFileName + " writes the licence bundle to the Secret <release>-license and sets the\n" +
			"values that the licence decides (billing mode and origin, AI mode). Values that conflict with the licence\n" +
			"stop the install. After the install, the release verifies the licence.",
		Example: "  nullify selfhosted install --license " + LicenseFileName + " -f values.yaml",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			options, err := s.releaseOptions(cmd, o, nil)
			if err != nil {
				return err
			}
			if licensePath != "" {
				if options.license, err = readInstallLicense(licensePath); err != nil {
					return err
				}
			}
			return install(cmd.Context(), k, newPrompter(cmd.InOrStdin(), cmd.ErrOrStderr()), options, a)
		},
	}
	releaseFlags(cmd, &o)
	f := cmd.Flags()
	f.StringVar(&o.testTimeout, "test-timeout", "10m", "helm test timeout")
	f.StringVar(&licensePath, "license", "", "licence bundle ("+LicenseFileName+") to install with the release")
	f.StringVarP(&a.output, "output", "o", "nullify-values.yaml", "without -f: the values file to write")
	f.BoolVar(&a.force, "force", false, "overwrite the values file")
	f.BoolVar(&a.createSecrets, "create-secrets", false, "with the wizard (no -f), create the Secrets the written values file names that do not exist")
	answerFlags(f, a)
	secretInputFlags(f, a)
	return cmd
}

func upgradeCommand(s *settings) *cobra.Command {
	o := releaseOptions{}
	b := backupOptions{}
	var apply, noBackup, skipVerify bool
	cmd := &cobra.Command{
		Use:     "upgrade",
		Aliases: []string{"update"},
		Short:   "Preview an upgrade of the release, or apply it with a backup and health checks",
		Long: "upgrade without --apply renders the chart and prints the chart versions, the changes of secrets init and the\n" +
			"preflight verdict; it changes nothing. With --apply it runs nullify selfhosted secrets init and the doctor\n" +
			"preflight, then nullify selfhosted backup into --backup-dir (or --no-backup), then helm upgrade with the -f\n" +
			"files and --set, then the health checks and the smoke test. With no --chart, it uses the current revision's\n" +
			"recorded OCI source. Without -f it keeps the values of the release on the defaults of the new chart\n" +
			"(--reset-then-reuse-values). Migrations are forward only.",
		Example: "  nullify selfhosted upgrade --chart ./nullify-1.2.3.tgz\n" +
			"  nullify selfhosted upgrade --chart oci://registry.example.com/nullify/charts/nullify --version 1.2.3 --apply --backup-dir ./backup --backup-recipient ./cert.pem",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if apply && o.dryRun {
				return fmt.Errorf("%w: give one of --apply and --dry-run", ErrInvalidOption)
			}
			if apply && !noBackup && (o.backupDir == "" || b.recipient == "") {
				return fmt.Errorf("%w: --apply needs --backup-dir and --backup-recipient, or --no-backup when you have provider snapshots", ErrInvalidOption)
			}
			if noBackup && o.backupDir != "" {
				return fmt.Errorf("%w: give one of --backup-dir and --no-backup", ErrInvalidOption)
			}
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			options := o
			options.dryRun = !apply
			options.chart = chartSource{ref: s.chart, version: s.version}
			options.values = s.values
			options.timeout = s.timeoutValue()
			b.timeout = options.timeout
			if err := upgrade(cmd.Context(), k, options, b); err != nil {
				return err
			}
			if !apply {
				_, _ = fmt.Fprintln(k.stderr, "Preview complete. To upgrade, add --apply with --backup-dir and --backup-recipient.")
				return nil
			}
			if skipVerify {
				return nil
			}
			if err := healthCheck(cmd.Context(), k); err != nil {
				return fmt.Errorf("release upgraded but health checks failed: %w", err)
			}
			if err := smokeTest(cmd.Context(), k, "10m"); err != nil {
				return fmt.Errorf("release upgraded but the smoke test failed: %w", err)
			}
			return nil
		},
	}
	releaseFlags(cmd, &o)
	f := cmd.Flags()
	f.BoolVar(&apply, "apply", false, "back up, upgrade and verify the release (default: preview only)")
	f.BoolVar(&noBackup, "no-backup", false, "with --apply, upgrade without a backup (take provider snapshots first)")
	f.BoolVar(&skipVerify, "skip-verify", false, "with --apply, do not run the health checks and the smoke test after the upgrade")
	f.StringVar(&o.backupDir, "backup-dir", "", "empty backup directory on encrypted storage, for nullify selfhosted backup before the upgrade")
	f.BoolVar(&o.allowDowngrade, "allow-downgrade", false, "upgrade to a chart older than the installed one (migrations are forward only)")
	f.BoolVar(&o.dryRun, "dry-run", false, "preview only (the default without --apply); exits 1 when secrets init or the preflight would stop the upgrade")
	f.BoolVar(&b.skipDatabases, "backup-skip-databases", false, "with --backup-dir, save Secrets and values only")
	f.StringVar(&b.recipient, "backup-recipient", "", "with --backup-dir, the certificate (PEM) the key Secrets are encrypted to")
	return cmd
}

func statusCommand(s *settings) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show the release, its workloads and why any pod is not ready",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			return status(cmd.Context(), k)
		},
	}
}

func infoCommand(s *settings) *cobra.Command {
	return &cobra.Command{
		Use:   "info",
		Short: "Print the enabled products, the public API URL and the AI and billing modes of the release as JSON",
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
			return json.NewEncoder(k.stdout).Encode(info)
		},
	}
}

func logsCommand(s *settings) *cobra.Command {
	return &cobra.Command{
		Use:   "logs <component> [-- kubectl logs flags...]",
		Short: "Show the logs of one chart component, e.g. api or pipelineworker",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			return logs(cmd.Context(), k, args[0], args[1:])
		},
	}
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
			return bootstrap(cmd.Context(), k, values, wait)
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

func backupCommand(s *settings) *cobra.Command {
	o := backupOptions{}
	cmd := &cobra.Command{
		Use:   "backup",
		Short: "Save the release values, Secrets and database dumps to a local directory",
		Long: "backup writes release.json, values.yaml, the key Secrets encrypted to --recipient (the chart's\n" +
			"export-secrets.sh), buckets.json and a pg_dump of every database to --output. --in-cluster runs the\n" +
			"chart's backup CronJob once instead.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			o.timeout = s.timeoutValue()
			if o.chart, err = resolveChart(s.chart, s.version, s.opts.DefaultChart); err != nil {
				return err
			}
			return backup(cmd.Context(), k, o)
		},
	}
	cmd.Flags().StringVarP(&o.output, "output", "o", "", "backup directory (must be empty or absent)")
	cmd.Flags().StringVar(&o.recipient, "recipient", "", "certificate (PEM) the key Secrets are encrypted to (the chart's export-secrets.sh)")
	cmd.Flags().BoolVar(&o.skipDatabases, "skip-databases", false, "save values and Secrets only")
	cmd.Flags().BoolVar(&o.inCluster, "in-cluster", false, "run the chart's backup CronJob once and wait for it")
	return cmd
}

func restoreCommand(s *settings) *cobra.Command {
	o := restoreOptions{}
	cmd := &cobra.Command{
		Use:   "restore",
		Short: "Restore a release from a nullify selfhosted backup directory",
		Long: "restore --from decrypts and applies the saved key Secrets, installs the release with the saved values\n" +
			"when it is absent, then restores the database dumps. Restore the object store buckets first.\n" +
			"restore --stamp restores an in-cluster backup with the chart's restore Job.\n" +
			"Use --from with --secrets-only to apply only the key Secrets before a provider snapshot recovery.\n" +
			"Both suspend the CronJobs, stop the Deployments, Jobs and an in-cluster Temporal that keeps its data in\n" +
			"PostgreSQL, restore, upgrade the release so the migrations bring the schema forward, and put the\n" +
			"CronJobs and replicas back. After a failed restore the workloads stay stopped: run restore again.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			if (o.from == "") == (o.stamp == "") {
				return fmt.Errorf("%w: give one of --from and --stamp", ErrInvalidOption)
			}
			if o.secretsOnly {
				if o.from == "" {
					return fmt.Errorf("%w: --secrets-only requires --from", ErrInvalidOption)
				}
			} else if o.chart, err = resolveChart(s.chart, s.version, s.opts.DefaultChart); err != nil {
				return err
			}
			o.timeout = s.timeoutValue()
			return restore(cmd.Context(), k, cmd.InOrStdin(), o)
		},
	}
	cmd.Flags().StringVar(&o.from, "from", "", "backup directory of nullify selfhosted backup")
	cmd.Flags().StringVar(&o.secretsKey, "secrets-key", "", "with --from, the private key (PEM) of the backup's --recipient certificate")
	cmd.Flags().BoolVar(&o.secretsOnly, "secrets-only", false, "with --from, restore only the key Secrets without installing, upgrading or stopping workloads")
	cmd.Flags().StringVar(&o.stamp, "stamp", "", "restore the in-cluster backup of this CronJob run (a folder of <backup.bucket>/snapshots/) with the chart's restore Job")
	cmd.Flags().BoolVar(&o.force, "force", false, "replace Secrets whose data differs from the backup")
	cmd.Flags().BoolVar(&o.yes, "yes", false, "do not ask for confirmation")
	return cmd
}

func uninstallCommand(s *settings) *cobra.Command {
	o := uninstallOptions{}
	cmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Uninstall the release; --purge also deletes the kept Secrets, volumes and namespaces",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			if o.purge {
				if o.chart, err = resolveChart(s.chart, s.version, s.opts.DefaultChart); err != nil {
					return err
				}
			}
			return uninstall(cmd.Context(), k, cmd.InOrStdin(), o)
		},
	}
	cmd.Flags().BoolVar(&o.purge, "purge", false, "also delete the generated Secrets, PVCs, the Job namespace and the recipe sandbox namespace")
	cmd.Flags().StringVar(&o.jobsNamespace, "jobs-namespace", "", "with --purge, the Job namespace of a release that is not installed, when the chart did not make it")
	cmd.Flags().BoolVar(&o.deleteNamespace, "delete-namespace", false, "with --purge, also delete the release namespace")
	cmd.Flags().BoolVar(&o.yes, "yes", false, "do not ask for confirmation")
	return cmd
}

func supportBundleCommand(s *settings) *cobra.Command {
	var output, since string
	var summaryOnly bool
	cmd := &cobra.Command{
		Use:   "support-bundle",
		Short: "Write a tar.gz of the release state and recent logs for Nullify support (no Secret data)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			if output == "" {
				output = "nullify-support-" + time.Now().UTC().Format("20060102T150405Z") + ".tar.gz"
			}
			return supportBundle(cmd.Context(), k, output, since, summaryOnly)
		},
	}
	cmd.Flags().StringVarP(&output, "output", "o", "", "bundle file (default nullify-support-<timestamp>.tar.gz)")
	cmd.Flags().StringVar(&since, "since", "2h", "log window of each pod")
	cmd.Flags().BoolVar(&summaryOnly, "summary-only", false, "write only aggregate pod health counts for the release namespace")
	cmd.MarkFlagsMutuallyExclusive("summary-only", "since")
	return cmd
}
