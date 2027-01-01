package operator

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/nullify-platform/cli/selfhosted/profile"
)

// SetupResult is the data of nullify selfhosted setup. Installed is true
// only when the release exists and setup finished: a setup that stopped can
// run again.
type SetupResult struct {
	Apply        bool            `json:"apply"`
	Installed    bool            `json:"installed"`
	Release      string          `json:"release"`
	Namespace    string          `json:"namespace"`
	Context      string          `json:"context"`
	ClusterID    string          `json:"clusterId"`
	Platform     string          `json:"platform"`
	Cloud        string          `json:"cloud,omitempty"`
	LicenseID    string          `json:"licenseId"`
	Connectivity string          `json:"connectivity"`
	Region       string          `json:"region,omitempty"`
	ChartVersion string          `json:"chartVersion,omitempty"`
	Endpoints    []SetupEndpoint `json:"endpoints,omitempty"`
	Creates      []string        `json:"creates,omitempty"`
	// Before are the steps that the operator does before setup --apply.
	Before  []string          `json:"before,omitempty"`
	Steps   map[string]string `json:"steps,omitempty"`
	Resumed bool              `json:"resumed,omitempty"`
	URL     string            `json:"url,omitempty"`
	// BackupKey is the path of the private backup key that setup made, and
	// BackupKeyHost the machine that has it.
	BackupKey     string   `json:"backupKey,omitempty"`
	BackupKeyHost string   `json:"backupKeyHost,omitempty"`
	Profile       string   `json:"profile,omitempty"`
	NextSteps     []string `json:"nextSteps,omitempty"`
	// ConnectionSettings are the webhook and callback URLs to register at
	// the source control system and the identity provider.
	ConnectionSettings []string `json:"connectionSettings,omitempty"`
	// Outbound are the addresses that a firewall must allow.
	Outbound []SetupOutbound `json:"outbound,omitempty"`
	// VulnDataImport is the progress of the first vulnerability data import
	// when setup ends before it; scans wait for it.
	VulnDataImport string `json:"vulnDataImport,omitempty"`
}

// SetupEndpoint is one address of the install and who can reach it.
type SetupEndpoint struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	// Exposure is private (your network only) or public (the internet).
	Exposure string `json:"exposure"`
	Detail   string `json:"detail,omitempty"`
}

// Exposure of an endpoint.
const (
	exposurePrivate = "private"
	exposurePublic  = "public"
)

// setupRun is one run of setup.
type setupRun struct {
	cmd     *cobra.Command
	s       *settings
	k       *kube
	a       *answers
	p       *prompter
	lic     *installLicenseFile
	cluster detectedCluster
	state   *setupState
	// saved are the answers that an earlier preview or a failed check left on
	// this machine, until prepare uses them.
	saved   *savedAnswers
	options releaseOptions
	// merged are the values of options.values.
	merged map[string]any
	// secretUpdates are the Secrets of an earlier run that get the new values
	// of the secret flags of this run.
	secretUpdates []secretUpdate
	// recipient is the certificate of --backup-recipient.
	recipient []byte
	values    *chartValues
	result    SetupResult
	apply     bool
	// releaseExists is true when helm has a revision of the release, for
	// example from a setup that stopped during the install.
	releaseExists bool
	// oidcScopes are the scopes that the OIDC issuer supports, or nil when
	// setup cannot read its discovery document.
	oidcScopes []string
	// jobLimitReason says why setup limits the concurrent Jobs, or is "".
	jobLimitReason string
	testTimeout    string
	cleanup        []func()

	masterUser, masterPassword string
	// databasesExist is --postgres-databases-exist.
	databasesExist bool
	// replaceInstallation is --replace-installation.
	replaceInstallation string
	// awsMaster is the master user that masterFromAWS read, or nil.
	awsMaster *postgresBootstrap
	// bootstrap is the PostgreSQL master user that the bootstrap Job of the
	// chart uses during the install; nil without --postgres-master-password.
	bootstrap *postgresBootstrap

	// nodePoolsErr is the error of the node list of the node pools, which
	// the checks report.
	nodePoolsErr error
}

func setupCommand(s *settings) *cobra.Command {
	a := &answers{catalog: s.opts.Catalog}
	var apply, databasesExist bool
	var masterUser, masterPassword, replaceInstallation, backupRecipient string
	testTimeout := "10m"
	cmd := &cobra.Command{
		Use:   "setup",
		Short: "Set up Nullify on a cluster from the licence file: detect, ask, check, install and verify (safe to run again)",
		Long: "setup takes a new install from nothing to a healthy release. It detects the kubeconfig context and asks you to\n" +
			"confirm it by name, detects the platform and the cloud of the cluster, reads the licence file (connectivity,\n" +
			"region, products) and asks only what they do not answer: database and object store (in the cluster or your\n" +
			"own), source control, domain and TLS, sign-in. A flag answers each question; without a terminal every\n" +
			"answer needs its flag. With -f, your values files answer the questions whose keys they set, setup asks\n" +
			"only the rest, and the files come after the values of the answers, so a key of a file wins (an answer flag\n" +
			"wins over a file). Before it changes anything it tests the database and\n" +
			"object store connections, runs the preflight (Kubernetes version, storage, RuntimeClass, node capacity, DNS,\n" +
			"TLS certificate, egress to Nullify, registry pull with the licence credential, private load balancer, CIDRs)\n" +
			"and renders the chart, then prints what it will create, who can reach each address, and the webhook and\n" +
			"callback URLs to register in the GitHub App, GitLab and your identity provider (run it without --apply first\n" +
			"to read them).\n" +
			"With --apply it creates the namespace and the Secrets, installs the release, waits for it, runs health and\n" +
			"doctor, and prints the URL and the next steps. The answers and the values are kept in the cluster (Secret\n" +
			"<release>-setup), so later commands (config set, upgrade) never need a values file, and a setup that stops\n" +
			"continues from the step that failed when you run it again.\n" +
			"Each install needs its own licence, a test install too. " + licencePerInstall,
		Example: "  nullify selfhosted setup --license " + LicenseFileName + "\n" +
			"  nullify selfhosted setup --license " + LicenseFileName + " --apply\n" +
			"  nullify selfhosted setup --license " + LicenseFileName + " --kube-context prod -f values.yaml --apply --yes",
		Args:        cobra.NoArgs,
		Annotations: map[string]string{annotationProfile: profileExplicit},
		RunE: func(cmd *cobra.Command, _ []string) error {
			recipient, err := readBackupRecipient(backupRecipient)
			if err != nil {
				return err
			}
			a.postgresMaster = masterPassword != ""
			run := &setupRun{cmd: cmd, s: s, a: a, apply: apply, testTimeout: testTimeout, masterUser: masterUser, masterPassword: masterPassword, databasesExist: databasesExist, replaceInstallation: replaceInstallation, recipient: recipient}
			defer run.close()
			err = run.run(cmd.Context())
			setData(cmd.OutOrStdout(), run.result)
			return err
		},
	}
	f := cmd.Flags()
	f.BoolVar(&apply, "apply", false, "create the Secrets and install the release (default: check and preview only)")
	f.StringVar(&testTimeout, "test-timeout", testTimeout, "helm test timeout")
	f.StringVar(&backupRecipient, "backup-recipient", "", "certificate (PEM) of a key pair that you keep: backups encrypt the key Secrets to it, and a restore needs its private key (default: setup makes a key pair and writes the private key to this machine)")
	answerFlags(f, a)
	secretInputFlags(f, a)
	f.StringVar(&replaceInstallation, "replace-installation", "", replaceInstallationUsage)
	f.StringVar(&a.githubOrg, "github-org", "", "GitHub organization that owns the App that --github-create makes (default --dex-github-org); "+githubPersonal+" makes it on your personal account")
	f.StringVar(&a.githubAppName, "github-app-name", "", githubAppNameUsage+", for --github-create")
	f.BoolVar(&a.githubCreate, "github-create", false, "create the private GitHub App through the manifest flow of github create (setup offers it on a terminal when no --github-app-id is given): "+
		"with --apply, setup opens GitHub in your browser, keeps the keys in Secret "+githubAppSecret+" and waits for the installation")
	secretFlag(f, &a.githubCode, "github-code", "the address that the browser shows after a person confirmed the App of --github-create on another machine")
	f.BoolVar(&databasesExist, "postgres-databases-exist", false, "for an external PostgreSQL with --postgres-provision false or IAM sign-in (rdsIam): you created the databases, the roles, their grants and the extensions yourself, so setup needs no master user")
	f.StringVar(&masterUser, "postgres-master-user", "", "master user of an external PostgreSQL with --postgres-provision false or IAM sign-in (rdsIam), for --postgres-master-password (default postgres)")
	secretFlag(f, &masterPassword, "postgres-master-password",
		"master password of an external PostgreSQL with --postgres-provision false or IAM sign-in (rdsIam): a Job of the chart then makes the databases, the roles, their grants and the extensions once, and setup deletes the Secret with the password after the install")
	return cmd
}

func (r *setupRun) close() {
	for i := len(r.cleanup) - 1; i >= 0; i-- {
		r.cleanup[i]()
	}
}

func (r *setupRun) out() io.Writer { return r.cmd.OutOrStdout() }

func (r *setupRun) say(format string, args ...any) {
	_, _ = fmt.Fprintf(r.out(), format+"\n", args...)
}

// run runs setup: target, detection, answers, checks, preview and, with
// apply, the steps.
func (r *setupRun) run(ctx context.Context) error {
	s := r.s
	if s.g.license == "" {
		return errNoLicense
	}
	lic, err := readInstallLicense(s.g.license)
	if err != nil {
		return fmt.Errorf("%w. Check that --license names the file that Nullify sent", err)
	}
	if lic.claims.InstallID == "" {
		hint := &kube{
			context:   firstNonEmpty(settingFromEnv(s.kubeContext, "K8S_CONTEXT", ""), "<context>"),
			namespace: settingFromEnv(s.namespace, "K8S_NAMESPACE", "nullify"),
			release:   settingFromEnv(s.release, "K8S_RELEASE", "nullify"),
		}
		return hint.refuseDownloadLicense(lic.claims)
	}
	r.lic = lic
	r.p = newPrompter(r.cmd.InOrStdin(), r.cmd.ErrOrStderr())
	if err := r.confirmContext(ctx); err != nil {
		return err
	}
	if r.k, err = s.kube(r.cmd); err != nil {
		return err
	}
	if r.cluster, err = detectCluster(ctx, r.k); err != nil {
		return err
	}
	if err := resolveInstallLicense(ctx, r.k, s, lic, s.values); err != nil {
		return err
	}
	lp := InstallProfileFromLicense(lic.claims)
	r.result = SetupResult{Apply: r.apply, Release: r.k.release, Namespace: r.k.namespace, Context: r.k.context, ClusterID: r.cluster.ClusterID,
		Platform: r.cluster.Platform, Cloud: r.cluster.Cloud, LicenseID: lic.claims.ID,
		Connectivity: string(lp.EffectiveConnectivity()), Region: lp.Region}
	if err := r.checkProfile(); err != nil {
		return err
	}
	r.nameTarget()
	r.say("Cluster: context %s, %d nodes, platform %s%s (cluster %s)", r.k.context, r.cluster.Nodes, r.cluster.Platform, cloudText(r.cluster.Cloud), r.cluster.ClusterID)
	r.say("Licence: %s for %s, %s, region %s, products %s", lic.claims.ID, lic.claims.Customer, r.result.Connectivity,
		firstNonEmpty(r.result.Region, "au"), strings.Join(lic.claims.Products, ", "))
	r.say("Use this licence for this install only. A second install, such as one for tests, needs its own licence")

	if r.state, err = readSetupState(ctx, r.k); err != nil {
		return err
	}
	if r.state != nil && r.state.ClusterID != "" && r.state.ClusterID != r.cluster.ClusterID {
		return fmt.Errorf("%w: Secret %s records cluster %s, but context %s is cluster %s. Nothing changed. Delete the Secret only if you copied it from another cluster",
			ErrClusterMismatch, setupSecretName(r.k.release), r.state.ClusterID, r.k.context, r.cluster.ClusterID)
	}
	if err := r.checkRecipient(); err != nil {
		return err
	}
	record, err := r.k.installRecord(ctx)
	if err != nil {
		return err
	}
	if record == recordFacts {
		if err := refuseGitOpsChange(ctx, r.k); err != nil {
			return err
		}
	}
	r.releaseExists = record == recordHelm
	if !r.releaseExists && r.state != nil && r.state.done(setupStepInstall) {
		r.say("Release %s is not in the cluster any more; setup installs it again with the answers and Secrets that are left", r.k.release)
		r.state.installAgain()
	}
	switch {
	case r.releaseExists && r.state == nil:
		return r.adopt(ctx)
	case r.releaseExists && r.state.Complete:
		return r.alreadySetUp(ctx)
	case r.state == nil:
		if r.saved, err = r.readAnswers(); err != nil {
			return err
		}
	default:
		r.result.Resumed = true
		r.result.Steps = r.state.Steps
		r.say("Setup of release %s started earlier%s; it continues from there", r.k.release, failedText(r.state))
	}

	if err := r.prepare(ctx); err != nil {
		return err
	}
	checked := r.check(ctx)
	if checked != nil && r.apply {
		r.sayTypedSecrets()
		return checked
	}
	if err := r.summary(); err != nil {
		return err
	}
	if checked != nil {
		r.sayTypedSecrets()
		return checked
	}
	if !r.apply {
		r.say("\nPreview only: nothing changed.")
		apply, err := r.offerApply()
		if err != nil {
			return err
		}
		if !apply {
			r.say("Run the same command with --apply to set up release %s.", r.k.release)
			r.sayTypedSecrets()
			return nil
		}
		if err := r.switchToApply(ctx); err != nil {
			return err
		}
	}
	return r.steps(ctx)
}

// offerApply asks on a terminal whether this run goes on with the install. It
// asks nothing with --yes and with JSON output.
func (r *setupRun) offerApply() (bool, error) {
	if r.p == nil || r.s.g.yes || r.s.g.output == OutputJSON {
		return false, nil
	}
	answer, err := r.p.askValid(question{flag: "apply", prompt: "Set up release " + r.k.release + " now", choices: []string{"yes", "no"}, fallback: "no"})
	return answer == "yes", err
}

// switchToApply makes a preview a run with --apply, with the checks of the
// cluster client for a command that changes the cluster. The GitHub App of
// --github-create does not exist yet, so its keys need a second look at the
// answers.
func (r *setupRun) switchToApply(ctx context.Context) error {
	if err := r.cmd.Flags().Set("apply", "true"); err != nil {
		return fmt.Errorf("set --apply: %w", err)
	}
	r.apply, r.result.Apply = true, true
	var err error
	if r.k, err = r.s.kube(r.cmd); err != nil {
		return err
	}
	if !r.a.githubCreatePlanned() {
		return nil
	}
	r.a.githubHookDone = false
	r.a.azureHookDone = false
	if err := r.prepare(ctx); err != nil {
		return err
	}
	return r.check(ctx)
}

// sayTypedSecrets names the flags of the secrets that a person typed: setup
// writes no secret to this machine, so the next run needs them again.
func (r *setupRun) sayTypedSecrets() {
	var flags []string
	for _, input := range secretFlags {
		if *r.a.secretInput(input.flag) != "" && !r.cmd.Flags().Changed(input.flag) {
			flags = append(flags, "--"+input.flag)
		}
	}
	if len(flags) > 0 {
		r.say("Setup does not save the secrets that you typed. To give them to the next run without typing, pass file:<path> or env:<variable> to %s.", strings.Join(flags, ", "))
	}
}

// checkProfile refuses an install profile, selected for this run, of another
// install.
func (r *setupRun) checkProfile() error {
	if !r.s.g.hasProfile {
		return nil
	}
	selected, target := r.s.g.profile, r.installProfile()
	selected.KubeContext = firstNonEmpty(selected.KubeContext, target.KubeContext)
	selected.Namespace = firstNonEmpty(selected.Namespace, target.Namespace)
	selected.Release = firstNonEmpty(selected.Release, target.Release)
	if selected.SameInstall(target) {
		return nil
	}
	return fmt.Errorf("%w: install profile %s is for release %s in namespace %s of context %s, and this run is for release %s in namespace %s of context %s. Nothing changed. Leave out --install (and $%s) to set up another install: setup makes a profile for it",
		ErrInvalidOption, selected.Name, selected.Release, selected.Namespace, selected.KubeContext, target.Release, target.Namespace, target.KubeContext, profile.EnvInstall)
}

// nameTarget makes the commands that setup prints name this install while the
// current profile is of another one.
func (r *setupRun) nameTarget() {
	_, f, err := loadProfiles()
	if err != nil {
		return
	}
	current, ok, err := f.Select("")
	if err != nil || !ok || current.SameInstall(r.installProfile()) {
		return
	}
	r.s.namespace, r.s.release, r.s.targetGiven = r.k.namespace, r.k.release, true
}

// checkRecipient refuses a --backup-recipient that is not the certificate
// that setup already keeps for the backups of the release.
func (r *setupRun) checkRecipient() error {
	if len(r.recipient) == 0 || r.state == nil || len(r.state.recipient) == 0 || bytes.Equal(r.recipient, r.state.recipient) {
		return nil
	}
	return fmt.Errorf("%w: Secret %s keeps another backup certificate, and --backup-recipient does not replace it. Nothing changed. Leave out --backup-recipient, and give the certificate to each backup: "+
		"nullify selfhosted backup --recipient <cert.pem>, nullify selfhosted upgrade --backup-recipient <cert.pem>", ErrInvalidOption, setupSecretName(r.k.release))
}

func cloudText(cloud string) string {
	if cloud == "" {
		return ""
	}
	return " on " + cloud
}

func failedText(state *setupState) string {
	if state.FailedStep == "" {
		return ""
	}
	return fmt.Sprintf(" and stopped at step %s (%s)", state.FailedStep, state.Error)
}

// confirmContext detects the current context when no flag, variable or
// profile names one, and asks the operator to type its name. Without a
// terminal, or with --yes, the context must be named with --kube-context.
func (r *setupRun) confirmContext(ctx context.Context) error {
	s := r.s
	if settingFromEnv(s.kubeContext, "K8S_CONTEXT", "") != "" {
		return nil
	}
	if err := requireTools("kubectl"); err != nil {
		return err
	}
	probe := &kube{kubeconfig: s.kubeconfig, stdout: r.out(), stderr: r.cmd.ErrOrStderr(), opts: s.opts}
	current, err := probe.contextName(ctx)
	if err != nil || current == "" {
		return fmt.Errorf("%w: kubectl has no current context. Pass --kube-context <context> (kubectl config get-contexts lists them)", ErrNoKubeContext)
	}
	if r.p == nil || s.g.yes {
		return fmt.Errorf("%w: setup would use the current context %s. Confirm it with --kube-context %s, or name another context", ErrNoKubeContext, current, current)
	}
	_, _ = fmt.Fprintf(r.cmd.ErrOrStderr(), "Set up Nullify on the cluster of context %s. Type the context name to confirm: ", current)
	if err := confirm(r.cmd.InOrStdin(), current); err != nil {
		return fmt.Errorf("%w: the context name was not typed; nothing changed. Pass --kube-context <context> to choose a context", err)
	}
	s.kubeContext = current
	return nil
}

// adopt records a release that setup did not make, so that config and
// upgrade can manage it. It changes no workload.
func (r *setupRun) adopt(ctx context.Context) error {
	r.say("Release %s is installed in namespace %s, and setup did not make it.", r.k.release, r.k.namespace)
	if !r.apply {
		r.say("Preview only: with --apply, setup records its values in Secret %s, so that nullify selfhosted config and upgrade manage it. It changes no workload.",
			setupSecretName(r.k.release))
		return nil
	}
	values, err := userValues(ctx, r.k)
	if err != nil {
		return err
	}
	state := &setupState{ClusterID: r.cluster.ClusterID, Context: r.k.context, Platform: r.cluster.Platform, Cloud: r.cluster.Cloud,
		LicenseID: r.lic.claims.ID, Connectivity: r.result.Connectivity, Region: r.result.Region, OwnValues: true, Complete: true, values: values, recipient: r.recipient}
	if metadata, err := readReleaseMetadata(ctx, r.k); err == nil {
		state.ChartVersion = metadata.Version
	}
	for _, step := range setupSteps {
		state.record(step, stepDone, "")
	}
	if err := state.save(ctx, r.k); err != nil {
		return err
	}
	r.state = state
	r.removeAnswers()
	r.result.Installed, r.result.ChartVersion = true, state.ChartVersion
	r.result.Profile = r.saveProfile()
	r.say("Setup now manages release %s: nullify selfhosted config show prints its values; config set changes them; upgrade upgrades it.", r.k.release)
	return nil
}

// alreadySetUp reports a release that setup finished. With apply it installs a
// newer licence of --license. It refuses answers that the release does not
// have: config set changes them.
func (r *setupRun) alreadySetUp(ctx context.Context) error {
	r.result.Installed, r.result.ChartVersion, r.result.Steps = true, r.state.ChartVersion, r.state.Steps
	if values, err := installedRelease(ctx, r.k); err == nil {
		r.values = values
		r.result.Endpoints = endpoints(values, nil)
		r.result.URL = values.appURL()
	}
	if err := r.refuseChangedAnswers(ctx); err != nil {
		return err
	}
	renewed, err := r.renewLicense(ctx)
	if err != nil {
		return err
	}
	if r.apply && len(r.recipient) > 0 && len(r.state.recipient) == 0 {
		r.state.recipient = r.recipient
		if err := r.state.save(ctx, r.k); err != nil {
			return err
		}
	}
	r.result.Profile = r.saveProfileIf(r.apply)
	r.result.BackupKey, r.result.BackupKeyHost = r.state.BackupKeyPath, r.state.BackupKeyHost
	r.result.NextSteps = append(r.state.backupKeySteps(),
		"nullify selfhosted health",
		"nullify selfhosted config set <key>=<value>",
		"nullify selfhosted upgrade --check")

	r.say("Release %s is set up (chart %s)%s.", r.k.release, firstNonEmpty(r.state.ChartVersion, "unknown"), urlText(r.result.URL))
	if !renewed {
		r.say("Nothing to do.")
	}
	for _, step := range r.state.backupKeySteps() {
		r.say("%s", step)
	}
	r.say("To change a setting: nullify selfhosted config set <key>=<value>. To upgrade: nullify selfhosted upgrade. To check health: nullify selfhosted health.")
	return nil
}

// refuseChangedAnswers refuses the answer flags and the secret flags of this
// run whose value the installed release does not have, and names the command
// that changes each. A flag whose installed value it cannot find is a note.
func (r *setupRun) refuseChangedAnswers(ctx context.Context) error {
	raw, err := userValues(ctx, r.k)
	if err != nil {
		return err
	}
	var values map[string]any
	if err := yaml.Unmarshal(raw, &values); err != nil {
		return fmt.Errorf("decode the values of release %s: %w", r.k.release, err)
	}
	values = withGatewayNamespaces(values, r.k.namespace)
	changed, unknown := changedAnswers(r.cmd.Flags(), values, r.state.Answers)

	r.a.prefillFromValues(values)
	r.state.restoreAnswers(r.a)
	updates, err := r.changedSecrets(ctx)
	if err != nil {
		return err
	}
	for _, update := range updates {
		for _, key := range sortedKeys(update.write.data) {
			changed = append(changed, changeSecretKey(update, key))
		}
	}

	if len(unknown) > 0 {
		_, _ = fmt.Fprintf(r.cmd.ErrOrStderr(), "NOTE: setup does not change an installed release, and it cannot find %s in the values of release %s. nullify selfhosted config show prints them; config set changes them.\n",
			strings.Join(unknown, ", "), r.k.release)
	}
	if len(changed) == 0 {
		return nil
	}
	return fmt.Errorf("%w: release %s is installed, and setup does not change it. Nothing changed. These flags differ from the release:\n  - %s",
		ErrInvalidOption, r.k.release, strings.Join(changed, "\n  - "))
}

// changeSecretKey says how to change a key of a Secret of an installed release.
func changeSecretKey(update secretUpdate, key string) string {
	flag := "--" + update.flags[key]
	switch {
	case update.write.name == aiSecret:
		return flag + ": nullify selfhosted config set " + flag + " file:<path> --apply"
	case update.write.name == githubAppSecret && key == "webhook-secret":
		return flag + ": nullify selfhosted github repair --rotate-webhook-secret --apply"
	}
	return fmt.Sprintf("%s: change key %s of Secret %s, then restart the Deployments of the release", flag, key, update.write.name)
}

// renewLicense installs the licence of --license when the licence Secret of
// the installed release has another one, as license install does. A preview
// only checks it. It returns false when the release has the licence.
func (r *setupRun) renewLicense(ctx context.Context) (bool, error) {
	if !r.lic.write {
		return false, nil
	}
	refs, err := readReleaseSecrets(ctx, r.k)
	if err != nil {
		return false, err
	}
	o := licenseInstallOptions{}.withDefaults(refs)
	_, installed, _, err := readSecret(ctx, r.k, o.secret)
	if err != nil {
		return false, err
	}
	if current, err := parseLicenseBundle(installed[licenseSecretKey]); err == nil {
		if claims, err := current.claims(); err == nil && claims.ID == r.lic.fileClaims.ID {
			return false, r.applyLicense()
		}
	}

	if r.apply {
		return true, r.s.installLicenseBundle(r.cmd, r.k, o, refs, r.lic.file, &aiChange{})
	}
	if err := checkLicenseInstall(ctx, r.k, o, r.lic.file, r.s.now()); err != nil {
		return false, err
	}
	return true, previewLicenseInstall(r.cmd, r.k, o, r.lic.file)
}

// applyLicense gives the release the settings of its licence that an earlier
// run stored and did not apply.
func (r *setupRun) applyLicense() error {
	if !r.apply {
		return nil
	}
	return r.s.applyLicenseSettings(r.cmd, r.k)
}

func urlText(url string) string {
	if url == "" {
		return ""
	}
	return " at " + url
}

// prepare collects the answers, pulls and verifies the chart, and renders it
// with the values and the settings of the licence. It changes nothing.
func (r *setupRun) prepare(ctx context.Context) error {
	s, a := r.s, r.a
	p := s.installProfileFor(r.lic.claims)
	a.applyInstallProfile(p)
	if a.platform == "" {
		a.platform = r.cluster.Platform
	}
	if a.profile == "" && p.IsAirgapped() {
		a.profile = string(ConnectivityAirgapped)
	}
	ownValues := len(s.values) > 0
	if r.state != nil {
		if r.state.OwnValues && !ownValues {
			return fmt.Errorf("%w: the setup that started earlier used your values files: pass the same -f files again", ErrInvalidOption)
		}
		r.state.restoreAnswers(a)
		if s.version == "" && r.state.ChartVersion != "" {
			s.version = r.state.ChartVersion
		}
	}
	if r.saved != nil {
		r.saved.state().restoreAnswers(a)
		r.saved = nil
	}

	_, err := r.k.kubectl(ctx, "get", "crd", "certificates.cert-manager.io", "-o", "name")
	a.certManager, a.certManagerChecked = err == nil, true
	if unusedInfraValues(s.values) {
		r.say("\nNOTE: this folder has %s, the output of the Nullify Terraform module, and this run does not use it. "+
			"To use its database and buckets, stop and run the same command with -f %s.", infraValuesFile, infraValuesFile)
	}

	chart, cleanup, err := s.newInstallChart(r.cmd, r.lic.parsedLicense)
	if err != nil {
		return fmt.Errorf("get the signed chart: %w", err)
	}
	r.cleanup = append(r.cleanup, cleanup)
	if a.catalog, err = s.loadCatalog(ctx, chart); err != nil {
		return err
	}
	r.k.opts.Catalog = a.catalog

	valuesFiles, err := r.answerValues(ctx, s.values)
	if err != nil {
		if r.state == nil && r.p != nil {
			r.keepAnswers()
		}
		return err
	}
	if r.state == nil {
		r.keepAnswers()
	}

	options := s.releaseOptions(releaseOptions{}, chart)
	options.values, options.license, options.timeout = valuesFiles, r.lic, s.timeoutValue()
	removeLicenseValues, err := prepareInstallLicense(r.k, &options)
	if err != nil {
		return err
	}
	r.cleanup = append(r.cleanup, removeLicenseValues)

	if r.values, err = plannedRelease(ctx, r.k, options, r.releaseExists); err != nil {
		return r.refusedValues(ctx, options, err)
	}
	r.options = options
	for _, overlay := range []func(context.Context) (string, error){r.managedPull, r.bundlePlatform, r.olderChartScopes, r.nodePoolsFile, r.limitJobs} {
		file, err := overlay(ctx)
		if err != nil {
			return err
		}
		if file == "" {
			continue
		}
		options.values = append(options.values, file)
		if r.values, err = plannedRelease(ctx, r.k, options, r.releaseExists); err != nil {
			return r.refusedValues(ctx, options, err)
		}
	}
	r.options = options
	if r.merged, err = readValuesFiles(options.values); err != nil {
		return err
	}
	if r.bootstrap, err = newPostgresBootstrap(r.masterUser, r.masterPassword, r.values); err != nil {
		return err
	}
	if r.bootstrap == nil && r.awsMaster != nil {
		if err := refuseOwnerAsMaster(r.awsMaster.user, r.values); err != nil {
			return err
		}
		r.bootstrap = r.awsMaster
	}
	if r.bootstrap != nil {
		withJob := options
		withJob.set = append(slices.Clone(options.set), postgresBootstrapValue+"="+postgresBootstrapSecret(r.k.release))
		if _, err := plannedRelease(ctx, r.k, withJob, r.releaseExists); err != nil {
			return fmt.Errorf("the chart refuses the PostgreSQL bootstrap (--postgres-master-password): %w", err)
		}
	}
	r.result.ChartVersion = r.values.chartVersion
	r.result.Endpoints = endpoints(r.values, a)
	r.result.URL = r.values.appURL()
	return nil
}

// readAWSMaster reads the master user that the values files name, unless a
// flag answers the question. A secret that this AWS identity cannot read stops
// nothing here: the PostgreSQL row of the checks then asks for the flag.
func (r *setupRun) readAWSMaster(ctx context.Context, merged map[string]any) error {
	values, err := decodeValues(merged)
	if err != nil {
		return err
	}
	arn := values.PostgreSQL.External.Bootstrap.MasterPasswordSecretARN
	if arn == "" || !values.UsesExternalPostgres() || values.PostgreSQL.External.Provision ||
		r.masterPassword != "" || r.databasesExist {
		return nil
	}

	master, err := masterFromAWS(ctx, values)
	if errors.Is(err, ErrInvalidOption) {
		return err
	}
	if err != nil {
		_, _ = fmt.Fprintf(r.cmd.ErrOrStderr(), "NOTE: cannot read the PostgreSQL master password from %s: %v. Sign in to AWS with an identity that has secretsmanager:GetSecretValue on it (and kms:Decrypt on its key), or pass --postgres-master-password.\n", arn, err)
		return nil
	}
	r.awsMaster, r.a.postgresMaster = master, true
	return nil
}

// refusedValues explains a render of the chart that failed.
func (r *setupRun) refusedValues(ctx context.Context, options releaseOptions, err error) error {
	if errors.Is(err, ErrHelmPending) || strings.Contains(err.Error(), helmBusy) {
		return busyReleaseError(ctx, r.k, options.timeout, r.s.now())
	}
	return fmt.Errorf("the chart refuses the values: %w. Change the answer that the message names (a flag of nullify selfhosted setup, or the key in your -f values files) and run setup again; nothing changed", err)
}

// managedPull writes the values file that turns on the pull credentials of
// the Nullify registry, and returns its path. It returns "" when the release
// needs none (managedPullValues).
func (r *setupRun) managedPull(context.Context) (string, error) {
	files, err := readValuesFiles(r.s.values)
	if err != nil {
		return "", err
	}
	values, err := r.s.managedPullValues(r.lic.claims, r.values, files)
	if err != nil || values == nil {
		return "", err
	}
	path, err := r.extraValues("pull-credentials.yaml", values)
	if err != nil {
		return "", err
	}
	r.say("%s", managedPullNote)
	return path, nil
}

// bundlePlatform writes the values file that selects the images of the
// architecture of the imported offline bundle, and returns its path. It
// returns "" when the release needs none.
func (r *setupRun) bundlePlatform(ctx context.Context) (string, error) {
	if r.s.chart != "" {
		return "", nil
	}
	m, cache, err := r.s.cachedRelease(r.values.chartVersion)
	if err != nil {
		return "", fmt.Errorf("read release.json of chart %s: %w", r.values.chartVersion, err)
	}
	dir, err := cache.Dir(m.Version)
	if err != nil {
		return "", err
	}
	platform, note, err := bundlePlatform(ctx, r.k, m, dir, r.values)
	if err != nil || platform == "" {
		return "", err
	}
	if !chartSupportsImagePlatform(ctx, r.options.chart) {
		return "", nil
	}
	r.say("%s", note)
	if platform == r.values.Advanced.Images.Platform {
		return "", nil
	}
	return r.extraValues("platform.yaml", map[string]any{"advanced": map[string]any{"images": map[string]any{"platform": platform}}})
}

// olderChartScopes writes the values file with the scopes of the sign-in for
// a chart whose default asks for groups from an issuer that does not know
// this scope, and returns its path. It returns "" for a newer chart, which
// has no default scopes because the release finds them itself, and for a
// values file that sets the scopes.
func (r *setupRun) olderChartScopes(context.Context) (string, error) {
	if r.oidcScopes == nil || !slices.Contains(r.values.Identity.Scopes, "groups") || slices.Contains(r.oidcScopes, "groups") {
		return "", nil
	}
	files, err := readValuesFiles(r.s.values)
	if err != nil {
		return "", err
	}
	if _, given := valuesAt(files, "identity.scopes"); given {
		return "", nil
	}
	return r.extraValues("scopes.yaml", map[string]any{"identity": map[string]any{"scopes": r.oidcScopes}})
}

// extraValues writes values to a private file that setup removes at its end,
// and returns its path.
func (r *setupRun) extraValues(file string, values map[string]any) (string, error) {
	path, remove, err := writeExtraValues(file, values)
	if err != nil {
		return "", err
	}
	r.cleanup = append(r.cleanup, remove)
	return path, nil
}

// detectSandboxNetwork reads the network plugins for a new install. An
// upgrade keeps its answers: the chart only warns about its sandbox network.
func (r *setupRun) detectSandboxNetwork(ctx context.Context) {
	if !r.releaseExists {
		r.a.detectSandboxNetwork(ctx, r.k, r.cmd.ErrOrStderr())
	}
}

// answerValues collects the answers and returns the values files of the
// release. Without -f files it is the values file of the answers. With
// them, the files answer the questions that they set, setup asks only the
// rest, and the files come after the values of the answers, so that a file
// wins. An answer flag that a file also sets wins over the file: its value
// is in a last file. Setup makes only the Secrets that the merged values
// name.
func (r *setupRun) answerValues(ctx context.Context, files []string) ([]string, error) {
	a := r.a
	a.githubHookDone = false
	a.azureHookDone = false
	a.githubAppHook = func() error { return r.githubAppAnswers(ctx) }
	a.azureCollectionHook = func() error { return a.readAzureCollection(ctx, r.cmd.ErrOrStderr()) }
	createSecrets := r.state == nil || !r.state.done(setupStepSecrets)
	hint := "Answer on a terminal, or pass the flags (nullify selfhosted setup --help lists them), or give your values files with -f"
	var overrides map[string]any
	planned := &chartValues{}
	if len(files) > 0 {
		hint = "Answer on a terminal, or pass the flags (nullify selfhosted setup --help lists them), or set them in your -f values files"
		merged, err := readValuesFiles(files)
		if err != nil {
			return nil, err
		}
		a.prefillFromValues(withGatewayNamespaces(merged, r.k.namespace))
		a.detectKubeAPI(ctx, r.k, r.cmd.ErrOrStderr())
		r.detectSandboxNetwork(ctx)
		kubeAPI := a.completeKubeAPI(ctx, r.k, r.cmd.ErrOrStderr())
		if err := r.readAWSMaster(ctx, merged); err != nil {
			return nil, err
		}
		if err := a.collect(r.p); err != nil {
			return nil, fmt.Errorf("%w. %s", err, hint)
		}
		wizard := a.values()
		overrides = a.flagOverrides(r.cmd.Flags(), merged, wizard)
		if kubeAPI != nil && !r.cmd.Flags().Changed("kube-api-cidrs") {
			setPath(overrides, "advanced.networkPolicy.kubeAPICIDRs", kubeAPI)
		}
		final := map[string]any{}
		for _, layer := range []map[string]any{wizard, merged, overrides} {
			mergeValues(final, deepCopyValues(layer))
		}
		a.referenced = referencedNames(final)
		if planned, err = decodeValues(final); err != nil {
			return nil, err
		}
	} else {
		a.detectKubeAPI(ctx, r.k, r.cmd.ErrOrStderr())
		r.detectSandboxNetwork(ctx)
	}
	a.createSecrets = createSecrets
	if createSecrets {
		if err := a.findSecrets(ctx, r.k); err != nil {
			return nil, err
		}
	}
	if err := a.collect(r.p); err != nil {
		return nil, fmt.Errorf("%w. %s", err, hint)
	}
	if r.state != nil {
		if err := r.updateSecrets(ctx); err != nil {
			return nil, err
		}
	}
	if !createSecrets {
		if err := r.repeatSecrets(ctx); err != nil {
			return nil, err
		}
		if err := a.collect(r.p); err != nil {
			return nil, fmt.Errorf("%w. %s", err, hint)
		}
	}
	if a.identityMode == "oidc" && a.oidcIssuer != "" {
		if document, err := (&setupCheck{a: a, values: planned}).discoverIssuer(ctx); err == nil {
			r.oidcScopes = supportedScopes(document)
		}
	}

	if a.usesInternalPostgres() {
		size, err := r.k.postgresStorage(ctx)
		if err != nil && r.releaseExists {
			return nil, err
		}
		a.postgresStorage = size
		if err != nil {
			a.postgresStorage = newPostgresStorage
		}
	}

	dir, err := os.MkdirTemp("", "nullify-setup-")
	if err != nil {
		return nil, fmt.Errorf("create the values file: %w", err)
	}
	r.cleanup = append(r.cleanup, func() { _ = os.RemoveAll(dir) })
	written := *a
	written.output, written.force = filepath.Join(dir, "values.yaml"), true
	if err := written.writeValues(); err != nil {
		return nil, err
	}
	valuesFiles := append([]string{written.output}, files...)
	if len(overrides) > 0 {
		path := filepath.Join(dir, "flags.yaml")
		data, err := yaml.Marshal(overrides)
		if err != nil {
			return nil, fmt.Errorf("encode the flag values: %w", err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			return nil, fmt.Errorf("write %s: %w", path, err)
		}
		valuesFiles = append(valuesFiles, path)
	}
	return valuesFiles, nil
}

// repeatSecrets makes setup run the step secrets again when the cluster lacks a
// Secret or a ConfigMap of the answers: an answer can have changed since the
// earlier run that finished the step. The ones that the cluster has stay.
func (r *setupRun) repeatSecrets(ctx context.Context) error {
	kept := map[string]bool{}
	missing := false
	for _, spec := range r.a.secrets() {
		found, err := spec.exists(ctx, r.k)
		if err != nil {
			return err
		}
		kept[spec.name], missing = found, missing || !found
	}
	if missing {
		r.a.kept, r.a.createSecrets = kept, true
		delete(r.state.Steps, setupStepSecrets)
	}
	return nil
}

// secretUpdate is a Secret of the answers that the cluster has with other
// values than the secret flags of this run.
type secretUpdate struct {
	write secretWrite
	// flags names the flag of each key of write.
	flags map[string]string
	// made is true for a Secret that the CLI made for this release.
	made bool
	// unread is true when the Deployments did not restart after an earlier
	// write.
	unread bool
}

// changedSecrets compares the secret flags of this run with the Secrets of
// the answers that the cluster has.
func (r *setupRun) changedSecrets(ctx context.Context) ([]secretUpdate, error) {
	var updates []secretUpdate
	for _, spec := range r.a.secrets() {
		given := spec
		given.keys = slices.DeleteFunc(slices.Clone(spec.keys), func(key secretItem) bool {
			return key.generate || key.flag == "" || *r.a.secretInput(key.flag) == ""
		})
		if spec.configMap || len(given.keys) == 0 {
			continue
		}
		secret, stored, found, err := readSecret(ctx, r.k, spec.name)
		if err != nil {
			return nil, err
		}
		if !found {
			continue
		}
		data, err := r.a.secretData(given)
		if err != nil {
			return nil, err
		}

		update := secretUpdate{write: secretWrite{name: spec.name, data: map[string][]byte{}}, flags: map[string]string{},
			made: holds(secret.Metadata.Labels, secretLabels(r.k.release)), unread: secret.Metadata.Annotations[unreadKeysAnnotation] != ""}
		for _, key := range given.keys {
			if value := []byte(data[key.key]); !bytes.Equal(stored[key.key], value) {
				update.write.data[key.key], update.flags[key.key] = value, key.flag
			}
		}
		if len(update.write.data) > 0 || update.unread {
			updates = append(updates, update)
		}
	}
	return updates, nil
}

// updateSecrets plans the new values that the secret flags of this run give
// the Secrets of an earlier run. It refuses a Secret that setup did not make.
func (r *setupRun) updateSecrets(ctx context.Context) error {
	updates, err := r.changedSecrets(ctx)
	if err != nil {
		return err
	}
	for _, update := range updates {
		if len(update.write.data) > 0 && !update.made {
			return fmt.Errorf("%w: setup did not make Secret %s, and its keys %s differ from the flags of this run. Nothing changed. Change the keys there, or delete the Secret so that setup makes it: %s",
				ErrInvalidOption, update.write.name, strings.Join(sortedKeys(update.write.data), ", "), r.k.kubectlHint("delete secret "+update.write.name))
		}
	}
	r.secretUpdates = updates
	return nil
}

// writeSecrets makes the Secrets of the answers that the cluster lacks, and
// gives those of an earlier run their new values. The Deployments of a
// release that exists read them after a restart, which the step install does.
func (r *setupRun) writeSecrets(ctx context.Context) error {
	if r.a.createSecrets {
		if err := createSecrets(ctx, r.k, r.a); err != nil {
			return err
		}
	}
	marks := map[string]string{}
	if r.releaseExists {
		marks[unreadKeysAnnotation] = "true"
	}
	for _, update := range r.secretUpdates {
		if len(update.write.data) == 0 {
			continue
		}
		if err := update.write.write(ctx, r.k, true, marks); err != nil {
			return err
		}
		r.say("  Secret %s: new value of %s", update.write.name, strings.Join(sortedKeys(update.write.data), ", "))
	}
	return nil
}

// deepCopyValues copies values, so that a merge into another map does not
// change them.
func deepCopyValues(values map[string]any) map[string]any {
	out := make(map[string]any, len(values))
	for key, value := range values {
		out[key] = deepCopyValue(value)
	}
	return out
}

func deepCopyValue(value any) any {
	switch v := value.(type) {
	case map[string]any:
		return deepCopyValues(v)
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = deepCopyValue(item)
		}
		return out
	}
	return value
}

// check runs the doctor preflight and the setup checks. A check that fails
// stops setup before it changes anything. A missing Secret that setup makes
// is a planned action (PLAN), not a warning.
func (r *setupRun) check(ctx context.Context) error {
	r.say("\nChecks:")
	rep := &report{out: r.out(), table: true, progress: progressTo(r.out(), r.cmd.ErrOrStderr())}
	pending := map[string]bool{}
	if r.a.createSecrets {
		for _, spec := range r.a.secrets() {
			pending[spec.name] = true
		}
	}
	pending[r.lic.secret] = true
	if r.values.Advanced.Images.PullCredentials.Enabled {
		pending[firstNonEmpty(r.values.Advanced.Images.PullCredentials.SecretName, name(r.k.release, "registry"))] = true
	}
	all := &report{out: io.Discard, table: true, progress: rep.progress}
	preflight(ctx, r.k, r.values, all)
	if r.releaseExists {
		checkVolumeTemplates(ctx, r.k, r.values, all)
	}
	progress := rep.progress
	rep.progress = nil
	for _, result := range all.results {
		if result.check == checkPentests {
			continue
		}
		switch {
		case plannedResult(result, pending):
			result.status, result.detail, result.fix = statusPlanned, result.detail+" (setup makes it)", ""
		case result.status == statusFail && namesPending(result, pending):
			result.status, result.detail = statusWarn, result.detail+" (setup makes it)"
		}
		rep.add(result)
	}
	if r.nodePoolsErr != nil {
		rep.add(nodePoolsResult(r.nodePoolsErr))
	}
	rep.progress = progress
	c := &setupCheck{k: r.k, s: r.s, a: r.a, values: r.values, lic: r.lic, cluster: r.cluster, net: r.s.network(), now: r.s.now(), installed: false, bootstrap: r.bootstrap != nil || r.databasesExist}
	c.run(ctx, rep)
	if len(c.egressTargets()) > 0 {
		rep.skip("cluster egress", "a probe Pod in namespace "+r.k.namespace+" tests the egress of the cluster in step preflight of setup --apply, "+
			"after setup makes the namespace and the pull Secret and before the install; a preview writes nothing")
	}
	if r.values.UsesExternalPostgres() && r.bootstrap == nil {
		rep.notChecked(plannedCheck, "its Pod needs the namespace and the Secrets that setup makes", "setup --apply runs the check after it makes them and before the install")
	}
	rep.flush()
	if err := rep.result(); err != nil {
		return fmt.Errorf("%w. Setup stopped before it changed anything: fix each FAIL row (its fix line says how), then run the same command again", err)
	}
	return nil
}

// plannedResult reports a failed or warning check about a Secret or
// ConfigMap that does not exist and that setup makes before the install (a
// Secret of the answers or of the licence), or about a Secret or key that
// secrets init makes.
func plannedResult(result checkResult, pending map[string]bool) bool {
	if result.status != statusFail && result.status != statusWarn {
		return false
	}
	return result.remedy == remedySecretsInit || (namesPending(result, pending) && strings.Contains(result.detail, "does not exist"))
}

// namesPending reports a check result about a Secret or ConfigMap that setup
// makes before the install.
func namesPending(result checkResult, pending map[string]bool) bool {
	for name := range pending {
		if name != "" && (strings.Contains(result.detail, name) || strings.Contains(result.check, name)) {
			return true
		}
	}
	return false
}

// repositoriesText says when the release starts to clone repositories. A chart
// with advanced.identity.session.uncheckedTTL is of a release that waits for
// the onboarding.
func repositoriesText(values *chartValues) string {
	const limit = "To limit them, give the App access to fewer repositories on GitHub first."
	if values.Advanced.Identity.Session.UncheckedTTL != "" {
		return "the release clones no repository before an administrator submits the onboarding. It can use each repository that the GitHub App can read. " + limit
	}
	return "as soon as the release runs, and before anybody signs in, it clones the repositories that the GitHub App can read. " + limit
}

// endpoints lists the addresses of the release and who can reach them.
// Every address stays in your network, except the webhook ingress
// (exposure.webhooks.host) when source control on the internet sends
// webhooks direct. A chart without exposure values has one ingress: it is
// public in that case.
func endpoints(values *chartValues, a *answers) []SetupEndpoint {
	var list []SetupEndpoint
	webhookHost := values.Exposure.Webhooks.Host
	if public, ok := values.Exposure.Webhooks.Public.(bool); ok && !public {
		webhookHost = ""
	}
	if values.Webhooks == "relay" {
		webhookHost = ""
	}
	for _, role := range sortedKeys(values.facts.PublicURL) {
		url := values.facts.PublicURL[role]
		if url == "" {
			continue
		}
		e := SetupEndpoint{Name: role, URL: url, Exposure: exposurePrivate, Detail: "your network only"}
		switch {
		case values.Exposure.AllowPublicApp:
			e.Exposure, e.Detail = exposurePublic, "exposure.allowPublicApp is true: the internet can reach it"
		case webhookHost == "" && exposedRole(role, a):
			e.Exposure, e.Detail = exposurePublic, "for the webhooks of the source control service on the internet"
		}
		list = append(list, e)
	}
	if webhookHost != "" {
		list = append(list, SetupEndpoint{Name: "webhooks", URL: "https://" + webhookHost, Exposure: exposurePublic,
			Detail: "only the webhook paths, for the source control service on the internet; every other path is 404"})
	}
	return list
}

// summary prints what setup --apply creates and who can reach each address.
func (r *setupRun) summary() error {
	k, values := r.k, r.values
	creates := []string{"namespace " + k.namespace}
	if r.a.githubCreatePlanned() {
		creates = append(creates, "the private GitHub App, in your browser on GitHub, and its keys in Secret "+githubAppSecret)
	}
	if r.a.createSecrets {
		for _, spec := range r.a.secrets() {
			creates = append(creates, "Secret "+spec.name)
		}
	}
	for _, update := range r.secretUpdates {
		if len(update.write.data) > 0 {
			creates = append(creates, "Secret "+update.write.name+": new value of "+strings.Join(sortedKeys(update.write.data), ", "))
		}
	}
	if r.lic.write {
		creates = append(creates, "Secret "+r.lic.secret+" (licence)")
	}
	creates = append(creates, "Secret "+setupSecretName(k.release)+" (setup answers and values)")
	if r.s.installProfileFor(r.lic.claims).CanCallDistribution() && values.Advanced.Images.PullCredentials.Enabled {
		creates = append(creates, "image pull Secret "+firstNonEmpty(values.Advanced.Images.PullCredentials.SecretName, name(k.release, "registry")))
	}
	if r.bootstrap != nil {
		creates = append(creates, fmt.Sprintf("Secret %s with the PostgreSQL master user %s, for the bootstrap Job of the install only (setup deletes it after the install)", postgresBootstrapSecret(k.release), r.bootstrap.user))
	}
	creates = append(creates, "the install keys (secrets init)", fmt.Sprintf("Helm release %s, chart %s", k.release, firstNonEmpty(values.chartVersion, "unknown")))
	objects, err := clusterObjects(values.manifest + "\n---\n" + values.hooks)
	if err != nil {
		return err
	}
	for _, line := range clusterObjectsText(objects) {
		creates = append(creates, "outside the namespace: "+line)
	}
	r.result.Creates = creates
	if r.a.createSecrets && !r.databasesExist {
		r.result.Before = databaseSteps(k, r.a, values)
	}
	stores := objectStoreSteps(r.a, values)

	r.say("\nSetup will create in context %s:", k.context)
	for _, item := range creates {
		r.say("  - %s", item)
	}
	if len(r.result.Before) > 0 {
		r.say("\nBefore setup --apply, make the roles and the databases, which nothing in this install makes:")
		for _, line := range r.result.Before {
			r.say("  %s", line)
		}
	}
	if len(stores) > 0 {
		r.say("\nBefore setup --apply, prepare the object store:")
		for _, line := range stores {
			r.say("  - %s", line)
		}
		r.result.Before = append(r.result.Before, stores...)
	}
	r.say("\nAddresses:")
	public := false
	for _, e := range r.result.Endpoints {
		r.say("  %-8s %-40s %s: %s", e.Name, e.URL, e.Exposure, e.Detail)
		public = public || e.Exposure == exposurePublic
	}
	if !public {
		r.say("  Nothing is public: the install is reachable only from your network.")
	}
	if values.Ingress.Mode == "gateway" && public {
		r.say("  The webhook host accepts every source address, and the webhook secret proves each delivery. To also limit the addresses, do it on your Gateway or its load balancer: the chart cannot do it there.")
	}
	r.result.ConnectionSettings = connectionSettings(values)
	if len(r.result.ConnectionSettings) > 0 {
		r.say("\nRegister these addresses at your source control system and identity provider:")
		for _, line := range r.result.ConnectionSettings {
			r.say("  - %s", line)
		}
	}
	if r.a.githubApp() {
		r.say("\nRepositories: %s", repositoriesText(values))
	}
	r.sayOutbound()
	r.say("\nData: PostgreSQL %s, object store %s, AI %s.", dataPlace(values.UsesExternalPostgres(), values.PostgreSQL.External.Host),
		dataPlace(values.ObjectStore.Mode == "external", hostOf(values.facts.Blob.Endpoint)), aiText(values))
	if r.a.managedCloud() && (!values.UsesExternalPostgres() || values.ObjectStore.Mode != "external") {
		r.say("  For a trial only: data in the cluster is lost with its volumes, and a later move to your cloud database or buckets is a manual copy.")
	}
	if jobs := values.Advanced.Jobs.MaxConcurrent; jobs > 0 {
		r.say("Jobs: at most %d at the same time in each of the three pools: tasks, functions, and calls of a running Job (advanced.jobs.maxConcurrent)%s.", jobs, r.jobLimitReason)
	}
	if !values.Advanced.Backup.Enabled {
		r.say("Backup: the release makes no database backups (advanced.backup.enabled is false). %s", backupAdvice(values.PostgresMode()))
	}
	if r.a != nil {
		if features, _ := r.a.featureValues(); r.a.autofixAutoDisabled(features) {
			r.say("%s", autofixAutoDisableNotice)
		}
	}
	return nil
}

// sayOutbound prints the addresses that a firewall must allow.
func (r *setupRun) sayOutbound() {
	c := &setupCheck{k: r.k, s: r.s, a: r.a, values: r.values, lic: r.lic}
	downloads := r.s.downloadHost(r.cmd.Context(), r.lic.parsedLicense, r.values.chartVersion)
	r.result.Outbound = c.outboundAddresses(downloads)
	if len(r.result.Outbound) == 0 {
		return
	}
	r.say("\nOutbound addresses to allow, if a firewall or a proxy limits outbound traffic:")
	for _, o := range r.result.Outbound {
		r.say("  %s:%s  from %s: %s", o.Host, o.Port, o.From, o.Use)
	}
	r.say("  Scans and the vulnerability data import call more hosts: %s", outboundDocs)
	if r.a.saasWebhooks() && r.a.githubApp() {
		r.say("  Inbound: GitHub.com sends the webhooks from the addresses in the hooks list of https://api.github.com/meta")
	}
}

// backupAdvice says how to back up the databases of a release that makes no
// backups itself.
func backupAdvice(postgresMode PostgresMode) string {
	if postgresMode != PostgresModeExternal {
		return "PostgreSQL runs in the cluster, so nothing else backs it up: run nullify selfhosted backup on a schedule, or turn on advanced.backup."
	}
	return "Use the snapshots of your database service."
}

func dataPlace(external bool, host string) string {
	switch {
	case !external:
		return "runs in the cluster"
	case host == "":
		return "is yours (managed)"
	}
	return "is yours (managed), at " + host
}

func aiText(values *chartValues) string {
	if !values.AI.Enabled {
		return "is off"
	}
	types := values.aiProviderTypes()
	if len(types) == 0 {
		return "uses the Nullify AI gateway"
	}
	return "uses " + strings.Join(types, ", ")
}

// everyRunSteps run again in every setup --apply: the licence of --license
// replaces the one of an earlier run, a registry login lasts one hour, and
// verify checks the release as it is.
var everyRunSteps = []string{setupStepLicense, setupStepPullSecret, setupStepVerify}

// redoChanged makes the steps run again whose result depends on the values,
// the chart or the Secrets, when they differ from those of the earlier run.
func (r *setupRun) redoChanged() error {
	changed, err := r.state.changedValues(r.merged)
	if err != nil {
		return err
	}
	if r.state.ChartVersion != "" && r.state.ChartVersion != r.values.chartVersion {
		changed = append(changed, "the chart version")
	}
	if len(changed) > 0 && r.state.redo(setupStepState, setupStepNamespace, setupStepSecretsInit, setupStepPreflight, setupStepInstall) {
		r.say("Changed since the last run: %s", strings.Join(changed, ", "))
	}
	if len(r.secretUpdates) > 0 {
		r.state.redo(setupStepSecrets, setupStepPreflight, setupStepInstall)
	}
	return nil
}

// steps runs the steps of setup --apply that did not finish in an earlier
// run, and records each step in the setup state.
func (r *setupRun) steps(ctx context.Context) (err error) {
	ctx, stop := interruptible(ctx)
	defer stop()
	defer func() {
		var step *interruptedRun
		if !errors.As(err, &step) {
			err = stoppedRun(ctx, err, "Run the same command again: setup continues from the first step that did not finish", "")
		}
	}()

	k := r.k
	if r.state == nil {
		r.state = &setupState{}
	}
	state := r.state
	if err := r.redoChanged(); err != nil {
		return err
	}
	state.ClusterID, state.Context, state.Platform, state.Cloud = r.cluster.ClusterID, k.context, r.a.platform, r.cluster.Cloud
	state.LicenseID, state.Connectivity, state.Region = r.lic.claims.ID, r.result.Connectivity, r.result.Region
	state.ChartVersion, state.OwnValues = r.values.chartVersion, len(r.s.values) > 0
	state.saveAnswers(r.a)
	if err := checkReleaseFree(ctx, k, time.Now()); err != nil {
		return err
	}

	steps := []struct {
		name string
		run  func(context.Context) error
	}{
		{setupStepState, r.saveState},
		{setupStepNamespace, func(ctx context.Context) error {
			if err := ensureNamespace(ctx, k); err != nil {
				return err
			}
			return labelReleaseNamespace(ctx, k, r.values)
		}},
		{setupStepSecrets, r.writeSecrets},
		{setupStepLicense, func(ctx context.Context) error { return writeInstallLicense(ctx, k, r.values, r.lic) }},
		{setupStepPullSecret, r.pullSecret},
		{setupStepSecretsInit, func(ctx context.Context) error {
			return initSecretsChecked(ctx, k, r.values, keyGuard{newKeys: r.checkDatabases})
		}},
		{setupStepPreflight, r.preflight},
		{setupStepInstall, r.install},
		{setupStepVerify, r.verify},
	}
	for i, step := range steps {
		if state.done(step.name) && !slices.Contains(everyRunSteps, step.name) {
			r.say("[%d/%d] %s: done in an earlier run", i+1, len(steps), step.name)
			continue
		}
		r.say("[%d/%d] %s", i+1, len(steps), step.name)
		if err := step.run(ctx); err != nil {
			state.record(step.name, stepFailed, err.Error())
			r.result.Steps = state.Steps
			saveErr := state.saveRetry(ctx, k)
			if saveErr != nil {
				saveErr = fmt.Errorf("%w. The state of this run is not saved: a re-run starts again from the first step that an earlier run did not finish, and each step is safe to repeat", saveErr)
			}
			return errors.Join(stepError(ctx, step.name, err), saveErr)
		}
		state.record(step.name, stepDone, "")
		r.result.Steps = state.Steps
		if err := state.saveRetry(ctx, k); err != nil {
			return fmt.Errorf("%w. Step %s finished, but its state is not saved: run the same command again; it repeats step %s, which is safe", err, step.name, step.name)
		}
	}
	return r.finish(ctx)
}

// stepError explains a setup step that stopped. A step that stopped on a
// signal (Ctrl-C) or a deadline has no cause to fix.
func stepError(ctx context.Context, step string, err error) error {
	if cause := context.Cause(ctx); cause != nil || errors.Is(err, ErrInterrupted) {
		return &interruptedRun{err: fmt.Errorf("%w: step %s was interrupted (%w). Run the same command again: setup continues from step %s", ErrSetupIncomplete, step, cmp.Or(cause, err), step)}
	}
	return fmt.Errorf("%w: step %s: %w. Fix the cause, then run the same command again: setup continues from step %s", ErrSetupIncomplete, step, err, step)
}

// saveState writes the setup state before the first change, with the
// values of the release and the backup certificate, so that a setup that
// stops can continue and later commands need no local file.
func (r *setupRun) saveState(ctx context.Context) error {
	raw, err := yaml.Marshal(r.merged)
	if err != nil {
		return fmt.Errorf("encode the values: %w", err)
	}
	r.state.values = raw
	if len(r.state.recipient) == 0 {
		if err := r.saveRecipient(); err != nil {
			return err
		}
	}
	if err := ensureNamespace(ctx, r.k); err != nil {
		return err
	}
	return r.state.save(ctx, r.k)
}

// saveRecipient puts the certificate that backups encrypt the key Secrets to in
// the setup state: the one of --backup-recipient, else the one of a key pair
// that setup keeps on this machine.
func (r *setupRun) saveRecipient() error {
	if len(r.recipient) > 0 {
		r.state.recipient = r.recipient
		return nil
	}

	dir, err := installDir(r.k, r.cluster.ClusterID)
	if err != nil {
		return err
	}
	host, err := os.Hostname()
	if err != nil {
		return fmt.Errorf("read the name of this machine: %w", err)
	}
	cert, keyPath := savedBackupRecipient(dir)
	if cert != nil {
		r.say("  uses the backup key %s of an earlier setup: copy it to safe storage now, if you did not; a restore of a backup needs it", keyPath)
	} else {
		if cert, keyPath, err = newBackupRecipient(dir, r.k.release, time.Now()); err != nil {
			return err
		}
		r.say("  wrote the backup key %s: copy it to safe storage now; a restore of a backup needs it", keyPath)
	}
	if r.p == nil {
		_, _ = fmt.Fprintf(r.cmd.ErrOrStderr(), "NOTE: the only private backup key of release %s is %s on %s. Copy it to safe storage before this machine goes away; a restore of a backup needs it. "+
			"With --backup-recipient <cert.pem>, the first setup makes no key.\n", r.k.release, keyPath, host)
	}
	r.state.recipient, r.state.BackupKeyPath, r.state.BackupKeyHost = cert, keyPath, host
	return nil
}

func (r *setupRun) pullSecret(ctx context.Context) error {
	if !r.s.installProfileFor(r.lic.claims).CanCallDistribution() || !r.values.Advanced.Images.PullCredentials.Enabled {
		return nil
	}
	return r.s.refreshPullSecrets(ctx, r.k, r.values)
}

func (r *setupRun) preflight(ctx context.Context) error {
	rep := &report{out: r.out(), table: true}
	preflight(ctx, r.k, r.values, rep)
	c := &setupCheck{k: r.k, s: r.s, a: r.a, values: r.values, lic: r.lic, cluster: r.cluster, net: r.s.network(), now: r.s.now(), installed: false, bootstrap: r.bootstrap != nil || r.databasesExist}
	c.probeClusterEgress(ctx, rep)
	if r.bootstrap != nil {
		rep.notChecked(databaseCheck, "the bootstrap Job of the install creates the databases and the extensions with --postgres-master-password, and no check can run before it", "nullify selfhosted health checks the database after the install")
		limitPodChecks(ctx, rep, func(ctx context.Context) { checkCloudIdentities(ctx, r.k, r.values, rep) })
	} else {
		checkPlannedPods(ctx, r.k, r.values, r.releaseExists, rep)
	}
	c.probePlannedIssuer(ctx, rep)
	addReleaseImages(ctx, r.k, r.values, rep)
	if err := interruption(ctx); err != nil {
		return err
	}
	rep.flush()
	if err := rep.result(); err != nil {
		return fmt.Errorf("preflight: %w (each FAIL row has its fix)", err)
	}
	return nil
}

// checkDatabases refuses new install keys for databases that hold the data
// of another installation.
func (r *setupRun) checkDatabases(ctx context.Context) error {
	o := r.options
	return checkInstallDatabases(ctx, r.k, r.values, o.installArgs(r.k.release), r.bootstrap, r.replaceInstallation)
}

// install installs the release and shows the rollout while helm waits.
func (r *setupRun) install(ctx context.Context) error {
	k, o := r.k, r.options
	if err := checkHelmNotPending(ctx, k); err != nil {
		return err
	}
	if !r.releaseExists {
		if err := checkInstallStorage(ctx, k, r.values); err != nil {
			return err
		}
	}
	if r.releaseExists && r.values.UsesExternalPostgres() {
		if err := checkNoMigrationRunning(ctx, k); err != nil {
			return err
		}
	}
	args := o.installArgs(k.release)
	if r.bootstrap != nil {
		bootstrapArgs, err := r.bootstrap.create(ctx, k)
		if err != nil {
			return err
		}
		defer func() {
			if err := r.bootstrap.remove(context.WithoutCancel(ctx), k); err != nil {
				r.say("  %v", err)
				return
			}
			r.say("  deleted Secret %s: the release keeps no access as the PostgreSQL master user", postgresBootstrapSecret(k.release))
		}()
		args = append(args, bootstrapArgs...)
		r.say("  the bootstrap Job makes the databases, roles, IAM grants and extensions as PostgreSQL user %s before the migrations", r.bootstrap.user)
	}
	r.say("  installing release %s (chart %s); the CLI waits up to %s for every workload, and for vuln-database only until the first vulnerability data import starts", k.release, firstNonEmpty(r.values.chartVersion, o.chart.ref), o.timeout)

	hooks := followHookLogs(ctx, k)
	stopCopies := followPullSecretCopies(ctx, k, r.values)
	err := k.helmWait(ctx, o.timeout, args...)
	copyErr := stopCopies()
	hooks.stop()
	if err != nil {
		hooks.print(ctx)
		return fmt.Errorf("install release %s: %w. nullify selfhosted diagnose shows the Pods with problems", k.release, errors.Join(err, copyErr))
	}
	if copyErr != nil {
		return fmt.Errorf("release %s is installed, but its Jobs cannot pull an image: %w", k.release, copyErr)
	}
	if !r.releaseExists || len(r.secretUpdates) == 0 {
		return nil
	}
	names := make([]string, 0, len(r.secretUpdates))
	for _, update := range r.secretUpdates {
		names = append(names, update.write.name)
	}
	return restartForKeys(ctx, k, r.out(), o.timeout, names)
}

// busyReleaseError explains a release that helm reports as pending. A
// pending revision older than the helm wait has no helm command that can
// still end it: that command stopped (a lost connection to the cluster, a
// killed process).
func busyReleaseError(ctx context.Context, k *kube, timeout string, now time.Time) error {
	p, err := readPendingRevision(ctx, k)
	if err != nil || p == nil || p.Info.LastDeployed.IsZero() {
		return fmt.Errorf("%w: another setup, upgrade or helm command is changing release %s now. Run setup again when it ended. Nothing changed", ErrHelmPending, k.release)
	}
	if now.After(p.ends(timeout)) {
		return p.explain(ctx, k)
	}
	return fmt.Errorf("%w: another setup, upgrade or helm command is changing release %s now. It has normally ended by %s; then run setup again. Nothing changed", ErrHelmPending, k.release, p.ends(timeout).UTC().Format(time.RFC3339))
}

// rolloutInterval is how often the CLI shows the rollout while helm runs.
const rolloutInterval = 15 * time.Second

// watchRollout prints how many workloads of the release are ready, at each
// interval, until ctx ends.
func watchRollout(ctx context.Context, k *kube, out io.Writer, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	last := ""
	shown := map[string]bool{}
	watch := newStartWatch(k, out, blockLimit)
	started, said := time.Now(), time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		now := time.Now()
		if err := watch.look(hookBlocks(ctx, k), now); err != nil {
			_, _ = fmt.Fprintf(out, "  %v. helm waits for this Pod until its limit: fix the cause now, or press Ctrl-C\n", err)
		}
		if now.Sub(said) >= progressInterval {
			said = now
			_, _ = fmt.Fprintf(out, "  helm still runs after %s\n", now.Sub(started).Round(time.Second))
		}
		var list rolloutList
		if err := k.getJSON(ctx, &list, "deployment,statefulset", "--selector", releaseSelector(k.release)); err != nil || len(list.Items) == 0 {
			continue
		}
		waiting := rolloutProblems(list)
		line := fmt.Sprintf("  %d of %d workloads ready", len(list.Items)-len(waiting), len(list.Items))
		if len(waiting) > 0 && len(waiting) <= 3 {
			line += ": waiting for " + strings.Join(waiting, "; ")
		}
		if len(waiting) > 0 {
			note := rolloutNotes(ctx, k, out, shown, time.Now())
			if strings.Contains(strings.Join(waiting, " "), "vuln-database") {
				line += note
			}
		}
		if line != last {
			_, _ = fmt.Fprintln(out, line)
			last = line
		}
	}
}

// verify checks the installed release: status, the smoke test, the licence
// check of the release and doctor, which has the checks of health. DNS names that do not resolve yet
// are warnings with the address to point them at.
func (r *setupRun) verify(ctx context.Context) error {
	k := r.k
	if r.values.Advanced.Maintenance.Mode == maintenanceStopped {
		r.say("  the values stop the workloads (%s: %s), so no check runs", maintenanceModeValue, maintenanceStopped)
		return nil
	}
	if err := status(ctx, k); err != nil {
		return err
	}
	if err := runHelmTest(ctx, k, r.testTimeout); err != nil {
		return fmt.Errorf("%w: helm test: %w (nullify selfhosted health shows what is wrong)", ErrChecksFailed, err)
	}
	if err := verifyInstallLicense(ctx, k, r.lic); err != nil {
		return err
	}
	return r.doctorInstalled(ctx)
}

// doctorInstalled runs the doctor checks of the installed release: those of
// health and the isolation test of the sandboxes included.
func (r *setupRun) doctorInstalled(ctx context.Context) error {
	k := r.k
	values, err := installedRelease(ctx, k)
	if err != nil {
		return err
	}
	rep := &report{out: r.out(), table: true}
	preflight(ctx, k, values, rep)
	checkLicense(ctx, k, values, rep)
	if checkRelease(ctx, k, rep) {
		releaseChecks(ctx, k, values, releaseCheckOptions{pods: true}, rep)
	}
	if err := testInstalledSandboxes(ctx, k, values, rep); err != nil {
		return fmt.Errorf("release %s is installed, but %w", k.release, err)
	}
	c := &setupCheck{k: k, s: r.s, a: r.a, values: values, lic: r.lic, cluster: r.cluster, net: r.s.network(), now: r.s.now(), installed: true}
	addNameWarnings(ctx, c, rep)
	planned := *c
	planned.values = r.values
	planned.probeClusterEgress(ctx, rep)
	planned.probePlannedIssuer(ctx, rep)
	rep.flush()
	if err := rep.result(); err != nil {
		return fmt.Errorf("doctor: %w", err)
	}
	r.values = values
	return nil
}

// addNameWarnings adds the DNS rows of the installed release to rep. A name
// that does not resolve yet is a warning with its fix: the install is done,
// and the next steps say where to point it.
func addNameWarnings(ctx context.Context, c *setupCheck, rep *report) {
	names := &report{out: io.Discard, table: true}
	c.checkNames(ctx, names)
	for _, result := range names.results {
		if result.status == statusFail {
			result.status = statusWarn
		}
		rep.add(result)
	}
}

// finish records the end of setup, saves the install profile and prints the
// URL and the next steps.
func (r *setupRun) finish(ctx context.Context) error {
	state := r.state
	if values, err := userValues(ctx, r.k); err == nil {
		state.values = values
	}
	state.Complete = true
	if err := state.save(ctx, r.k); err != nil {
		return err
	}
	r.removeAnswers()
	r.result.Installed, r.result.Steps = true, state.Steps
	r.result.BackupKey, r.result.BackupKeyHost = state.BackupKeyPath, state.BackupKeyHost
	r.result.Endpoints = endpoints(r.values, r.a)
	r.result.URL = r.values.appURL()
	r.result.Profile = r.saveProfile()
	r.result.NextSteps = r.nextSteps()

	r.say("\nNullify is installed%s.", urlText(r.result.URL))
	if progress, ok := releaseVulnDataHold(ctx, r.k); ok {
		r.result.VulnDataImport = progress
		r.say("The first vulnerability data import has not ended (%s): %s.", progress, vulnDataWaitNote)
	}
	if r.result.Profile != "" {
		r.say("Install profile %s selects this cluster for the next commands.", r.result.Profile)
	}
	r.say("Next steps:")
	for i, step := range r.result.NextSteps {
		r.say("  %d. %s", i+1, step)
	}
	return nil
}

// dnsSteps names the load balancer address of each host, one step for each
// address. A host with no known address has no step. when tells which names
// need the change.
func dnsSteps(addresses hostAddresses, hosts []string, when string) []string {
	hostsAt := map[string][]string{}
	for _, host := range hosts {
		if address := addresses.of(host); address != "" && !slices.Contains(hostsAt[address], host) {
			hostsAt[address] = append(hostsAt[address], host)
		}
	}
	var steps []string
	for _, address := range sortedKeys(hostsAt) {
		slices.Sort(hostsAt[address])
		steps = append(steps, fmt.Sprintf("Point the DNS names %s at %s (the ingress load balancer), %s.", strings.Join(hostsAt[address], ", "), address, when))
	}
	return steps
}

func (r *setupRun) nextSteps() []string {
	if r.values.Advanced.Maintenance.Mode == maintenanceStopped {
		return append(r.state.backupKeySteps(), "Set the runtime state: nullify selfhosted migrate reset-runtime --apply.", "Start the workloads: "+leaveMode+".")
	}
	hosts := make([]string, len(r.result.Endpoints))
	for i, e := range r.result.Endpoints {
		hosts[i] = hostOf(e.URL)
	}
	steps := dnsSteps(ingressAddresses(r.cmd.Context(), r.k), hosts, "if they do not resolve yet")
	if r.a.adminEmail != "" {
		steps = append(steps, fmt.Sprintf("Open %s and sign in as %s.", firstNonEmpty(r.result.URL, "the app"), r.a.adminEmail))
	} else {
		steps = append(steps, fmt.Sprintf("Open %s and sign in as an administrator.", firstNonEmpty(r.result.URL, "the app")))
	}
	if len(r.s.values) == 0 {
		steps = append(steps, r.a.signInText())
	}
	switch {
	case len(r.s.values) > 0:
		steps = append(steps, "Connect your source control system (nullify selfhosted bootstrap prints the webhook URL and the redirect URIs).")
	case r.a.scm == scmBitbucketDataCenter:
		steps = append(steps, "Connect Bitbucket Data Center in the web app: Settings, Source control, Source control connections.")
	case r.a.needsOIDC():
		steps = append(steps, r.a.connectSteps(firstNonEmpty(r.result.URL, "the app"))...)
	case r.a.scm == scmGitLab:
		steps = append(steps, "Finish the GitLab connection: nullify selfhosted bootstrap prints the webhook URL and the steps.")
	case githubAppStep(r.values) != "":
		steps = append(steps, githubAppStep(r.values))
	}
	steps = append(steps, "Finish the onboarding in the web app as an administrator: it starts the reviews and the scheduled scans.")
	steps = append(steps, optionalSteps(r.values)...)
	steps = append(steps, r.state.backupKeySteps()...)
	return append(steps,
		"Check the install at any time: nullify selfhosted health.",
		"Change a setting: nullify selfhosted config set <key>=<value>. Upgrade: nullify selfhosted upgrade --check, then nullify selfhosted upgrade --apply.")
}

// hostAddresses is the load balancer address of each host name of the
// Ingress objects of a release, empty when the load balancer has none yet. A
// rule without a host is under "".
type hostAddresses map[string]string

// of returns the address that the DNS name host must point at, or empty when
// the cluster does not show one.
func (h hostAddresses) of(host string) string {
	_, parent, _ := strings.Cut(host, ".")
	return firstNonEmpty(h[host], h["*."+parent], h[""])
}

// ingressAddresses reads the load balancer addresses of the Ingress objects
// of the release. Two Ingresses can have two load balancers, such as a
// public one for webhooks and an internal one for the web app.
func ingressAddresses(ctx context.Context, k *kube) hostAddresses {
	var list struct {
		Items []struct {
			Spec struct {
				Rules []struct {
					Host string `json:"host"`
				} `json:"rules"`
			} `json:"spec"`
			Status struct {
				LoadBalancer struct {
					Ingress []struct {
						IP       string `json:"ip"`
						Hostname string `json:"hostname"`
					} `json:"ingress"`
				} `json:"loadBalancer"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := k.getJSON(ctx, &list, "ingress", "--selector", releaseSelector(k.release)); err != nil {
		return nil
	}

	addresses := hostAddresses{}
	for _, item := range list.Items {
		address := ""
		if len(item.Status.LoadBalancer.Ingress) > 0 {
			first := item.Status.LoadBalancer.Ingress[0]
			address = firstNonEmpty(first.IP, first.Hostname)
		}
		if len(item.Spec.Rules) == 0 && address != "" {
			addresses[""] = address
		}
		for _, rule := range item.Spec.Rules {
			addresses[rule.Host] = firstNonEmpty(addresses[rule.Host], address)
		}
	}
	return addresses
}

// userValues returns the values that the operator set on the release, as
// YAML.
func userValues(ctx context.Context, k *kube) ([]byte, error) {
	out, err := k.helm(ctx, "get", "values", k.release, "--output", "json")
	if err != nil {
		return nil, fmt.Errorf("read the values of release %s: %w", k.release, err)
	}
	var values map[string]any
	if err := json.Unmarshal(out, &values); err != nil {
		return nil, fmt.Errorf("decode the values of release %s: %w", k.release, err)
	}
	raw, err := yaml.Marshal(values)
	if err != nil {
		return nil, fmt.Errorf("encode the values of release %s: %w", k.release, err)
	}
	return raw, nil
}

func (r *setupRun) saveProfileIf(apply bool) string {
	if !apply {
		return ""
	}
	return r.saveProfile()
}

var profileNameChars = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// installProfile returns the profile of this install, without a name.
func (r *setupRun) installProfile() profile.Install {
	lp := InstallProfileFromLicense(r.lic.claims)
	return profile.Install{KubeContext: r.k.context, Kubeconfig: fullPath(r.k.kubeconfig), Namespace: r.k.namespace, Release: r.k.release,
		License: fullPath(r.s.g.license), Region: lp.Region, Connectivity: string(lp.Connectivity), ClusterID: r.cluster.ClusterID}
}

// saveProfile adds or updates the install profile of this install with the
// context, the namespace, the release, the licence and the cluster, and
// makes it the current profile. A profile of another install is kept.
func (r *setupRun) saveProfile() string {
	store, f, err := loadProfiles()
	if err != nil {
		_, _ = fmt.Fprintf(r.cmd.ErrOrStderr(), "nullify selfhosted: install profile not saved: %v\n", err)
		return ""
	}
	p := r.installProfile()
	p.Name = f.NameFor(strings.Trim(profileNameChars.ReplaceAllString(r.k.context, "-"), "-."), p)
	if r.s.g.hasProfile {
		p.Name = r.s.g.profile.Name
	}
	if existing, ok := f.Get(p.Name); ok {
		p.Host, p.DistURL = existing.Host, existing.DistURL
	}
	if r.s.g.host != "" {
		p.Host = r.s.g.host
	}
	if r.s.g.distURL != "" {
		p.DistURL = r.s.g.distURL
	}
	if err := f.Put(p, true); err != nil {
		_, _ = fmt.Fprintf(r.cmd.ErrOrStderr(), "nullify selfhosted: install profile not saved: %v\n", err)
		return ""
	}
	f.Current = p.Name
	if err := store.Save(f); err != nil {
		_, _ = fmt.Fprintf(r.cmd.ErrOrStderr(), "nullify selfhosted: install profile not saved: %v\n", err)
		return ""
	}
	return p.Name
}
