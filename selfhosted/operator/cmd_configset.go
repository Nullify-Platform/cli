package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

// ConfigShow is the data of config show.
type ConfigShow struct {
	// Source is setup (the values that setup keeps in the cluster) or
	// release (the values of the release, which setup did not make).
	Source string `json:"source"`
	Key    string `json:"key,omitempty"`
	// Value is the setting of Key. Values are all the settings, without a
	// key.
	Value any `json:"value,omitempty"`
	// Masked are the keys whose credential the output does not have. Values
	// with a masked key are not a values file.
	Masked []string `json:"masked,omitempty"`
	// MaskInRelease are the keys whose value in the release is itself the mask.
	MaskInRelease []string       `json:"maskInRelease,omitempty"`
	Values        map[string]any `json:"values,omitempty"`
}

// ConfigChange is the data of config set and config unset.
type ConfigChange struct {
	Apply   bool       `json:"apply"`
	Changes []string   `json:"changes"`
	Diff    ConfigDiff `json:"diff"`
	// Revision is the helm revision after the change, with apply.
	Revision   int  `json:"revision,omitempty"`
	RolledBack bool `json:"rolledBack,omitempty"`
}

func configShowCommand(s *settings) *cobra.Command {
	var all, reveal bool
	cmd := &cobra.Command{
		Use:   "show [key]",
		Short: "Print the settings of the release from the cluster (no local values file needed)",
		Long: "show prints the values that you set on the release: those that setup keeps in the Secret <release>-setup,\n" +
			"else those of the release. A key such as ingress.className prints only that setting. --all adds the\n" +
			"defaults of the chart. Credentials in the values are masked; --reveal prints them. Masked output is not a\n" +
			"values file: a command with -f refuses it.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			record, err := k.installRecord(cmd.Context())
			if err != nil {
				return err
			}
			show := ConfigShow{Source: "setup"}
			switch {
			case record == recordFacts:
				show.Source = "facts"
				_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "nullify selfhosted: Git has the full values; these are the ones that the CLI reads")
				_, show.Values, err = installedValues(cmd.Context(), k)
			case all:
				show.Source = "release"
				_, show.Values, err = installedValues(cmd.Context(), k)
			default:
				show.Values, show.Source, err = currentValues(cmd.Context(), k)
			}
			if err != nil {
				return err
			}
			show.MaskInRelease = maskedKeys("", show.Values)
			noteMaskInRelease(k, show.MaskInRelease)
			if !reveal {
				show.Values = maskValues(show.Values)
			}
			var selected any = show.Values
			if len(args) == 1 {
				show.Key = args[0]
				value, ok := (valueTree{show.Values}).get(args[0])
				if !ok {
					return fmt.Errorf("%w: %s is not set (nullify selfhosted config show --all lists the defaults of the chart too)", ErrInvalidOption, args[0])
				}
				selected, show.Value, show.Values = value, value, nil
			}
			if !reveal {
				show.Masked = slices.DeleteFunc(maskedKeys(show.Key, selected), func(key string) bool { return slices.Contains(show.MaskInRelease, key) })
			}
			if len(show.Masked) > 0 {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "nullify selfhosted: %d masked: %s. This output is not a values file: for one, use --reveal and keep the file private\n", len(show.Masked), strings.Join(show.Masked, ", "))
			}
			return emit(cmd, show, func(w io.Writer) error {
				raw, err := yaml.Marshal(selected)
				if err != nil {
					return fmt.Errorf("encode the values: %w", err)
				}
				_, err = w.Write(raw)
				return err
			})
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "also print the defaults of the chart")
	cmd.Flags().BoolVar(&reveal, "reveal", false, "print the credentials that the values hold; keep them out of logs and AI transcripts")
	return cmd
}

// configChangeOptions are the flags of config set and config unset.
type configChangeOptions struct {
	apply       bool
	show        bool
	testTimeout string
	ai          aiChange
	// secrets are the Secrets that the change writes before the upgrade,
	// such as the keys of an integration or of an AI provider.
	secrets []secretWrite
	// unread are the Secrets of the change that have the new keys already,
	// while the Deployments did not restart to read them.
	unread []string
	// checkOnly stops after the render: the chart accepts the values, and
	// nothing is printed or changed.
	checkOnly bool
	// brief prints no change before the upgrade: the caller prints the result.
	brief bool
	// license is the licence that the caller installs with the change. Its
	// settings count, and not those of the installed licence.
	license     *newLicense
	licensePath string
}

// dropUnchangedSecrets reads each Secret that the change writes, and leaves
// out the writes whose keys have these values already, so that a run with
// the same answers writes nothing and restarts nothing. It returns the names
// of the Secrets that stay as they are, and keeps those that the Deployments
// did not read yet, because the restart of an earlier run failed.
func dropUnchangedSecrets(ctx context.Context, k *kube, o *configChangeOptions) ([]string, error) {
	current := map[string]map[string][]byte{}
	marked := map[string]bool{}
	for _, write := range o.secrets {
		secret, data, _, err := readSecret(ctx, k, write.name)
		if err != nil {
			return nil, err
		}
		current[write.name] = data
		marked[write.name] = secret.Metadata.Annotations[unreadKeysAnnotation] != ""
	}
	changed, unchanged := changedSecretWrites(o.secrets, current)
	o.secrets = changed
	for _, name := range unchanged {
		if marked[name] {
			o.unread = append(o.unread, name)
		}
	}
	return unchanged, nil
}

// changedSecretWrites splits the writes into those that change a key of the
// current data of their Secret and the names of those that change none.
func changedSecretWrites(writes []secretWrite, current map[string]map[string][]byte) ([]secretWrite, []string) {
	var changed []secretWrite
	var unchanged []string
	for _, write := range writes {
		if secretHas(current[write.name], write.data) {
			unchanged = append(unchanged, write.name)
			continue
		}
		changed = append(changed, write)
	}
	return changed, unchanged
}

// secretHas reports that data holds each key of keys with the same value.
// A write with no keys is not yet known, so it is never unchanged.
func secretHas(data, keys map[string][]byte) bool {
	if len(keys) == 0 {
		return false
	}
	for key, value := range keys {
		existing, ok := data[key]
		if !ok || !bytes.Equal(existing, value) {
			return false
		}
	}
	return true
}

// secretSnapshot is a Secret that a change writes, as it was before.
type secretSnapshot struct {
	name  string
	found bool
	// data are the earlier values of the keys that the change writes; a key
	// that the Secret did not have is not in data.
	data map[string][]byte
	keys []string
}

// snapshotSecrets reads the keys that the writes replace.
func snapshotSecrets(ctx context.Context, k *kube, writes []secretWrite) ([]secretSnapshot, error) {
	var snapshots []secretSnapshot
	for _, write := range writes {
		current, data, found, err := readSecret(ctx, k, write.name)
		if err != nil {
			return nil, err
		}
		if err := refuseManagedSecret(current, k.release, write.name, sortedKeys(write.data)); err != nil {
			return nil, err
		}
		snapshot := secretSnapshot{name: write.name, found: found, data: map[string][]byte{}, keys: sortedKeys(write.data)}
		for _, key := range snapshot.keys {
			if value, ok := data[key]; ok {
				snapshot.data[key] = value
			}
		}
		snapshots = append(snapshots, snapshot)
	}
	return snapshots, nil
}

// existingSecrets returns the Secrets that were there before the change.
func existingSecrets(snapshots []secretSnapshot) []string {
	var names []string
	for _, snapshot := range snapshots {
		if snapshot.found {
			names = append(names, snapshot.name)
		}
	}
	return names
}

// restorePatch is the merge patch that gives the Secret its earlier keys
// again, or nil when the change made the Secret.
func (s secretSnapshot) restorePatch() map[string]any {
	if !s.found {
		return nil
	}
	data := map[string]any{}
	for _, key := range s.keys {
		data[key] = nil
	}
	for key, value := range encodeData(s.data) {
		data[key] = value
	}
	return map[string]any{"data": data}
}

// restoreSecretKeys gives each Secret its earlier keys again, and deletes a
// Secret that the change made. It returns a sentence for the error of the
// rollback.
func restoreSecretKeys(ctx context.Context, k *kube, snapshots []secretSnapshot) (string, error) {
	var names []string
	for _, snapshot := range snapshots {
		var err error
		if patch := snapshot.restorePatch(); patch != nil {
			err = mergePatchSecret(ctx, k, snapshot.name, patch)
		} else {
			_, err = k.kubectlIn(ctx, "delete", "secret", snapshot.name, "--ignore-not-found")
		}
		if err != nil {
			return "", fmt.Errorf("the new keys stay in Secret %s, because its earlier keys cannot be written again: %w", snapshot.name, err)
		}
		names = append(names, snapshot.name)
	}
	if len(names) == 0 {
		return "", nil
	}
	return " Secret " + strings.Join(names, ", ") + " has its earlier keys again.", nil
}

// unreadKeysAnnotation is on a Secret from the write of new keys until the
// Deployments restarted to read them, so that the next run does a restart
// that failed or that a stop prevented.
const unreadKeysAnnotation = "nullify.io/unread-keys"

// writeSecretKeys writes the keys of each Secret with the annotations marks,
// and returns the earlier keys for restoreAfter. When a write fails, it
// restores the Secrets before it returns the error.
func writeSecretKeys(ctx context.Context, k *kube, writes []secretWrite, marks map[string]string) ([]secretSnapshot, error) {
	snapshots, err := snapshotSecrets(ctx, k, writes)
	if err != nil {
		return nil, err
	}
	for i, secret := range writes {
		if err := secret.write(ctx, k, snapshots[i].found, marks); err != nil {
			return nil, restoreAfter(ctx, k, snapshots, err)
		}
	}
	return snapshots, nil
}

// restoreAfter gives the Secrets their earlier keys after the failure err,
// and returns err with the result of the restore.
func restoreAfter(ctx context.Context, k *kube, snapshots []secretSnapshot, err error) error {
	restored, restoreErr := restoreSecretKeys(context.WithoutCancel(ctx), k, snapshots)
	if restoreErr != nil {
		return errors.Join(err, restoreErr)
	}
	return fmt.Errorf("%w.%s", err, restored)
}

// secretWrite is a Secret of the release namespace that a configuration
// change makes, or whose keys it adds or replaces. The other keys stay.
type secretWrite struct {
	name string
	data map[string][]byte
}

// write adds the keys and the annotations marks to the Secret in one call.
func (s secretWrite) write(ctx context.Context, k *kube, found bool, marks map[string]string) error {
	if !found {
		return createSecret(ctx, k, secretPlan{name: s.name, secretType: "Opaque", annotations: marks}, s.data)
	}
	labels, annotations := secretMetadata(k.release)
	maps.Copy(annotations, marks)
	return mergePatchSecret(ctx, k, s.name, map[string]any{
		"metadata": map[string]any{"labels": labels, "annotations": annotations}, "data": encodeData(s.data)})
}

// newKeys returns the Secrets with keys that the Deployments read only after
// a restart.
func (o *configChangeOptions) newKeys() []string {
	names := slices.Clone(o.unread)
	for _, write := range o.secrets {
		names = append(names, write.name)
	}
	return names
}

// restartForKeys restarts the Deployments of the release, and removes
// unreadKeysAnnotation from the Secrets that they read then.
func restartForKeys(ctx context.Context, k *kube, out io.Writer, timeout string, secrets []string) error {
	if err := restartDeployments(ctx, k, out, timeout); err != nil {
		return err
	}
	if len(secrets) == 0 {
		return nil
	}
	if _, err := k.kubectlIn(ctx, append(append([]string{"annotate", "secret"}, secrets...), unreadKeysAnnotation+"-")...); err != nil {
		return fmt.Errorf("the Deployments restarted, but the annotation %s of Secret %s stays, so the next run with the same keys restarts them again: %w", unreadKeysAnnotation, strings.Join(secrets, ", "), err)
	}
	return nil
}

func configSetCommand(s *settings) *cobra.Command {
	o := configChangeOptions{}
	cmd := &cobra.Command{
		Use:   "set <key>=<value>...",
		Short: "Change settings of the release safely: check, show the change, and with --apply upgrade with a rollback on failure",
		Long: "set changes settings of the installed release. A value is YAML: true, 3, \"text\", [a, b] or {k: v}.\n" +
			"It refuses a setting that the licence decides and the combinations that the chart refuses, with the message\n" +
			"of the chart, then renders the chart with the new values (which checks them against its schema) and shows\n" +
			"the settings and the Kubernetes objects that change. With --apply it runs the upgrade pipeline on the\n" +
			"installed chart (preflight, secrets init, helm upgrade, health and smoke checks) and keeps the new values in\n" +
			"the cluster. When the upgrade or the checks fail, it rolls helm back to the revision before the change: the\n" +
			"chart version stays the same, so no migration runs and the rollback is safe. Before it changes anything, it\n" +
			"tests from a short-lived Pod that the release reaches the address of a new AI provider.\n" +
			"A key with a dot in it, such as a node selector or an annotation, takes a backslash before that dot; quote\n" +
			"it with single quotes so that the shell keeps the backslash.",
		Example: "  nullify selfhosted config set observability.mode=otlp observability.otlp.endpoint=https://otlp.example.com\n" +
			"  nullify selfhosted config set features.dast=true --apply\n" +
			"  nullify selfhosted config set 'advanced.jobs.nodeSelector.nullify\\.io/pool=jobs'\n" +
			"  nullify selfhosted config set --ai-providers fireworks --fireworks-api-key env:FIREWORKS_API_KEY --apply\n" +
			"  nullify selfhosted config set --fireworks-api-key file:new-key.txt --apply",
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 && !o.ai.given() {
				return fmt.Errorf("%w: give a <key>=<value>, --ai-providers, a --model flag or a provider key flag", ErrInvalidOption)
			}
			if o.ai.given() {
				k, err := s.installedRelease(cmd)
				if err != nil {
					return err
				}
				if err := o.ai.readRelease(cmd.Context(), k, args); err != nil {
					return err
				}
				if err := o.ai.readCatalog(cmd, s, k); err != nil {
					return err
				}
			}
			aiKeys, err := o.ai.resolve()
			if err != nil {
				return err
			}
			changes := map[string]any{}
			var order []string
			for _, arg := range args {
				key, raw, ok := strings.Cut(arg, "=")
				if !ok || !validKey(key) {
					return fmt.Errorf("%w: %q: use <key>=<value>, for example ingress.className=nginx", ErrInvalidOption, arg)
				}
				var value any
				if err := yaml.Unmarshal([]byte(raw), &value); err != nil {
					return fmt.Errorf("%w: the value of %s is not YAML: %w", ErrInvalidOption, key, err)
				}
				if raw == "" {
					value = ""
				}
				changes[key] = normalizeYAML(value)
				order = append(order, key)
			}

			if cmd.Flags().Changed("license") {
				o.licensePath = s.g.license
			}
			return s.changeConfig(cmd, o, append(order, aiKeys...), func(values map[string]any) {
				for _, key := range order {
					setPath(values, key, changes[key])
				}
				o.ai.change(values)
			}, false)
		},
	}
	o.flags(cmd)
	o.ai.flags(cmd)
	return cmd
}

func configUnsetCommand(s *settings) *cobra.Command {
	o := configChangeOptions{}
	cmd := &cobra.Command{
		Use:   "unset <key>...",
		Short: "Return settings of the release to the defaults of the chart, safely (see config set)",
		Example: "  nullify selfhosted config unset ingress.className\n" +
			"  nullify selfhosted config unset ingress.className --apply",
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			for _, key := range args {
				if !validKey(key) {
					return fmt.Errorf("%w: %q is not a key such as ingress.className", ErrInvalidOption, key)
				}
			}
			return s.changeConfig(cmd, o, args, func(values map[string]any) {
				for _, key := range args {
					unsetPath(values, key)
				}
			}, true)
		},
	}
	o.flags(cmd)
	return cmd
}

func (o *configChangeOptions) flags(cmd *cobra.Command) {
	f := cmd.Flags()
	f.BoolVar(&o.apply, "apply", false, "upgrade the release with the new values (default: check and show the change only)")
	f.BoolVar(&o.show, "show", false, "print the changed lines of each changed object")
	f.StringVar(&o.testTimeout, "test-timeout", "10m", "helm test timeout of the smoke test")
}

func validKey(key string) bool {
	if key == "" || strings.Contains(strings.NewReplacer(`\\`, "", `\.`, "").Replace(key), `\`) {
		return false
	}
	for _, part := range splitPath(key) {
		if part == "" || strings.ContainsAny(part, " =[]") {
			return false
		}
	}
	return true
}

// normalizeYAML turns the maps of a YAML value into map[string]any.
func normalizeYAML(value any) any {
	switch v := value.(type) {
	case map[string]any:
		for key, child := range v {
			v[key] = normalizeYAML(child)
		}
		return v
	case []any:
		for i, child := range v {
			v[i] = normalizeYAML(child)
		}
		return v
	}
	return value
}

func setPath(values map[string]any, key string, value any) {
	parts := splitPath(key)
	current := values
	for _, part := range parts[:len(parts)-1] {
		next, ok := current[part].(map[string]any)
		if !ok {
			next = map[string]any{}
			current[part] = next
		}
		current = next
	}
	current[parts[len(parts)-1]] = value
}

func unsetPath(values map[string]any, key string) {
	parts := splitPath(key)
	current := values
	for _, part := range parts[:len(parts)-1] {
		next, ok := current[part].(map[string]any)
		if !ok {
			return
		}
		current = next
	}
	delete(current, parts[len(parts)-1])
}

// currentValues returns the values that the operator set on the release, and
// where they are from: "setup" when the setup state holds the same values,
// else "release". The release decides: a config set that stopped before it
// stored its values, or a helm upgrade by hand, leaves older ones in the
// state, and a change on top of those takes settings of the release away.
func currentValues(ctx context.Context, k *kube) (map[string]any, string, error) {
	state, err := readSetupState(ctx, k)
	if err != nil {
		return nil, "", err
	}
	raw, err := userValues(ctx, k)
	if err != nil {
		return nil, "", err
	}
	values := map[string]any{}
	if err := yaml.Unmarshal(raw, &values); err != nil {
		return nil, "", fmt.Errorf("decode the values of release %s: %w", k.release, err)
	}

	if state == nil || len(state.values) == 0 {
		return values, "release", nil
	}
	stored := map[string]any{}
	if err := yaml.Unmarshal(state.values, &stored); err != nil {
		return nil, "", fmt.Errorf("decode the stored values of release %s: %w", k.release, err)
	}
	if drift := diffValues("", stored, values); len(drift) > 0 {
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: NOTE: release %s has other values than setup stored, for example after a command that was stopped or a helm upgrade by hand: %s. The values of the release count\n", k.release, strings.Join(drift, ", "))
		return values, "release", nil
	}
	return values, "setup", nil
}

// copyValues returns a deep copy of values.
func copyValues(values map[string]any) (map[string]any, error) {
	raw, err := json.Marshal(values)
	if err != nil {
		return nil, fmt.Errorf("copy the values: %w", err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("copy the values: %w", err)
	}
	return out, nil
}

// installedRelease returns the cluster of the release, and refuses a release
// that is not installed.
func (s *settings) installedRelease(cmd *cobra.Command) (*kube, error) {
	k, err := s.kube(cmd)
	if err != nil {
		return nil, err
	}
	installed, err := k.releaseInstalled(cmd.Context())
	if err != nil {
		return nil, err
	}
	if !installed {
		return nil, missingRelease(cmd.Context(), k, ". Set up the release first: nullify selfhosted setup --license "+LicenseFileName)
	}
	return k, nil
}

// changeConfig changes the values of the installed release: it refuses
// settings of the licence, renders the installed chart with the new values,
// which refuses the combinations that do not work, prints the change and,
// with apply, upgrades the release and rolls helm back when the upgrade or
// its checks fail.
func (s *settings) changeConfig(cmd *cobra.Command, o configChangeOptions, keys []string, change func(map[string]any), unset bool) error {
	ctx := cmd.Context()
	k, err := s.installedRelease(cmd)
	if err != nil {
		return err
	}
	if o.license == nil {
		if err := refuseLicenseKeys(ctx, s, k, keys); err != nil {
			return err
		}
	}

	seen, err := readReleaseMetadata(ctx, k)
	if err != nil {
		return fmt.Errorf("read the revision of release %s: %w", k.release, err)
	}
	current, _, err := currentValues(ctx, k)
	if err != nil {
		return err
	}
	next, err := copyValues(current)
	if err != nil {
		return err
	}
	change(next)
	if o.license == nil {
		if err := refuseLicenseLimits(ctx, s, k, keys, next); err != nil {
			return err
		}
	}
	if err := refuseMaskedKeys("the new configuration", maskedKeys("", next)); err != nil {
		return err
	}

	dir, err := os.MkdirTemp("", "nullify-config-")
	if err != nil {
		return fmt.Errorf("create the values file: %w", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	file := filepath.Join(dir, "values.yaml")
	raw, err := yaml.Marshal(next)
	if err != nil {
		return fmt.Errorf("encode the values: %w", err)
	}
	if err := writePrivate(file, raw); err != nil {
		return err
	}

	chart, cleanup, err := s.installedChart(cmd, k)
	if err != nil {
		return err
	}
	defer cleanup()
	options := releaseOptions{chart: chart, values: []string{file}, timeout: s.timeoutValue()}
	var removeLicenseValues func()
	if o.license != nil {
		options.licenseValues, removeLicenseValues, err = o.license.valuesFile()
	} else {
		removeLicenseValues, err = addLicenseValues(ctx, k, o.licensePath, &options, nil)
	}
	if err != nil {
		return err
	}
	defer removeLicenseValues()
	plan, err := dryRun(ctx, k, options.upgradeArgs(k.release)...)
	if err != nil {
		if chartRefusal(err) {
			err = fmt.Errorf("%w: %w", ErrChartRefuses, err)
		}
		return fmt.Errorf("%w. Nothing changed", err)
	}
	if err := refuseChartChange(ctx, k, plan); err != nil {
		return err
	}
	if !unset {
		_, computed, err := installedValues(ctx, k)
		if err != nil {
			return err
		}
		change(computed)
		if missing := o.ai.missingAIKeys(ctx, k, computed); len(missing) > 0 {
			var names, flags []string
			for _, key := range missing {
				names, flags = append(names, key.key), append(flags, key.flag)
			}
			return fmt.Errorf("%w: the AI providers read %s from the Secret %s, which does not have them. Give %s. Nothing changed",
				ErrInvalidOption, strings.Join(names, ", "), aiSecret, strings.Join(flags, " and "))
		}
		writes, err := o.ai.secretWrites(computed)
		if err != nil {
			return err
		}
		o.secrets = append(slices.Clone(o.secrets), writes...)
	}
	if o.checkOnly {
		return nil
	}
	manifest, err := helmManifest(ctx, k)
	if err != nil {
		return err
	}
	before, err := manifestObjects(manifest, k.namespace)
	if err != nil {
		return err
	}
	after, err := manifestObjects([]byte(plan.Manifest), k.namespace)
	if err != nil {
		return err
	}
	result := ConfigChange{Apply: o.apply, Changes: keys, Diff: diffObjects(before, after)}
	result.Diff.Values = diffValues("", current, next)
	out := cmd.OutOrStdout()
	quiet := o.brief || jsonMode(cmd)
	if !quiet {
		if err := printConfigDiff(out, result.Diff, before, after, o.show); err != nil {
			return err
		}
	}
	if aiChanges(keys) {
		warnPentestModel(ctx, k, plan, cmd.ErrOrStderr())
	}
	if slices.ContainsFunc(keys, func(key string) bool { return key == "webhooks" || strings.HasPrefix(key, "exposure.webhooks") }) {
		warnGitHubWebhook(ctx, k, plan, cmd.ErrOrStderr())
	}
	valuesChange := len(result.Diff.Values) > 0 || len(result.Diff.Added)+len(result.Diff.Removed)+len(result.Diff.Changed) > 0
	unchanged, err := dropUnchangedSecrets(ctx, k, &o)
	if err != nil {
		return err
	}
	for _, name := range unchanged {
		if !quiet {
			_, _ = fmt.Fprintf(out, "Secret %s: unchanged.\n", name)
		}
	}
	if len(o.unread) > 0 && !quiet {
		_, _ = fmt.Fprintf(out, "The Deployments of the release did not restart after the last change of Secret %s, so they restart to read it.\n", strings.Join(o.unread, ", "))
	}
	for _, secret := range o.secrets {
		if !quiet {
			_, _ = fmt.Fprintf(out, "Secret %s: sets %s (values not shown), then the Deployments of the release restart to read them.\n", secret.name, strings.Join(sortedKeys(secret.data), ", "))
		}
	}
	again := false
	if !valuesChange && len(o.secrets) == 0 {
		if again = seen.Status == "failed"; again {
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "nullify selfhosted: release %s has these values, but helm did not complete revision %d: --apply gives them to it again\n", k.release, seen.Revision)
		}
		valuesChange = again
	}
	if !valuesChange && len(o.newKeys()) == 0 {
		down, err := bundledPostgresDown(ctx, k)
		if err != nil {
			return err
		}
		if down && o.apply {
			return fmt.Errorf("%w: release %s already has these values, and its PostgreSQL has no ready Pod. %s", ErrChecksFailed, k.release, stoppedPostgresSteps(k))
		}
		if o.apply {
			if err := recordReleaseValues(ctx, k); err != nil {
				return err
			}
		}
		setData(out, result)
		if !o.brief {
			_, _ = fmt.Fprintln(out, "No setting changes: the release already has these values.")
		}
		return nil
	}
	postgres, err := newPostgresChange(ctx, k, result.Diff, again)
	if err != nil {
		return err
	}
	if !o.apply {
		if valuesChange {
			previewStuckPods(ctx, k, out)
		}
		setData(out, result)
		_, _ = fmt.Fprintln(out, "Preview only: nothing changed. Run the same command with --apply to upgrade the release with the new values.")
		return nil
	}

	if aiChanges(keys) {
		if err := checkNewAIAddresses(ctx, k, plan, result.Diff, cmd.ErrOrStderr()); err != nil {
			return err
		}
	}
	run := &configRun{s: s, cmd: cmd, k: k, o: &o, options: options, result: result, seen: seen.Revision, manifest: manifest, values: raw, postgres: postgres, valuesChange: valuesChange, again: again}
	return run.hold(ctx)
}

// revisionProof is what the CLI read about the last revision before a change.
// unproven is why it cannot prove that the revision works, or "". importing
// tells how far the first import is that the vulnerability database waits for.
type revisionProof struct {
	unproven  string
	importing string
}

// proveRevision proves that the last revision works when helm deployed it and
// every workload of its manifest is ready. The vulnerability database may
// still wait for its first import.
func proveRevision(ctx context.Context, k *kube, last helmState, manifest []byte) revisionProof {
	if last.Info.Status != "deployed" {
		return revisionProof{unproven: "helm gave it the status " + last.Info.Status}
	}
	problems, importing, err := workloadProblems(ctx, k, manifest)
	if err != nil {
		return revisionProof{unproven: "the CLI could not read its workloads before the change: " + err.Error()}
	}
	if len(problems) > 0 {
		return revisionProof{unproven: "workloads were not ready before the change: " + strings.Join(problems, "; ")}
	}
	return revisionProof{importing: importing}
}

// workloadProblems lists the workloads of the release that are not ready, that
// a maintenance run stopped, or that the manifest has and the cluster has not.
// importing is the progress of the first import, as openRollouts returns it.
func workloadProblems(ctx context.Context, k *kube, manifest []byte) (problems []string, importing string, err error) {
	values, err := installedRelease(ctx, k)
	if err != nil {
		return nil, "", err
	}
	stoppedDeployments, err := hasStoppedDeployments(ctx, k)
	if err != nil {
		return nil, "", err
	}
	stoppedStatefulSets, err := hasStoppedStatefulSets(ctx, k)
	if err != nil {
		return nil, "", err
	}
	wanted, vulnDatabase, err := releaseWorkloads(manifest)
	if err != nil {
		return nil, "", err
	}
	var list rolloutList
	if err := k.withJobs(values).getRelease(ctx, &list, "deployment,statefulset,daemonset"); err != nil {
		return nil, "", err
	}

	_, problems, importing = openRollouts(ctx, k, list)
	if stoppedDeployments {
		problems = append(problems, "a maintenance run stopped Deployments")
	}
	if stoppedStatefulSets {
		problems = append(problems, "a maintenance run stopped StatefulSets")
	}
	found := map[string]bool{"": true}
	for _, item := range list.Items {
		found[strings.ToLower(item.Kind)+"/"+item.Metadata.Name] = true
	}
	for _, workload := range append(wanted, vulnDatabase) {
		if !found[workload.ref] {
			problems = append(problems, workload.ref+" is missing")
		}
	}
	return problems, importing, nil
}

// wayBack tells what to do when a change and its rollback to last failed. It
// names last only as a revision that works, so not when before has a reason
// against it or when the Secrets did not get their earlier keys again.
func wayBack(k *kube, last helmState, before revisionProof, restoreErr error) string {
	var reasons []string
	if before.unproven != "" {
		reasons = append(reasons, before.unproven)
	}
	if restoreErr != nil {
		reasons = append(reasons, "it had other keys in the Secrets of the release")
	}
	if len(reasons) > 0 {
		return fmt.Sprintf("The CLI cannot name a revision that works. It cannot prove that revision %d does: %s. Run nullify selfhosted doctor and nullify selfhosted health to see what fails", last.Version, strings.Join(reasons, "; "))
	}
	ready := fmt.Sprintf("All workloads of revision %d were ready before the change", last.Version)
	if before.importing != "" {
		ready += fmt.Sprintf(", except deployment/%s, which waited for the first vulnerability data import (%s)", name(k.release, vulnDatabaseComponent), before.importing)
	}
	return fmt.Sprintf("%s: run %s, then nullify selfhosted health", ready, k.helmHint(fmt.Sprintf("rollback %s %d", k.release, last.Version)))
}

// aiChanges reports a change of the AI settings.
func aiChanges(keys []string) bool {
	return slices.ContainsFunc(keys, func(key string) bool { return key == "ai" || strings.HasPrefix(key, "ai.") })
}

// refuseChartChange refuses a configuration change whose chart has another
// version than the installed release. A new chart runs migrations, and the
// rollback of a failed configuration change would then run older code on the
// new schema with no backup.
func refuseChartChange(ctx context.Context, k *kube, plan *helmPlan) error {
	installed, err := readReleaseMetadata(ctx, k)
	if err != nil {
		return fmt.Errorf("read the chart version of release %s: %w", k.release, err)
	}
	if planned := plan.Chart.Metadata.Version; planned != installed.Version {
		return fmt.Errorf("%w: --chart is chart %s, but release %s runs chart %s. A configuration change keeps the chart version. Nothing changed. "+
			"Change the chart with nullify selfhosted upgrade", ErrInvalidOption, firstNonEmpty(planned, "unknown"), k.release, installed.Version)
	}
	return nil
}

// refuseLicenseKeys refuses a key that the licence of the release decides.
// A licence that cannot be read refuses every key, because the command
// cannot tell which keys the licence decides.
func refuseLicenseKeys(ctx context.Context, s *settings, k *kube, keys []string) error {
	settings, id, err := configLicenseSettings(ctx, s, k)
	if err != nil {
		return fmt.Errorf("%w: cannot read the licence of release %s to find the settings that it decides: %w. Nothing changed. "+
			"Pass --license with the licence file of this install, or install a licence first: nullify selfhosted license install <file> --apply",
			ErrLicenseInvalid, k.release, err)
	}
	for _, key := range keys {
		for _, setting := range settings {
			if !setting.limitOnly && setting.decides(key) {
				return fmt.Errorf("%w: %s comes from the licence %s and cannot be changed here. Nothing changed. A renewed licence changes it: nullify selfhosted license install <file> --apply",
					ErrLicenseConflict, key, id)
			}
		}
	}
	return nil
}

// refuseLicenseLimits refuses a changed key whose new value the licence of the
// release does not allow.
func refuseLicenseLimits(ctx context.Context, s *settings, k *kube, keys []string, next map[string]any) error {
	if !slices.ContainsFunc(keys, (licenseSetting{path: aiModePath}).decides) {
		return nil
	}
	settings, id, err := configLicenseSettings(ctx, s, k)
	if err != nil {
		return err
	}
	for _, setting := range settings {
		value, set := lookupValue(next, setting.path)
		if setting.limitOnly && set && setting.conflicts(value) && slices.ContainsFunc(keys, setting.decides) {
			return fmt.Errorf("%w: licence %s does not allow %s=%s. Nothing changed", ErrLicenseConflict, id, setting.option(), value)
		}
	}
	return nil
}

// configLicenseSettings returns the settings that the licence of the
// release decides, and the licence ID. The licence comes from --license,
// else from the licence Secret of the release.
func configLicenseSettings(ctx context.Context, s *settings, k *kube) ([]licenseSetting, string, error) {
	raw, err := licenseFile(ctx, s.g.license, k)
	if err != nil {
		return nil, "", err
	}
	bundle, err := parseLicenseBundle(raw)
	if err != nil {
		return nil, "", err
	}
	claims, err := bundle.claims()
	if err != nil {
		return nil, "", err
	}
	settings, err := licenseSettings(claims)
	if err != nil {
		return nil, "", err
	}
	return settings, claims.ID, nil
}

// installedChart returns the chart of the installed release for a command that
// changes no version: --chart, else the chart that helm keeps in the cluster,
// else the signed chart of the installed version, from the cache of this
// machine (a download counts against the daily limit of the licence) or from
// the distribution service, else the recorded chart source. cleanup removes a
// private chart copy.
func (s *settings) installedChart(cmd *cobra.Command, k *kube) (chartSource, func(), error) {
	ctx := cmd.Context()
	if s.chart != "" {
		return chartSource{ref: s.chart, version: s.version}, func() {}, nil
	}
	chart, cleanup, storedErr := storedChart(ctx, k)
	if storedErr == nil {
		return chart, cleanup, nil
	}

	lic, err := s.installedLicense(ctx, k)
	if err != nil {
		chart, err := resolveInstalledChart(ctx, k, "", "")
		if err != nil {
			return chart, nil, errors.Join(err, storedErr)
		}
		return chart, func() {}, nil
	}
	metadata, err := readReleaseMetadata(ctx, k)
	if err != nil {
		return chartSource{}, nil, fmt.Errorf("read the chart version of release %s: %w", k.release, err)
	}
	return s.chartOfVersion(cmd, lic, metadata.Version)
}

// scriptChart returns the chart whose operator scripts run on this machine:
// --chart, else the signed chart of the installed version from the cache of
// this machine or from the distribution service. It never returns the chart
// that helm keeps in the cluster. cleanup removes a private chart copy.
func (s *settings) scriptChart(cmd *cobra.Command, k *kube) (chartSource, func(), error) {
	if s.chart != "" {
		return chartSource{ref: s.chart, version: s.version}, func() {}, nil
	}
	manifest, err := releaseManifest(cmd.Context(), k)
	if err != nil {
		return chartSource{}, nil, fmt.Errorf("read the chart version of release %s: %w", k.release, err)
	}
	if path, _, sum, err := s.cachedChart(manifest.ChartVersion); err == nil {
		private, _, cleanup, err := privateChart(path, sum)
		return chartSource{ref: private}, cleanup, err
	}
	lic, err := s.installedLicense(cmd.Context(), k)
	if err != nil {
		return chartSource{}, nil, fmt.Errorf("%w: this machine has no signed chart %s, and %v. Then %s", ErrNoChart, manifest.ChartVersion, err, scriptChartHint)
	}
	return s.chartOfVersion(cmd, lic, manifest.ChartVersion)
}

// chartOfVersion returns the signed chart of version, or of the newest
// release that the licence allows when version is empty. It takes the release
// cache of this machine first, because a download counts against the daily
// limit of the licence. cleanup removes the private chart copy.
func (s *settings) chartOfVersion(cmd *cobra.Command, lic parsedLicense, version string) (chartSource, func(), error) {
	if err := s.checkReleaseKeyFileLicense(lic.claims); err != nil {
		return chartSource{}, nil, err
	}
	if version != "" {
		if path, found, sum, err := s.cachedChart(version); err == nil {
			return privateSignedChart(cmd.ErrOrStderr(), path, found, sum)
		}
	}

	chart, cleanup, err := s.signedChart(cmd, lic, version)
	if err != nil {
		return chartSource{}, nil, fmt.Errorf("get the signed chart %s: %w", firstNonEmpty(version, "of the newest release"), err)
	}
	return chart, cleanup, nil
}

// chartWithoutRelease returns the signed chart of version for a release that
// is not installed: helm keeps no chart of it. It takes the release cache of
// this machine first, so it needs no network when the chart is there.
func (s *settings) chartWithoutRelease(cmd *cobra.Command, k *kube, version string) (chartSource, func(), error) {
	if path, _, sum, err := s.cachedChart(version); err == nil {
		private, _, cleanup, err := privateChart(path, sum)
		return chartSource{ref: private}, cleanup, err
	}

	lic, err := s.installedLicense(cmd.Context(), k)
	if err != nil {
		return chartSource{}, nil, fmt.Errorf("%w: release %s is not installed and this machine has no chart %s. Pass --license with your licence file to download it, or --chart with the chart archive of the release",
			ErrNoChart, k.release, version)
	}
	return s.chartOfVersion(cmd, lic, version)
}

// currentRevision returns the helm revision of the release.
func currentRevision(ctx context.Context, k *kube) (int, error) {
	revision, _, err := deployedRevision(ctx, k)
	return revision, err
}

// deployedRevision returns the helm revision of the release and the time at
// which helm made it.
func deployedRevision(ctx context.Context, k *kube) (revision int, deployed string, err error) {
	out, err := k.helm(ctx, "status", k.release, "--output", "json")
	if err != nil {
		return 0, "", fmt.Errorf("read the helm status of release %s: %w", k.release, unreachable(err))
	}
	var state struct {
		Version int `json:"version"`
		Info    struct {
			LastDeployed string `json:"last_deployed"`
		} `json:"info"`
	}
	if err := json.Unmarshal(out, &state); err != nil {
		return 0, "", fmt.Errorf("decode helm status: %w", err)
	}
	return state.Version, state.Info.LastDeployed, nil
}

// needsAction reports an upgrade whose release serves, with failed checks
// that a rollback does not repair.
func needsAction(err error) bool {
	var outcome *outcomeError
	return errors.As(err, &outcome) && outcome.code == ExitNeedsAction
}

// rollbackConfig rolls helm back to revision when a configuration change
// made a newer revision. The chart version did not change, so no migration
// ran and the rollback is safe. It reports whether it rolled back.
func rollbackConfig(ctx context.Context, k *kube, revision int, timeout string) (bool, error) {
	now, err := currentRevision(ctx, k)
	if err != nil {
		return false, err
	}
	if now <= revision {
		return false, nil
	}
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: the change failed; rolling release %s back to revision %d\n", k.release, revision)
	if err := helmRollback(ctx, k, timeout, revision); err != nil {
		return false, err
	}
	return true, nil
}
