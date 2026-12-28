package operator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// rotation is a secret that secrets rotate changes. Its new value needs only a
// restart of the workloads that read it. No stored data is lost: at most,
// people sign in again.
type rotation struct {
	name string
	key  string
	// secret returns the name of the Secret that has the key, or an error when
	// the operator must change it somewhere else.
	secret func(k *kube, values *chartValues) (string, error)
	group  keyGroup
	// interruption says what stops working while the workloads restart.
	interruption string
}

func rotations() []rotation {
	generated := func(k *kube, values *chartValues) (string, error) {
		if custom := values.Advanced.Secrets.GeneratedSecret; custom != "" {
			return "", fmt.Errorf("%w: Secret %s (advanced.secrets.generatedSecret) is yours. Change the key where you keep it, then restart the workloads that nullify selfhosted secrets list names", ErrInvalidOption, custom)
		}
		return name(k.release, "generated"), nil
	}
	return []rotation{
		{name: "sandbox-guest-key", key: guestKey, secret: generated, group: randomKey(guestKey, 48, alphanumeric),
			interruption: "Sandboxes that run now lose their connection, and their runs fail."},
		{name: "task-token-key", key: "task-token-key", secret: generated, group: randomKey("task-token-key", 48, alphanumeric),
			interruption: "Tasks that run now cannot report their result, and their steps fail or time out."},
		{name: "ai-gateway-jwt-secret", key: "ai-gateway-jwt-secret", secret: generated, group: randomKey("ai-gateway-jwt-secret", 48, alphanumeric),
			interruption: "Coding agents that run now lose their access to the AI models and sign in again."},
		{name: "job-token-key", key: "job-token-key", secret: generated, group: randomKey("job-token-key", 48, alphanumeric),
			interruption: "Open web sessions end when the browser renews them, and people sign in again. With the default settings, this takes at most 1 hour. The settings accessTokenTTL, outageLimit and uncheckedTTL of advanced.identity.session change this time. The API refuses the calls of the Jobs that run now, so they fail. A Job that starts before all workloads have the new key can fail too."},
		{name: "gitmirror-signing-key", key: "gitmirror-signing-key", secret: generated, group: randomKey("gitmirror-signing-key", 64, alphanumeric),
			interruption: "Clones through the git mirror fail until all of these workloads have the new key. Jobs that run now cannot clone through it until they end."},
		{name: "oidc-client-secret", key: "oidc-client-secret", group: randomKey("oidc-client-secret", 40, alphanumeric),
			secret: func(k *kube, values *chartValues) (string, error) {
				if custom := values.Identity.ClientSecretSecret; custom != "" || values.Identity.Mode != "dex" {
					return "", fmt.Errorf("%w: your identity provider has this secret. Make a new one there, then write it to Secret %s and restart the api Deployment", ErrInvalidOption, firstNonEmpty(custom, "of identity.clientSecretSecret"))
				}
				return generated(k, values)
			},
			interruption: "Nobody can sign in, and a sign-in session can fail to renew, until both the API and Dex have the new secret. The other workloads in the list only mount this Secret, and restart too: tasks and scans that run can start again."},
		{name: "grafana-admin-password", key: "admin-password", group: randomKey("admin-password", 32, alphanumeric),
			secret: func(k *kube, values *chartValues) (string, error) {
				if values.Observability.Mode != "bundled" {
					return "", fmt.Errorf("%w: the release has no bundled Grafana (observability.mode is %s)", ErrInvalidOption, values.Observability.Mode)
				}
				if custom := values.Advanced.Observability.Bundled.Grafana.AdminSecret; custom != "" {
					return "", fmt.Errorf("%w: Secret %s (advanced.observability.bundled.grafana.adminSecret) is yours. Change the key where you keep it, then restart the Grafana Deployment", ErrInvalidOption, custom)
				}
				return name(k.release, "grafana"), nil
			},
			interruption: "Grafana does not answer while it restarts. It loses the users, silences and dashboards that people made in its own pages."},
	}
}

// SecretRotation is the result of secrets rotate, without a value.
type SecretRotation struct {
	Apply        bool     `json:"apply"`
	Name         string   `json:"name"`
	Secret       string   `json:"secret"`
	Key          string   `json:"key"`
	Restarts     []string `json:"restarts"`
	Interruption string   `json:"interruption"`
}

func secretsRotateCommand(s *settings) *cobra.Command {
	var names, lines []string
	for _, r := range rotations() {
		names = append(names, r.name)
		lines = append(lines, fmt.Sprintf("  %-23s %s", r.name, r.interruption))
	}
	var apply bool
	cmd := &cobra.Command{
		Use:   "rotate <name>",
		Short: "Give one Secret key of the release a new random value and restart what reads it",
		Long: "secrets rotate writes a new random value and restarts the workloads that read it. Without --apply it prints\n" +
			"them and changes nothing. It never prints a value. The old value stops working when the workloads restart:\n" +
			"do it at a quiet time. When a workload does not start with the new value, the command writes the old one\n" +
			"again and restarts them again. If the command itself is stopped, run it again.\n\n" +
			"What each one interrupts:\n" + strings.Join(lines, "\n") + "\n\n" +
			"It refuses the keys that encrypt stored data: secrets list names them. For an AI key, use config set. For\n" +
			"the webhook secret of the GitHub App, use github repair --rotate-webhook-secret. A backup has the old\n" +
			"values: make a new one afterwards.",
		Example: "  nullify selfhosted secrets rotate job-token-key\n" +
			"  nullify selfhosted secrets rotate job-token-key --apply",
		Args:      cobra.ExactArgs(1),
		ValidArgs: names,
		RunE: func(cmd *cobra.Command, args []string) error {
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			return rotateSecret(cmd.Context(), cmd, k, args[0], apply, s.timeoutValue())
		},
	}
	cmd.Flags().BoolVar(&apply, "apply", false, "write the new value and restart the workloads (default: preview only)")
	return cmd
}

func findRotation(name string) (rotation, error) {
	if slices.Contains(encryptionKeys, name) {
		return rotation{}, fmt.Errorf("%w: %s. %s", ErrInvalidOption, name, encryptionKeysNote)
	}
	var names []string
	for _, r := range rotations() {
		if r.name == name {
			return r, nil
		}
		names = append(names, r.name)
	}
	return rotation{}, fmt.Errorf("%w: secrets rotate does not change %q. It changes %s", ErrInvalidOption, name, strings.Join(names, ", "))
}

// rotateSecret writes a new value and restarts its readers. When a reader does
// not start, or a signal stops the run, the earlier value comes back.
func rotateSecret(ctx context.Context, cmd *cobra.Command, k *kube, name string, apply bool, timeout string) error {
	r, err := findRotation(name)
	if err != nil {
		return err
	}
	if _, err := runningRevisions(ctx, k); err != nil {
		return err
	}
	values, _, err := installedValues(ctx, k)
	if err != nil {
		return err
	}
	secret, err := r.secret(k, values)
	if err != nil {
		return err
	}
	current, data, _, err := readSecret(ctx, k, secret)
	if err != nil {
		return err
	}
	if err := refuseManagedSecret(current, k.release, secret, []string{r.key}); err != nil {
		return err
	}
	if len(data[r.key]) == 0 {
		return fmt.Errorf("%w: Secret %s has no key %s. nullify selfhosted secrets init --apply makes it", ErrSecretIncomplete, secret, r.key)
	}
	readers, err := keyReaders(ctx, k, secret, r.key)
	if err != nil {
		return err
	}
	if len(readers) == 0 {
		return fmt.Errorf("%w: no workload of release %s reads key %s of Secret %s, so a new value changes nothing", ErrInvalidOption, k.release, r.key, secret)
	}
	result := SecretRotation{Apply: apply, Name: r.name, Secret: secret, Key: r.key, Restarts: readers, Interruption: r.interruption}
	if !apply {
		return emit(cmd, result, func(w io.Writer) error {
			_, err := fmt.Fprintf(w, "Would write a new value to key %s of Secret %s and restart %s.\n%s\nPreview only: nothing changed. Run the same command with --apply.\n",
				r.key, secret, strings.Join(readers, ", "), r.interruption)
			return err
		})
	}

	if err := applyRotation(ctx, k, r, secret, readers, timeout); err != nil {
		return err
	}
	return emit(cmd, result, func(w io.Writer) error {
		_, err := fmt.Fprintf(w, "Key %s of Secret %s has a new value, and %s read it. Make a new backup: nullify selfhosted backup\n", r.key, secret, strings.Join(readers, ", "))
		return err
	})
}

// applyRotation writes the new value and restarts the readers while it holds
// the maintenance Lease, so that no upgrade, restore or other rotation starts
// at the same time.
func applyRotation(ctx context.Context, k *kube, r rotation, secret string, readers []string, timeout string) error {
	if err := refuseUnfinished(ctx, k); err != nil {
		return err
	}
	if err := checkHelmNotPending(ctx, k); err != nil {
		return err
	}
	holder := newHolder()
	if _, err := acquireLease(ctx, k, holder, operationRotate, time.Now(), ""); err != nil {
		return err
	}
	sig := catchSignals(ctx, k.stderr, operationRotate)
	defer sig.stop()

	var snapshots []secretSnapshot
	err := runHeld(sig, k, holder, operationRotate, func(ctx context.Context) error {
		added, err := r.group.make(nil)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: %s\n", r.interruption)
		if snapshots, err = writeSecretKeys(ctx, k, []secretWrite{{name: secret, data: added}}, nil); err != nil {
			return err
		}
		return restartReaders(ctx, k, readers, timeout)
	})
	if errors.Is(err, ErrLeaseLost) {
		return fmt.Errorf("%w. Run nullify selfhosted secrets rotate %s --apply again when the other run ended: the workloads can have different values", err, r.name)
	}
	if err != nil && len(snapshots) > 0 {
		err = undoRotation(sig.cleanup, k, r, snapshots, readers, err)
	}
	return errors.Join(err, freeLock(sig.cleanup, k, holder, operationRotate))
}

// undoRotation writes the earlier value again after the failure cause, and
// restarts the readers.
func undoRotation(ctx context.Context, k *kube, r rotation, snapshots []secretSnapshot, readers []string, cause error) error {
	again := fmt.Errorf("the workloads can have different values: run nullify selfhosted secrets rotate %s --apply again", r.name)
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: writing the earlier value again and restarting %s. Wait for the end. If you stop it, free the lock with nullify selfhosted maintenance unlock --force, then run nullify selfhosted secrets rotate %s --apply again\n",
		strings.Join(readers, ", "), r.name)

	restored, err := restoreSecretKeys(ctx, k, snapshots)
	if err != nil {
		return errors.Join(cause, err, again)
	}
	if err := restartReaders(ctx, k, readers, cleanupRolloutLimit.String()); err != nil {
		return errors.Join(fmt.Errorf("%w.%s", cause, restored), fmt.Errorf("the restart with the earlier value failed too: %w", err), again)
	}
	return fmt.Errorf("%w.%s The workloads run with it", cause, restored)
}

// restartReaders restarts the workloads together, so that the time in which
// they have different values is short, and waits for each.
func restartReaders(ctx context.Context, k *kube, readers []string, timeout string) error {
	if _, err := k.kubectlIn(ctx, append([]string{"rollout", "restart"}, readers...)...); err != nil {
		return fmt.Errorf("restart %s: %w", strings.Join(readers, ", "), err)
	}
	for _, reader := range readers {
		if _, err := k.kubectlIn(ctx, "rollout", "status", reader, "--timeout="+timeout); err != nil {
			return fmt.Errorf("%s did not become ready: %w. nullify selfhosted diagnose shows why. For a worker of an old build that no run needs, see nullify selfhosted doctor --drain-workers", reader, err)
		}
	}
	return nil
}

// keyReaders returns the Deployments and StatefulSets of the release that read
// key of secret, as kind/name: one that names the key, and one that takes the
// whole Secret. It reads the cluster, because the manifest of the release does
// not have the workers of older builds that still run.
func keyReaders(ctx context.Context, k *kube, secret, key string) ([]string, error) {
	return matchingWorkloads(ctx, k, func(template map[string]any) bool { return readsKey(template, secret, key) })
}

// matchingWorkloads returns the Deployments and StatefulSets of the release, as
// kind/name, whose Pod template match reports.
func matchingWorkloads(ctx context.Context, k *kube, match func(template map[string]any) bool) ([]string, error) {
	var workloads struct {
		Items []struct {
			Kind     string `json:"kind"`
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
			Spec struct {
				Template map[string]any `json:"template"`
			} `json:"spec"`
		} `json:"items"`
	}
	if err := k.getJSON(ctx, &workloads, "deployments,statefulsets", "--selector", releaseSelector(k.release)); err != nil {
		return nil, fmt.Errorf("read the workloads of release %s: %w", k.release, err)
	}
	var matching []string
	for _, workload := range workloads.Items {
		if match(workload.Spec.Template) {
			matching = append(matching, strings.ToLower(workload.Kind)+"/"+workload.Metadata.Name)
		}
	}
	slices.Sort(matching)
	return matching, nil
}

// refuseManagedSecret fails when another tool writes the Secret secret, which
// would write the old values of keys again. It passes for a Secret that does not
// exist.
func refuseManagedSecret(current clusterSecret, release, secret string, keys []string) error {
	writer := current.writer(release)
	if writer == "" {
		return nil
	}
	return fmt.Errorf("%w: %s manages Secret %s and would write the old value again. Change key %s there, then restart the workloads that nullify selfhosted secrets list names", ErrInvalidOption, writer, secret, strings.Join(keys, ", "))
}

// writer names what writes the Secret from another place, and would write the
// old value again, or is empty for a Secret of release.
func (s clusterSecret) writer(release string) string {
	if owners := s.Metadata.OwnerReferences; len(owners) > 0 {
		return owners[0].Kind + " " + owners[0].Name
	}
	if owner := releaseOwnerFromMetadata(s.Metadata.Labels, s.Metadata.Annotations); owner.IsGitOps() {
		return owner.String()
	}
	_, synced := s.Metadata.Annotations["reconcile.external-secrets.io/data-hash"]
	switch {
	case synced || s.Metadata.Labels["reconcile.external-secrets.io/managed"] == "true":
		return "External Secrets Operator"
	case s.Metadata.Labels["secrets-store.csi.k8s.io/managed"] == "true":
		return "the Secrets Store CSI driver"
	}
	owner := s.Metadata.Annotations["meta.helm.sh/release-name"]
	switch manager := s.Metadata.Labels["app.kubernetes.io/managed-by"]; {
	case owner != "" && owner != release:
		return "Helm release " + owner
	case manager != cliManager && manager != "Helm":
		return manager
	}
	return ""
}

func readsKey(value any, secret, key string) bool {
	switch value := value.(type) {
	case []any:
		return slices.ContainsFunc(value, func(item any) bool { return readsKey(item, secret, key) })
	case map[string]any:
		for field, child := range value {
			source, _ := child.(map[string]any)
			named := source["name"] == secret || source["secretName"] == secret
			if named && (field == "secret" || field == "secretRef" || field == "secretKeyRef") && sourceHasKey(source, key) {
				return true
			}
			if readsKey(child, secret, key) {
				return true
			}
		}
	}
	return false
}

// sourceHasKey reports whether a reference to a Secret includes key. One with
// neither a key nor items takes each key.
func sourceHasKey(source map[string]any, key string) bool {
	if one, ok := source["key"]; ok {
		return one == key
	}
	items, _ := source["items"].([]any)
	return len(items) == 0 || slices.ContainsFunc(items, func(item any) bool {
		fields, _ := item.(map[string]any)
		return fields["key"] == key
	})
}
