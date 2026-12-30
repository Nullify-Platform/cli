package operator

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
)

// SecretUse is a Secret of the release, without its values.
type SecretUse struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	// Missing is true for a Secret that an object of the release names and
	// that the namespace does not have. Optional is true when each object
	// starts without it.
	Missing  bool     `json:"missing,omitempty"`
	Optional bool     `json:"optional,omitempty"`
	Keys     []string `json:"keys,omitempty"`
	// EncryptionKeys are the Keys that encrypt stored data. A new value of one
	// of them alone makes that data unreadable.
	EncryptionKeys []string   `json:"encryptionKeys,omitempty"`
	Created        *time.Time `json:"created,omitempty"`
	// Changed is the last write to the Secret, its labels included.
	Changed *time.Time `json:"changed,omitempty"`
	// UsedBy are the objects that name the Secret or own it, as kind/name.
	UsedBy []string `json:"usedBy"`
}

// secretsTemplate prints the name, the release, the creation, the writes, the
// key names and the owners of each Secret. It prints no value.
const secretsTemplate = `{{range .items}}{{.metadata.name}}{{"\t"}}{{with .metadata.labels}}{{index . "app.kubernetes.io/instance"}}{{end}}{{"\t"}}{{.metadata.creationTimestamp}}` +
	`{{"\t"}}{{range .metadata.managedFields}}{{.time}} {{end}}{{"\t"}}{{range $key, $value := .data}}{{$key}} {{end}}{{"\t"}}{{range .metadata.ownerReferences}}{{.kind}}/{{.name}} {{end}}{{"\n"}}{{end}}`

// encryptionKeysNote tells how the encryption keys change.
const encryptionKeysNote = "These keys encrypt stored data. Do not replace them in the Secret: the stored credentials could not be read again. How to change them: https://docs.nullify.ai/self-hosted/object-storage-and-keys"

func secretsListCommand(s *settings) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List the Secrets of the release: their keys, their age and what uses them",
		Long: "secrets list shows each Secret that an object of the release names, or that has the label of the release:\n" +
			"the names of its keys, the last change and the objects that use it. It reads the namespaces of the release,\n" +
			"with the one of the Jobs. It never prints a value, and it changes nothing. CHANGED counts each write, also\n" +
			"one to the labels. The keys that encrypt stored data are named below the table: do not replace them.",
		Example: "  nullify selfhosted secrets list\n" +
			"  nullify selfhosted secrets list --output json",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			secrets, err := listSecrets(cmd.Context(), k)
			if err != nil {
				return err
			}
			return emit(cmd, secrets, func(w io.Writer) error { return printSecrets(w, secrets, time.Now()) })
		},
	}
}

// listSecrets reads the Secrets of the namespaces of the release, without their
// values, and the objects of the release that name them.
func listSecrets(ctx context.Context, k *kube) ([]SecretUse, error) {
	revisions, err := runningRevisions(ctx, k)
	if err != nil {
		return nil, err
	}
	users := map[string]map[string]*secretUsers{k.namespace: {}}
	var wrappingSecrets []string
	if len(revisions) == 0 {
		values, _, err := installedValues(ctx, k)
		if err != nil {
			return nil, err
		}
		wrappingSecrets = append(wrappingSecrets, values.Advanced.Keys.ExistingSecret)
		if err := addLiveSecretUsers(ctx, k.withJobs(values), users); err != nil {
			return nil, err
		}
	}
	for _, revision := range revisions {
		values, _, err := revisionValues(ctx, k, "--revision", strconv.Itoa(revision))
		if err != nil {
			return nil, err
		}
		wrappingSecrets = append(wrappingSecrets, values.Advanced.Keys.ExistingSecret)
		for _, part := range []string{"manifest", "hooks"} {
			manifest, err := k.helm(ctx, "get", part, k.release, "--revision", strconv.Itoa(revision))
			if err != nil {
				return nil, fmt.Errorf("read the %s of release %s: %w", part, k.release, err)
			}
			if err := addSecretUsers(users, manifest, k.namespace); err != nil {
				return nil, err
			}
		}
	}

	secrets := []SecretUse{}
	for _, namespace := range sortedKeys(users) {
		in := *k
		in.namespace = namespace
		found, err := namespaceSecrets(ctx, &in, users[namespace])
		if err != nil {
			return nil, err
		}
		secrets = append(secrets, found...)
	}
	for i := range secrets {
		secrets[i].EncryptionKeys = secrets[i].encryptionKeys(wrappingSecrets)
	}
	return secrets, nil
}

// encryptionKeys returns the keys that encrypt stored data. The wrappingSecrets,
// which advanced.keys.existingSecret names, hold only wrapping keys, with names
// of the operator.
func (s SecretUse) encryptionKeys(wrappingSecrets []string) []string {
	if slices.Contains(wrappingSecrets, s.Name) {
		return s.Keys
	}
	var keys []string
	for _, key := range s.Keys {
		if slices.Contains(encryptionKeys, key) {
			keys = append(keys, key)
		}
	}
	return keys
}

// runningRevisions returns the newest revision of the release and, when that one
// is not deployed, also the last one that was: its Pods can still run. It returns
// none for a release that helm does not know.
func runningRevisions(ctx context.Context, k *kube) ([]int, error) {
	record, err := k.installRecord(ctx)
	if err != nil {
		return nil, err
	}
	switch record {
	case recordFacts:
		return nil, nil
	case recordNone:
		return nil, fmt.Errorf("%w: %s in namespace %s", ErrReleaseMissing, k.release, k.namespace)
	}
	out, err := k.helm(ctx, "history", k.release, "--output", "json")
	if err != nil {
		return nil, fmt.Errorf("read the history of release %s: %w", k.release, err)
	}
	var history []struct {
		Revision int    `json:"revision"`
		Status   string `json:"status"`
	}
	if err := json.Unmarshal(out, &history); err != nil {
		return nil, fmt.Errorf("decode the history of release %s: %w", k.release, err)
	}
	if len(history) == 0 || history[len(history)-1].Status == "uninstalled" {
		return nil, fmt.Errorf("%w: %s in namespace %s", ErrReleaseMissing, k.release, k.namespace)
	}
	newest := history[len(history)-1]
	revisions := []int{newest.Revision}
	for _, earlier := range slices.Backward(history) {
		if newest.Status != "deployed" && earlier.Status == "deployed" {
			return append(revisions, earlier.Revision), nil
		}
	}
	return revisions, nil
}

// namespaceSecrets lists the Secrets of the namespace of k that users name, that
// have the label of the release, or that users name and that do not exist.
func namespaceSecrets(ctx context.Context, k *kube, users map[string]*secretUsers) ([]SecretUse, error) {
	out, err := k.kubectlIn(ctx, "get", "secrets", "--field-selector", "type!=helm.sh/release.v1", "--output", "go-template="+secretsTemplate)
	if err != nil {
		return nil, fmt.Errorf("list the Secrets of namespace %s: %w", k.namespace, err)
	}

	var secrets []SecretUse
	for line := range strings.Lines(string(out)) {
		fields := strings.Split(strings.TrimSuffix(line, "\n"), "\t")
		if len(fields) != 6 {
			return nil, fmt.Errorf("%w: kubectl printed a Secret with %d fields", ErrCommand, len(fields))
		}
		secret := SecretUse{Namespace: k.namespace, Name: fields[0], Keys: strings.Fields(fields[4]), UsedBy: strings.Fields(fields[5])}
		if used := users[secret.Name]; used != nil {
			secret.UsedBy = append(secret.UsedBy, used.objects...)
			delete(users, secret.Name)
		} else if fields[1] != k.release {
			continue
		}
		if created, err := time.Parse(time.RFC3339, fields[2]); err == nil {
			secret.Created, secret.Changed = &created, &created
		}
		for _, write := range strings.Fields(fields[3]) {
			if at, err := time.Parse(time.RFC3339, write); err == nil && (secret.Changed == nil || at.After(*secret.Changed)) {
				secret.Changed = &at
			}
		}
		secrets = append(secrets, secret)
	}
	for name, used := range users {
		secrets = append(secrets, SecretUse{Namespace: k.namespace, Name: name, Missing: true, Optional: !used.required, UsedBy: used.objects})
	}
	slices.SortFunc(secrets, func(a, b SecretUse) int { return strings.Compare(a.Name, b.Name) })
	return secrets, nil
}

// secretUsers are the objects that name one Secret. required is true when one of
// them does not start without it.
type secretUsers struct {
	objects  []string
	required bool
}

// addLiveSecretUsers adds to users the workloads of the cluster that name a
// Secret, for a release whose manifest helm does not have.
func addLiveSecretUsers(ctx context.Context, k *kube, users map[string]map[string]*secretUsers) error {
	var live struct {
		Items []json.RawMessage `json:"items"`
	}
	if err := k.getRelease(ctx, &live, "deployment,statefulset,daemonset,cronjob"); err != nil {
		return fmt.Errorf("read the workloads of release %s: %w", k.release, err)
	}
	for _, object := range live.Items {
		if err := addSecretUsers(users, object, k.namespace); err != nil {
			return err
		}
	}
	return nil
}

// addSecretUsers adds to users, by namespace and Secret, the objects of a
// manifest that name a Secret. A Secret or ConfigMap names none, and its values
// must not be read as names.
func addSecretUsers(users map[string]map[string]*secretUsers, manifest []byte, namespace string) error {
	objects, err := decodeManifest[map[string]any](string(manifest))
	if err != nil {
		return err
	}
	for _, object := range objects {
		if object["kind"] == "Secret" || object["kind"] == "ConfigMap" {
			continue
		}
		metadata, _ := object["metadata"].(map[string]any)
		in, _ := metadata["namespace"].(string)
		in = firstNonEmpty(in, namespace)
		user := fmt.Sprintf("%v/%v", object["kind"], metadata["name"])
		secretRefs("", object, func(name string, optional bool) {
			if users[in] == nil {
				users[in] = map[string]*secretUsers{}
			}
			used := users[in][name]
			if used == nil {
				used = &secretUsers{}
				users[in][name] = used
			}
			used.required = used.required || !optional
			if !slices.Contains(used.objects, user) {
				used.objects = append(used.objects, user)
				slices.Sort(used.objects)
			}
		})
	}
	return nil
}

// secretRefs calls add for each Secret that value names: in the environment,
// the volumes and the image pull Secrets of a Pod, in the TLS of an Ingress, and
// in the credentials of a PostgreSQL cluster. key is the field of value.
func secretRefs(key string, value any, add func(name string, optional bool)) {
	switch value := value.(type) {
	case []any:
		for _, item := range value {
			secretRefs(key, item, add)
		}
	case map[string]any:
		name, _ := value["name"].(string)
		_, hasKey := value["key"].(string)
		if !hasKey && key != "secret" && key != "imagePullSecrets" && !strings.HasSuffix(key, "ecretRef") && !strings.HasSuffix(key, "Secret") {
			name = ""
		}
		if inVolume, _ := value["secretName"].(string); inVolume != "" {
			name = inVolume
		}
		if name != "" && !strings.Contains(key, "onfigMap") {
			optional, _ := value["optional"].(bool)
			add(name, optional)
		}
		for child, item := range value {
			secretRefs(child, item, add)
		}
	}
}

// secretsListWidth is how many users and keys of a Secret the table names.
const secretsListWidth = 3

func printSecrets(w io.Writer, secrets []SecretUse, now time.Time) error {
	short := func(names []string, none string) string {
		if len(names) == 0 {
			return none
		}
		if len(names) > secretsListWidth {
			return fmt.Sprintf("%s and %d more", strings.Join(names[:secretsListWidth], ", "), len(names)-secretsListWidth)
		}
		return strings.Join(names, ", ")
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "NAMESPACE\tSECRET\tCHANGED\tKEYS\tUSED BY")
	for _, secret := range secrets {
		changed := "unknown"
		if secret.Missing && secret.Optional {
			changed = "not in the namespace (optional)"
		} else if secret.Missing {
			changed = "not in the namespace"
		} else if secret.Changed != nil {
			changed = fmt.Sprintf("%s (%d days)", secret.Changed.Format(time.DateOnly), int(now.Sub(*secret.Changed).Hours()/24))
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", secret.Namespace, secret.Name, changed, short(secret.Keys, "-"), short(secret.UsedBy, "not named in the manifest"))
	}
	if err := tw.Flush(); err != nil {
		return fmt.Errorf("print the Secrets: %w", err)
	}
	for _, secret := range secrets {
		if len(secret.EncryptionKeys) > 0 {
			_, _ = fmt.Fprintf(w, "\nEncryption keys in %s: %s. %s\n", secret.Name, strings.Join(secret.EncryptionKeys, ", "), encryptionKeysNote)
		}
	}
	return nil
}
