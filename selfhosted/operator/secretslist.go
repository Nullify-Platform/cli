package operator

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

// SecretUse is a Secret of the release namespace, without its values.
type SecretUse struct {
	Name string `json:"name"`
	// Missing is true for a Secret that an object of the release needs and
	// that the namespace does not have.
	Missing bool       `json:"missing,omitempty"`
	Keys    []string   `json:"keys,omitempty"`
	Created *time.Time `json:"created,omitempty"`
	// Changed is the last write to the Secret, its labels included.
	Changed *time.Time `json:"changed,omitempty"`
	// UsedBy are the objects of the release that name the Secret, as
	// kind/name.
	UsedBy []string `json:"usedBy"`
}

// secretsTemplate prints the name, the release, the creation, the writes and
// the key names of each Secret. It prints no value.
const secretsTemplate = `{{range .items}}{{.metadata.name}}{{"\t"}}{{with .metadata.labels}}{{index . "app.kubernetes.io/instance"}}{{end}}{{"\t"}}{{.metadata.creationTimestamp}}` +
	`{{"\t"}}{{range .metadata.managedFields}}{{.time}} {{end}}{{"\t"}}{{range $key, $value := .data}}{{$key}} {{end}}{{"\n"}}{{end}}`

func secretsListCommand(s *settings) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List the Secrets of the release: their keys, their age and what uses them",
		Long: "secrets list shows each Secret of the release namespace that an object of the release names, or that has\n" +
			"the label of the release: the names of its keys, the last change and the objects that use it. It never\n" +
			"prints a value, and it changes nothing. CHANGED counts each write, also one to the labels.",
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

// listSecrets reads the Secrets of the release namespace, without their
// values, and the objects of the release that name them.
func listSecrets(ctx context.Context, k *kube) ([]SecretUse, error) {
	if installed, err := k.releaseInstalled(ctx); err != nil {
		return nil, err
	} else if !installed {
		return nil, fmt.Errorf("%w: %s in namespace %s", ErrReleaseMissing, k.release, k.namespace)
	}
	users := map[string]*secretUsers{}
	for _, part := range []string{"manifest", "hooks"} {
		manifest, err := k.helm(ctx, "get", part, k.release)
		if err != nil {
			return nil, fmt.Errorf("read the %s of release %s: %w", part, k.release, err)
		}
		if err := addSecretUsers(users, manifest, k.namespace); err != nil {
			return nil, err
		}
	}
	out, err := k.kubectlIn(ctx, "get", "secrets", "--field-selector", "type!=helm.sh/release.v1", "--output", "go-template="+secretsTemplate)
	if err != nil {
		return nil, fmt.Errorf("list the Secrets of namespace %s: %w", k.namespace, err)
	}

	secrets := []SecretUse{}
	for line := range strings.Lines(string(out)) {
		fields := strings.Split(strings.TrimSuffix(line, "\n"), "\t")
		if len(fields) != 5 {
			return nil, fmt.Errorf("%w: kubectl printed a Secret with %d fields", ErrCommand, len(fields))
		}
		secret := SecretUse{Name: fields[0], Keys: strings.Fields(fields[4]), UsedBy: []string{}}
		if used := users[secret.Name]; used != nil {
			secret.UsedBy = used.objects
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
		if used.required {
			secrets = append(secrets, SecretUse{Name: name, Missing: true, UsedBy: used.objects})
		}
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

// addSecretUsers adds to users the objects of a manifest that name a Secret of
// namespace.
func addSecretUsers(users map[string]*secretUsers, manifest []byte, namespace string) error {
	decoder := yaml.NewDecoder(bytes.NewReader(manifest))
	for {
		var object map[string]any
		err := decoder.Decode(&object)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("decode the manifest of the release: %w", err)
		}
		metadata, _ := object["metadata"].(map[string]any)
		if in, _ := metadata["namespace"].(string); in != "" && in != namespace {
			continue
		}
		user := fmt.Sprintf("%v/%v", object["kind"], metadata["name"])
		secretRefs("", object, func(name string, optional bool) {
			used := users[name]
			if used == nil {
				used = &secretUsers{}
				users[name] = used
			}
			used.required = used.required || !optional
			if !slices.Contains(used.objects, user) {
				used.objects = append(used.objects, user)
				slices.Sort(used.objects)
			}
		})
	}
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
	_, _ = fmt.Fprintln(tw, "SECRET\tCHANGED\tKEYS\tUSED BY")
	for _, secret := range secrets {
		changed := "unknown"
		if secret.Missing {
			changed = "not in the namespace"
		} else if secret.Changed != nil {
			changed = fmt.Sprintf("%s (%d days)", secret.Changed.Format(time.DateOnly), int(now.Sub(*secret.Changed).Hours()/24))
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", secret.Name, changed, short(secret.Keys, "-"), short(secret.UsedBy, "no object of the release"))
	}
	if err := tw.Flush(); err != nil {
		return fmt.Errorf("print the Secrets: %w", err)
	}
	return nil
}
