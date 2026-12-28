package operator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"golang.org/x/term"
)

// confirmReleaseFlag adds --confirm-release, the value that confirms a change
// that cannot be undone without a prompt.
func confirmReleaseFlag(flags *pflag.FlagSet, value *string) {
	flags.StringVar(value, "confirm-release", "", "the value that the preview prints (<namespace>/<release>@<start of the namespace uid>), to confirm a change that cannot be undone without a prompt (--yes does not confirm it)")
}

// confirmation returns the value that confirms a change of this install that
// cannot be undone. Installs share the default names of the release and the
// namespace, so the value also has the start of the UID of the namespace, which
// differs between clusters and which a role of the namespace can read.
func (k *kube) confirmation(ctx context.Context) (string, error) {
	if k.confirmValue != "" {
		return k.confirmValue, nil
	}
	out, err := k.kubectl(ctx, "get", "namespace", k.namespace, "--ignore-not-found", "--request-timeout", "30s", "--output", "jsonpath={.metadata.uid}")
	if err != nil {
		return "", fmt.Errorf("read the uid of namespace %s in cluster context %s, which confirms a change that cannot be undone (your account needs get on this namespace, as in the role view): %w",
			k.namespace, k.context, unreachable(err))
	}
	id := strings.TrimSpace(string(out))
	if id == "" {
		return "", fmt.Errorf("%w: %s in cluster context %s. Nothing changed. Check --namespace and --kube-context. To restore into a new cluster, make the namespace first: kubectl%s create namespace %s. Then run %s without --apply: the preview prints the value for --confirm-release",
			ErrNamespaceMissing, k.namespace, k.context, k.clusterFlags("--context"), k.namespace, k.command)
	}
	k.confirmValue = fmt.Sprintf("%s/%s@%.8s", k.namespace, k.release, id)
	return k.confirmValue, nil
}

// printConfirmation tells a preview reader which install the change is for
// and how to confirm it.
func (k *kube) printConfirmation(ctx context.Context, w io.Writer) error {
	value, err := k.confirmation(ctx)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "This is release %s in namespace %s of cluster context %s. To make the change, run the same command with --confirm-release %s --apply\n",
		k.release, k.namespace, k.context, value)
	return err
}

// printedFlags are the flags whose value commandLine prints: names, addresses of
// files and times, never a credential.
var printedFlags = append([]string{
	"admin-email", "admin-group", "ai-providers", "app-dir", "arch", "aws-role-arn", "azure-client-id", "azure-collection-url", "azure-devops-client-id", "azure-identity-tenant-id",
	"azure-organization-id", "azure-organization-name", "azure-storage-account", "azure-tenant-id", "backup", "backup-dir", "backup-recipient",
	"backup-recipient-new", "bitbucket-workspace-id", "bitbucket-workspace-name", "bucket-prefix", "ca-bundle",
	"chart", "connectivity", "customer", "dex-github-org", "dex-secret-name", "dir", "dist-url", "domain", "features", "file", "for", "from", "from-step", "gateway-parent", "gcp-service-account", "gcs-signer-email",
	"generated-secret", "github-app-id", "github-app-name", "github-app-slug", "github-base-url", "github-client-id", "github-org", "github-owner-id",
	"github-owner-type", "gitlab-group-id", "gitlab-group-name", "gitlab-oauth-client-id", "gitlab-signin-client-id", "host", "identity-mode",
	"image-pull-secret", "image-registry", "ingress-class", "ingress-mode", "ingress-peer-cidrs", "ingress-peer-namespace", "install",
	"install-key-file", "jobs-namespace", "keys-secret", "kube-api-cidrs", "kube-context", "kubeconfig", "license", "license-file", "license-secret",
	"listen", "log-lines", "model-fast", "model-large", "model-small", "model-standard", "name", "namespace", "object-store-auth", "object-store-cidr", "object-store-mode",
	"object-store-provider", "object-store-region", "observability-mode", "oidc-client-id", "oidc-issuer", "org", "output", "package-mirror-cargo", "package-mirror-composer", "package-mirror-go",
	"package-mirror-maven", "package-mirror-npm", "package-mirror-nuget", "package-mirror-pypi", "package-mirror-rubygems", "page-file", "plane", "platform", "point-in-time",
	"postgres-auth", "postgres-aws-region", "postgres-ca-file", "postgres-host", "postgres-master-user", "postgres-mode", "postgres-owner-user",
	"postgres-port", "postgres-provider", "postgres-ssl-mode", "private-ca-file", "private-cidrs", "public-github-token-secret", "recipient", "region", "release", "release-cache", "release-key-file",
	"replace-installation", "sandbox-dns-ip", "sandbox-runtime-class", "sandbox-security-group-ids", "sbom-image-mirror", "scm", "scm-ca-file",
	"scm-cidrs", "scm-host", "secret", "secret-name", "secrets-key", "service-account", "since", "stamp", "tail", "temporal-address", "tenant", "test-timeout", "timeout", "tls-issuer",
	"tls-mode", "to", "tool", "values", "values-output", "version", "vulndb-bundle-version", "wait-browser", "wait-install", "watch", "webhook-allow-from",
	"webhook-host", "webhook-ingress-class", "webhooks",
}, printedAIFlags()...)

// printedAIFlags are the flags of the AI providers that hold no credential. A
// mistake in the headers can hold one.
func printedAIFlags() []string {
	var names []string
	for id, kind := range aiKinds {
		for _, q := range (&answers{}).aiQuestions(aiKindID(id)) {
			if q.flag != kind.flag("headers") {
				names = append(names, q.flag)
			}
		}
	}
	return names
}

// urlPattern matches the address of a server in a text.
var urlPattern = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^\s"'<>]+`)

// withoutURLSecrets removes the user info, the query and the fragment of each
// URL in text, which can hold a credential or a signature.
func withoutURLSecrets(text string) string {
	return urlPattern.ReplaceAllStringFunc(text, func(address string) string {
		scheme, rest, _ := strings.Cut(address, "://")
		rest = rest[:strings.IndexAny(rest+"?", "?#")]
		host, path, found := strings.Cut(rest, "/")
		host = host[strings.LastIndex(host, "@")+1:]
		if found {
			host += "/"
		}
		return scheme + "://" + host + path
	})
}

// urlSafeError is an error whose text has no credential of a URL.
type urlSafeError struct{ err error }

func (e urlSafeError) Error() string { return withoutURLSecrets(e.err.Error()) }

func (e urlSafeError) Unwrap() error { return e.err }

// hiddenValue stands for a value that commandLine does not print.
const hiddenValue = "<value>"

// commandLine returns command with the flags that the operator gave, quoted for
// a shell. It leaves out --confirm-release and the flags of without. It prints the
// values of printedFlags and of switches, the references of secret flags and the
// key of a --set, and hides every other value, which can be a credential.
func commandLine(command string, flags *pflag.FlagSet, without ...string) string {
	words := []string{command}
	flags.Visit(func(flag *pflag.Flag) {
		values := []string{flag.Value.String()}
		if list, ok := flag.Value.(pflag.SliceValue); ok {
			values = list.GetSlice()
		}
		for _, value := range values {
			switch {
			case flag.Name == "confirm-release", slices.Contains(without, flag.Name):
			case flag.Name == "set" && strings.Contains(value, "="):
				key, _, _ := strings.Cut(value, "=")
				words = append(words, "--set", shellWord(key+"="+hiddenValue))
			case flag.Value.Type() == "bool" && value == "true":
				words = append(words, "--"+flag.Name)
			case flag.Value.Type() == "bool":
				words = append(words, "--"+flag.Name+"="+value)
			case slices.Contains(printedFlags, flag.Name), flag.Annotations[annotationSecret] != nil && isSecretReference(value):
				words = append(words, "--"+flag.Name, shellWord(withoutURLSecrets(value)))
			default:
				words = append(words, "--"+flag.Name, shellWord(hiddenValue))
			}
		}
	})
	return strings.Join(words, " ")
}

// repeatFlags returns the flags of names that the operator gave, as commandLine
// prints them.
func repeatFlags(flags *pflag.FlagSet, names ...string) string {
	var without []string
	flags.Visit(func(flag *pflag.Flag) {
		if !slices.Contains(names, flag.Name) {
			without = append(without, flag.Name)
		}
	})
	return commandLine("", flags, without...)
}

// fullPaths gives the flags of names the full path of the file or folder that
// they name, so that a command which prints them works in every folder.
func fullPaths(flags *pflag.FlagSet, names ...string) error {
	for _, name := range names {
		flag := flags.Lookup(name)
		if flag == nil || !flag.Changed {
			continue
		}
		if list, ok := flag.Value.(pflag.SliceValue); ok {
			paths := list.GetSlice()
			for i, path := range paths {
				paths[i] = fullPath(path)
			}
			if err := list.Replace(paths); err != nil {
				return fmt.Errorf("set --%s: %w", name, err)
			}
			continue
		}
		if err := flag.Value.Set(fullPath(flag.Value.String())); err != nil {
			return fmt.Errorf("set --%s: %w", name, err)
		}
	}
	return nil
}

// fullPath returns the full path of a file or folder that exists, and every
// other text as it is, for example an OCI reference.
func fullPath(path string) string {
	if _, err := os.Stat(path); err != nil {
		return path
	}
	full, err := filepath.Abs(path)
	if err != nil {
		return path
	}
	return full
}

// noTerminal reports a standard input that is not a terminal: nobody can
// answer a prompt there.
func noTerminal(in io.Reader) bool {
	file, ok := in.(*os.File)
	return ok && !term.IsTerminal(int(file.Fd()))
}

// refuseUnconfirmed refuses a change that cannot be undone when no person can
// confirm it and --confirm-release does not name this install. The refusal of
// the release name, which earlier versions accepted, gives the new command.
// Every other refusal names the preview, which shows what the change does and
// to which cluster.
func refuseUnconfirmed(ctx context.Context, k *kube, in io.Reader, yes bool, given, what string) error {
	want, err := k.confirmation(ctx)
	if err != nil {
		return err
	}
	target := fmt.Sprintf("release %s in namespace %s of cluster context %s", k.release, k.namespace, k.context)
	preview := fmt.Sprintf("Run %s with the same flags and without --apply: the preview shows what changes and prints the value for --confirm-release. Nothing changed", k.command)
	switch {
	case given == want:
		return nil
	case given == k.release:
		return fmt.Errorf("%w: --confirm-release %s is no longer enough, because most installs share the release name. The value now names one install, here %s. Nothing changed. "+
			"If you mean this install, run: %s --confirm-release %s", ErrInvalidOption, given, target, k.commandLine, want)
	case given != "":
		return fmt.Errorf("%w: --confirm-release %q does not confirm a change of %s. %s", ErrInvalidOption, given, target, preview)
	case yes, noTerminal(in):
		return fmt.Errorf("%w. %s. This is %s, and --yes does not confirm it. %s", ErrNotConfirmable, strings.TrimSuffix(what, "."), target, preview)
	}
	return nil
}

// confirmDestructive asks for the confirmation value of the install before a
// change that cannot be undone. --confirm-release with that value confirms
// it; --yes does not. Without the flag it reads the value from the terminal.
func confirmDestructive(ctx context.Context, k *kube, in io.Reader, yes bool, given, what string) error {
	if err := refuseUnconfirmed(ctx, k, in, yes, given, what); err != nil || given != "" {
		return err
	}
	want, err := k.confirmation(ctx)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(k.stderr, "%s. This is release %s in namespace %s of cluster context %s. Type %s to continue: ", strings.TrimSuffix(what, "."), k.release, k.namespace, k.context, want)
	if err := confirm(in, want); err != nil {
		if errors.Is(err, ErrNotConfirmed) {
			return fmt.Errorf("%w: the typed text is not the value of the prompt; nothing changed", err)
		}
		return err
	}
	return nil
}

// destructiveKube is kube for a command that can delete data. It refuses a
// cluster that only the saved install profile selects while the kubeconfig
// points at another context: the operator can be looking at one cluster and
// change the other.
func (s *settings) destructiveKube(cmd *cobra.Command) (*kube, error) {
	k, err := s.kube(cmd)
	if err != nil || s.profileContext == "" {
		return k, err
	}
	kubeconfig := *k
	kubeconfig.context = ""
	current, err := kubeconfig.contextName(cmd.Context())
	if err != nil {
		if strings.Contains(err.Error(), "current-context is not set") {
			return k, nil
		}
		return nil, fmt.Errorf("read the current context of the kubeconfig: %w", err)
	}
	if current != s.profileContext {
		return nil, fmt.Errorf("%w: install profile %s is on context %s, but the current context is %s. Nothing changed. Name the cluster of this command with --kube-context",
			ErrClusterMismatch, s.g.profile.Name, s.profileContext, current)
	}
	return k, nil
}
