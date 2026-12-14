// Package deployment operates a self-hosted release with the customer's Kubernetes tools.
package deployment

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/instance"
	"github.com/nullify-platform/cli/internal/lib"
	"github.com/spf13/cobra"
)

type runner func(ctx context.Context, stdout, stderr io.Writer, program string, args ...string) error

func toolEnvironment(env []string) []string {
	return slices.DeleteFunc(env, func(entry string) bool {
		name, _, _ := strings.Cut(entry, "=")
		name = strings.ToUpper(name)
		return name == "NULLIFY_TOKEN" || name == "GITHUB_TOKEN" ||
			name == "HELM_NAMESPACE" || strings.HasPrefix(name, "HELM_KUBE")
	})
}

func execute(ctx context.Context, stdout, stderr io.Writer, program string, args ...string) error {
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.Env = toolEnvironment(os.Environ())
	if err := cmd.Run(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return fmt.Errorf("install %s on PATH (use the verified nullify-k8s binary from your release)", program)
		}
		return fmt.Errorf("%s %s: %w", program, args[0], err)
	}
	return nil
}

type target struct {
	context, namespace, release string
}

var dnsLabel = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)

type facts struct {
	PublicURL struct {
		API string `json:"api"`
	} `json:"publicURL"`
	Products []string `json:"products"`
	Billing  string   `json:"billingMode"`
	AI       string   `json:"aiMode"`
}

const kindTestURL = "http://localhost:18080/api"

func releaseURL(cmd *cobra.Command, resolveHost func(context.Context) (string, error)) (string, error) {
	if flag := cmd.Flags().Lookup("host"); flag != nil && flag.Changed && flag.Value.String() == kindTestURL {
		return kindTestURL, nil
	}
	host, err := resolveHost(cmd.Context())
	if err != nil {
		return "", err
	}
	if !instance.IsSelfHosted(host) {
		return "", errors.New("k8s requires a self-hosted API address such as --host https://nullify.example.com/api")
	}
	return instance.BaseURL(host), nil
}

func matchesReleaseURL(advertised, expected string) bool {
	if expected == kindTestURL {
		return advertised == kindTestURL
	}
	api, err := lib.SanitizeNullifyHost(advertised)
	return err == nil && strings.HasPrefix(advertised, "https://") && instance.BaseURL(api) == expected
}

func (t target) verify(cmd *cobra.Command, expected string, run runner) (facts, error) {
	if strings.TrimSpace(t.context) == "" {
		return facts{}, errors.New("choose --kube-context from kubectl config get-contexts")
	}
	if !dnsLabel.MatchString(t.namespace) || len(t.namespace) > 63 || !dnsLabel.MatchString(t.release) || len(t.release) > 53 {
		return facts{}, errors.New("use a Kubernetes namespace and Helm release name with lower-case letters, digits and hyphens")
	}

	var buf bytes.Buffer
	err := run(cmd.Context(), &buf, cmd.ErrOrStderr(), "kubectl", "get", "configmap", t.release+"-operator",
		"--context="+t.context, "--namespace="+t.namespace, "--request-timeout=30s", `-o=jsonpath={.data.facts\.json}`)
	if err != nil {
		return facts{}, fmt.Errorf("read the installed release in context %q, namespace %q: %w", t.context, t.namespace, err)
	}

	var f facts
	if err := json.Unmarshal(buf.Bytes(), &f); err != nil {
		return facts{}, fmt.Errorf("read facts.json in the operator ConfigMap: %w", err)
	}
	if !matchesReleaseURL(f.PublicURL.API, expected) {
		return facts{}, fmt.Errorf("release %q in context %q does not advertise %s, check --host, --namespace and --release", t.release, t.context, expected)
	}
	return f, nil
}

// NewCommand builds the commands for an installed Kubernetes release.
func NewCommand(resolveHost func(context.Context) (string, error)) *cobra.Command {
	return newCommand(resolveHost, execute)
}

func newCommand(resolveHost func(context.Context) (string, error), run runner) *cobra.Command {
	group := &cobra.Command{
		Use:     "k8s",
		Aliases: []string{"self-hosted"},
		Short:   "Check and update an installed self-hosted Kubernetes release",
		Long: "Use your Kubernetes credentials to manage the release that advertises the configured API URL.\n" +
			"Set KUBECONFIG if needed and specify --kube-context. Install kubectl, helm and the verified\n" +
			"nullify-k8s release binary on PATH. Only info works with kubectl alone.",
	}
	var t target
	flags := group.PersistentFlags()
	flags.StringVar(&t.context, "kube-context", "", "Kubernetes context of the installation (required)")
	flags.StringVar(&t.namespace, "namespace", "nullify", "Kubernetes namespace")
	flags.StringVar(&t.release, "release", "nullify", "Helm release")

	var inCluster bool
	var update updateOptions

	for name, description := range map[string]string{
		"info":           "Print enabled products and AI and billing modes as JSON",
		"doctor":         "Check cluster requirements, release configuration and installed workloads",
		"status":         "Show the release, Pods and migration Job",
		"health":         "Check the database, migrations, storage, AI providers and workers",
		"test":           "Run the release smoke test in the cluster",
		"support-bundle": "Write aggregate Pod health counts locally without logs or configuration",
		"update":         "Preview a chart update or apply it with a backup and health checks",
	} {
		child := &cobra.Command{Use: name, Short: description, Args: cobra.NoArgs}
		child.RunE = func(cmd *cobra.Command, _ []string) error {
			expected, err := releaseURL(cmd, resolveHost)
			if err != nil {
				return err
			}
			installed, err := t.verify(cmd, expected, run)
			if err != nil {
				return err
			}

			call := func(args ...string) error {
				args = append(args, "--kube-context="+t.context, "--namespace="+t.namespace, "--release="+t.release)
				return run(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr(), "nullify-k8s", args...)
			}
			switch name {
			case "info":
				return json.NewEncoder(cmd.OutOrStdout()).Encode(installed)
			case "doctor":
				if inCluster {
					return call("doctor", "--in-cluster")
				}
			case "test":
				return call("test", "--smoke")
			case "support-bundle":
				return call("support-bundle", "--summary-only")
			case "update":
				return update.run(cmd.ErrOrStderr(), call, func() error {
					_, err := t.verify(cmd, expected, run)
					return err
				})
			}
			return call(name)
		}
		switch name {
		case "doctor":
			child.Flags().BoolVar(&inCluster, "in-cluster", false, "Also probe dependencies from a temporary Pod and check object storage")
		case "update":
			child.Aliases = []string{"upgrade"}
			update.flags(child)
		}
		group.AddCommand(child)
	}
	return group
}

type updateOptions struct {
	chart, version, backupDir, recipient string
	values                               []string
	apply, skipDatabases                 bool
}

func (o *updateOptions) flags(cmd *cobra.Command) {
	cmd.Example = "  nullify k8s update --kube-context prod --chart ./nullify-1.2.3.tgz\n" +
		"  nullify k8s update --kube-context prod --chart oci://registry.example.com/nullify/charts/nullify --version 1.2.3 --apply --backup-dir ./backup --backup-recipient ./cert.pem"
	f := cmd.Flags()
	f.StringVar(&o.chart, "chart", "", "Verified chart directory, archive or OCI reference (required)")
	f.StringVar(&o.version, "version", "", "Exact OCI chart version, e.g. 1.2.3")
	f.StringArrayVarP(&o.values, "values", "f", nil, "Values file, repeatable (default reuses installed values)")
	f.BoolVar(&o.apply, "apply", false, "Back up, upgrade and verify the release. Migrations are forward only")
	f.StringVar(&o.backupDir, "backup-dir", "", "Empty backup directory on encrypted storage (required with --apply)")
	f.StringVar(&o.recipient, "backup-recipient", "", "PEM certificate to encrypt key Secrets (required with --apply)")
	f.BoolVar(&o.skipDatabases, "backup-skip-databases", false, "Skip database dumps if you have taken provider snapshots")
}

var ociPath = regexp.MustCompile(`^(/[a-z0-9][a-z0-9._-]*)+$`)
var releaseVersion = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

func (o updateOptions) arguments() ([]string, error) {
	args := []string{"upgrade"}
	if strings.HasPrefix(o.chart, "oci://") {
		u, err := url.Parse(o.chart)
		if err != nil || u.Hostname() == "" || u.User != nil || !ociPath.MatchString(u.Path) ||
			strings.ContainsAny(o.chart, "?#@%") || !releaseVersion.MatchString(o.version) {
			return nil, errors.New("use a credential-free OCI chart reference without a tag and specify --version x.y.z")
		}
		args = append(args, "--chart="+o.chart, "--version="+o.version)
	} else {
		if o.chart == "" || strings.Contains(o.chart, "://") || o.version != "" {
			return nil, errors.New("set --chart to a verified local chart or use oci:// with --version x.y.z")
		}
		path, err := filepath.Abs(o.chart)
		if err != nil {
			return nil, err
		}
		if _, err := os.Stat(path); err != nil {
			return nil, fmt.Errorf("read the local chart: %w", err)
		}
		args = append(args, "--chart="+path)
	}
	for _, file := range o.values {
		if strings.TrimSpace(file) == "" || file == "-" || strings.Contains(file, "://") {
			return nil, errors.New("--values requires a local file")
		}
		path, err := filepath.Abs(file)
		if err != nil {
			return nil, err
		}
		info, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("read the values file: %w", err)
		}
		if !info.Mode().IsRegular() || strings.ContainsAny(path, ",\"\r\n") {
			return nil, errors.New("--values requires a regular file with no commas, quotes or newlines in its path")
		}
		args = append(args, "--values="+path)
	}
	if o.apply || o.backupDir != "" || o.recipient != "" || o.skipDatabases {
		if strings.TrimSpace(o.backupDir) == "" || strings.TrimSpace(o.recipient) == "" {
			return nil, errors.New("supply both --backup-dir and --backup-recipient to back up before applying an update")
		}
		args = append(args, "--backup-dir="+o.backupDir, "--backup-recipient="+o.recipient)
		if o.skipDatabases {
			args = append(args, "--backup-skip-databases")
		}
	}
	if !o.apply {
		args = append(args, "--dry-run")
	}
	return args, nil
}

func (o updateOptions) run(stderr io.Writer, call func(...string) error, verify func() error) error {
	args, err := o.arguments()
	if err != nil {
		return err
	}
	if err := call(args...); err != nil {
		return err
	}
	if !o.apply {
		fmt.Fprintln(stderr, "Preview complete. To update, add --apply, --backup-dir and --backup-recipient.")
		return nil
	}
	if err := verify(); err != nil {
		return fmt.Errorf("release updated but verification failed before health checks: %w", err)
	}
	if err := call("health"); err != nil {
		return fmt.Errorf("release updated but health checks failed: %w", err)
	}
	if err := call("test", "--smoke"); err != nil {
		return fmt.Errorf("release updated but the smoke test failed: %w", err)
	}
	return nil
}
