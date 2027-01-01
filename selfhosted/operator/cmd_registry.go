package operator

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/nullify-platform/cli/selfhosted/registrycred"
	"github.com/nullify-platform/cli/selfhosted/release"
)

// RegistryLogin is the data of registry login and registry status. It holds
// no password.
type RegistryLogin struct {
	Registry  string    `json:"registry"`
	ExpiresAt time.Time `json:"expiresAt"`
	// Tool is the tool that stores the login: helm, docker or none.
	Tool string `json:"tool,omitempty"`
}

// PullSecretPlan is the data of registry pull-secret refresh.
type PullSecretPlan struct {
	Registry  string    `json:"registry,omitempty"`
	ExpiresAt time.Time `json:"expiresAt,omitempty"`
	Secrets   []string  `json:"secrets"`
	Applied   bool      `json:"applied"`
	// Service is the distribution service that gives the login, and
	// ServiceSource is what gave its address.
	Service       string `json:"service,omitempty"`
	ServiceSource string `json:"serviceSource,omitempty"`
}

func registryCommand(s *settings) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "registry",
		Short: "Log in to the Nullify release registry and keep the image pull Secrets of the release fresh",
	}
	cmd.AddCommand(registryLoginCommand(s), registryStatusCommand(s), registryPullSecretCommand(s))
	return cmd
}

func registryLoginCommand(s *settings) *cobra.Command {
	tool := "helm"
	cmd := &cobra.Command{
		Use:   "login",
		Short: "Get a registry login (at most 1 hour) with the licence credential and give it to helm or docker",
		Long: "login asks the distribution service for a registry login with the licence credential and passes it to\n" +
			"helm registry login (default) or docker login on standard input, so helm and docker can pull the chart and\n" +
			"the images. The password never reaches a command line or the output. --tool none only checks that the\n" +
			"licence gets a login.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			switch tool {
			case "helm", "docker", "none":
			default:
				return fmt.Errorf("%w: --tool %q: use helm, docker or none", ErrInvalidOption, tool)
			}
			var k *kube
			var values *chartValues
			if candidate, kubeErr := s.kube(cmd); kubeErr == nil {
				k = candidate
				if v, _, vErr := installedValues(cmd.Context(), k); vErr == nil {
					values = v
				}
			}
			token, _, err := s.registryToken(cmd.Context(), k, values)
			if err != nil {
				return withDistributionFix(err)
			}
			if tool != "none" {
				if err := requireTools(tool); err != nil {
					return err
				}
				args := []string{"registry", "login", token.Registry, "--username", token.Username, "--password-stdin"}
				if tool == "docker" {
					args = []string{"login", token.Registry, "--username", token.Username, "--password-stdin"}
				}
				if _, err := capture(cmd.Context(), strings.NewReader(token.Password), tool+" login", tool, args...); err != nil {
					return fmt.Errorf("log %s in to %s: %w", tool, token.Registry, err)
				}
			}
			login := RegistryLogin{Registry: token.Registry, ExpiresAt: token.ExpiresAt, Tool: tool}
			return emit(cmd, login, func(w io.Writer) error {
				_, err := fmt.Fprintf(w, "logged %s in to %s until %s\n", tool, login.Registry, login.ExpiresAt.UTC().Format(time.RFC3339))
				return err
			})
		},
	}
	cmd.Flags().StringVar(&tool, "tool", tool, "helm, docker or none")
	return cmd
}

func registryStatusCommand(s *settings) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Check that the licence gets a registry login, and the expiry of the image pull Secrets of the release",
		Long: "status asks for a registry login with the licence credential (not on an air-gapped install) and checks the\n" +
			"type and the expiry of the managed image pull Secrets of the release in the cluster. It prints one check\n" +
			"row each and exits 1 on a failure.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			r := &report{out: cmd.OutOrStdout(), table: true}
			defer r.flush()

			k, kubeErr := s.kube(cmd)
			var values *chartValues
			var valuesErr error
			if kubeErr == nil {
				values, _, valuesErr = installedValues(cmd.Context(), k)
			}
			if s.installProfile().IsAirgapped() {
				r.skip("registry login", "the install is air-gapped")
			} else {
				lic, err := s.installedLicense(cmd.Context(), k)
				switch {
				case err != nil && !s.hasLocalLicense() && !errors.Is(err, ErrLicenseInvalid):
					r.skip("registry login", "no --license, no licence in the install profile and no readable cluster licence Secret")
				case err != nil:
					r.add(checkResult{check: "registry login", status: statusFail, detail: err.Error(), fix: distributionFix(err)})
				case s.installProfileFor(lic.claims).IsAirgapped():
					r.skip("registry login", "the install is air-gapped")
				default:
					if token, address, err := s.registryTokenFor(cmd.Context(), lic, s.releaseOfLicence(cmd.Context(), k, lic.claims, values)); err != nil {
						r.add(checkResult{check: "registry login", status: statusFail, detail: err.Error(), fix: distributionFix(err)})
					} else {
						r.pass("registry login", fmt.Sprintf("%s until %s, from %s", token.Registry, token.ExpiresAt.UTC().Format(time.RFC3339), address))
					}
				}
			}

			err := cmp.Or(kubeErr, valuesErr)
			if noAnswer(err) {
				r.fail("image pull credentials", err.Error())
				return errors.Join(err, r.result())
			}
			if err != nil {
				r.skip("image pull credentials", err.Error())
				return r.result()
			}
			if !values.Advanced.Images.PullCredentials.Enabled {
				r.skip("image pull credentials", "advanced.images.pullCredentials.enabled is false")
			}
			checkPullCredentials(cmd.Context(), k, values, s.now(), r)
			return r.result()
		},
	}
}

// releaseOfLicence returns values when the release of the cluster is the install
// that claims name, else nil: the current context can be another install, and
// the credential of a local licence must not go to the address of that one.
func (s *settings) releaseOfLicence(ctx context.Context, k *kube, claims LicenseClaims, values *chartValues) *chartValues {
	if values == nil || values.Advanced.Images.PullCredentials.TokenServiceURL == "" || !s.hasLocalLicense() {
		return values
	}
	bundle, err := licenseSecretBundle(ctx, k)
	if err != nil {
		return nil
	}
	installed, err := bundle.claims()
	if err != nil || installed.InstallID == "" || installed.InstallID != claims.InstallID {
		return nil
	}
	return values
}

func registryPullSecretCommand(s *settings) *cobra.Command {
	cmd := &cobra.Command{Use: "pull-secret", Short: "Work with the image pull Secrets of the release"}
	var apply bool
	var secret, jobsNamespace string
	refresh := &cobra.Command{
		Use:   "refresh",
		Short: "Write fresh image pull Secrets with a registry login of the licence credential",
		Long: "refresh gets a registry login with the credential of --license, or of the licence Secret of the release,\n" +
			"and writes it to the image pull Secret of the release namespace and of the Job namespace, and to the Secrets of\n" +
			"advanced.images.pullCredentials.extraSecrets, which it makes when they do not exist. The pull-credentials\n" +
			"CronJob refreshes them on its schedule; run this when a credential expired and the CronJob cannot pull its\n" +
			"own image. refresh also copies the Secrets of your own registry (advanced.images.pullSecrets) from the release\n" +
			"namespace to the Job namespace; a release that uses only these needs no registry login. Without --apply it\n" +
			"prints the Secrets it would write.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			secretName, jobs := secret, jobsNamespace
			values, computed, valuesErr := installedValues(cmd.Context(), k)
			if valuesErr != nil {
				_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: the values of release %s cannot be read, so the defaults apply: %v\n", k.release, valuesErr)
				secretName = firstNonEmpty(secretName, name(k.release, "registry"))
				jobs = firstNonEmpty(jobs, k.namespace+"-jobs")
			} else {
				secretName = firstNonEmpty(secretName, managedPullSecret(k, values))
				jobs = firstNonEmpty(jobs, values.jobsNamespace(k.namespace))
			}
			namespaces := pullSecretNamespaces(k.namespace, jobs, values)
			extra, err := extraPullSecrets(computed)
			if err != nil {
				return err
			}
			copies := newPullSecretCopies(k, values, namespaces)
			login := secret != "" || len(copies.names) == 0 || values.Advanced.Images.PullCredentials.Enabled
			plan := PullSecretPlan{Secrets: []string{}}
			if login {
				for _, namespace := range namespaces {
					plan.Secrets = append(plan.Secrets, namespace+"/"+secretName)
				}
				for _, target := range extra {
					plan.Secrets = append(plan.Secrets, target.Namespace+"/"+target.Name)
				}
			}
			if !apply {
				plan.Secrets = append(plan.Secrets, copies.targets()...)
			}
			if !apply && !login {
				return emit(cmd, plan, func(w io.Writer) error {
					_, err := fmt.Fprintf(w, "Preview: add --apply to write %s from the Secrets of namespace %s.\n", strings.Join(plan.Secrets, " and "), k.namespace)
					return err
				})
			}
			if !apply {
				lic, err := s.installedLicense(cmd.Context(), k)
				if err != nil {
					return err
				}
				address, err := s.distributionFor(lic.claims, values)
				if err != nil {
					return err
				}
				plan.Service, plan.ServiceSource = address.url, address.source
				return emit(cmd, plan, func(w io.Writer) error {
					_, err := fmt.Fprintf(w, "Preview: add --apply to write %s.\nThe registry login comes from %s, which gets the licence credential.\n", strings.Join(plan.Secrets, " and "), address)
					return err
				})
			}

			if login {
				if plan, err = s.writePullSecrets(cmd.Context(), k, values, secretName, namespaces, extra...); err != nil {
					return err
				}
			}
			if err := copies.copy(cmd.Context()); err != nil {
				return err
			}
			copies.sayOthers()
			plan.Applied = true
			plan.Secrets = append(plan.Secrets, copies.current...)
			return emit(cmd, plan, func(w io.Writer) error {
				if !login {
					_, err := fmt.Fprintf(w, "%d copies of the image pull Secrets of namespace %s are up to date: %s\n", len(plan.Secrets), k.namespace, strings.Join(plan.Secrets, ", "))
					return err
				}
				_, err := fmt.Fprintf(w, "wrote %s for %s, expires %s\n", strings.Join(plan.Secrets, " and "), plan.Registry, plan.ExpiresAt.UTC().Format(time.RFC3339))
				return err
			})
		},
	}
	f := refresh.Flags()
	f.BoolVar(&apply, "apply", false, "write the Secrets (default: print them)")
	f.StringVar(&secret, "secret", "", "image pull Secret (default advanced.images.pullCredentials.secretName, else <release>-registry)")
	f.StringVar(&jobsNamespace, "jobs-namespace", "", "Job namespace of the release (default the release's)")
	cmd.AddCommand(refresh)
	return cmd
}

// refreshPullSecrets writes a fresh registry login to the image pull Secret
// of the values in the release namespace, the Job namespace, and the recipe
// sandbox namespace when configured.
func (s *settings) refreshPullSecrets(ctx context.Context, k *kube, values *chartValues) error {
	namespaces := pullSecretNamespaces(k.namespace, values.jobsNamespace(k.namespace), values)
	_, err := s.writePullSecrets(ctx, k, values, managedPullSecret(k, values), namespaces)
	return err
}

func pullSecretNamespaces(releaseNS, jobsNS string, values *chartValues) []string {
	namespaces := []string{releaseNS}
	if jobsNS != "" && jobsNS != releaseNS {
		namespaces = append(namespaces, jobsNS)
	}
	if values != nil && strings.TrimSpace(values.Advanced.Sandbox.Recipe.RuntimeClassName) != "" {
		recipeNS := releaseNS + "-recipe-sandbox"
		if !slices.Contains(namespaces, recipeNS) {
			namespaces = append(namespaces, recipeNS)
		}
	}
	return namespaces
}

// managedPullSecret returns the name of the image pull Secret of the pull
// credentials.
func managedPullSecret(k *kube, values *chartValues) string {
	return firstNonEmpty(values.Advanced.Images.PullCredentials.SecretName, name(k.release, "registry"))
}

// writePullSecrets gets a registry login with the licence credential, checks
// it and writes it to the image pull Secret secretName of each namespace that
// exists, and to the Secrets extra. It ensures the release namespace exists.
func (s *settings) writePullSecrets(ctx context.Context, k *kube, values *chartValues, secretName string, namespaces []string, extra ...extraPullSecret) (PullSecretPlan, error) {
	plan := PullSecretPlan{Secrets: []string{}}
	token, address, err := s.registryToken(ctx, k, values)
	if err != nil {
		return plan, withDistributionFix(err)
	}
	plan.Service, plan.ServiceSource = address.url, address.source
	checker := registrycred.Client{Now: s.now}
	if values != nil {
		checker.ExpectedRegistry = values.managedPullRegistry()
	}
	credential, err := checker.Check(token.Registry, token.ExpiresAt, token.DockerConfigJSON)
	if err != nil {
		return plan, fmt.Errorf("check the registry login: %w", err)
	}
	if token.NewerLicenseID != "" {
		_, _ = fmt.Fprintln(k.stderr, registrycred.NewerLicenseNotice(token.NewerLicenseID))
	}
	data, annotations := credential.SecretData()
	for _, namespace := range namespaces {
		if namespace == k.namespace {
			if err := ensureNamespace(ctx, k); err != nil {
				return plan, err
			}
		} else {
			exists, err := namespaceExists(ctx, k, namespace)
			if err != nil {
				return plan, err
			}
			if !exists {
				_, _ = fmt.Fprintf(k.stderr, "namespace %s does not exist yet; skipped\n", namespace)
				continue
			}
		}
		if err := writeSecret(ctx, k, namespace, secretName, registrycred.SecretType, data, annotations); err != nil {
			return plan, err
		}
		plan.Secrets = append(plan.Secrets, namespace+"/"+secretName)
	}
	for _, target := range extra {
		if err := target.write(ctx, k, token, credential); err != nil {
			return plan, err
		}
		plan.Secrets = append(plan.Secrets, target.Namespace+"/"+target.Name)
	}
	plan.Applied, plan.Registry, plan.ExpiresAt = true, token.Registry, token.ExpiresAt
	return plan, nil
}

const (
	extraSecretsPath = "advanced.images.pullCredentials.extraSecrets"
	// formatDockerConfigJSON and formatArgoCDRepository are the formats of an
	// extraPullSecret.
	formatDockerConfigJSON = "dockerconfigjson"
	formatArgoCDRepository = "argocdRepository"
)

// extraPullSecret is an entry of advanced.images.pullCredentials.extraSecrets:
// a Secret of a GitOps controller that pulls the chart. The release renews the
// login in it, and has no right to make it.
type extraPullSecret struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Format    string `json:"format"`
}

// extraPullSecrets reads the extra Secrets of the computed values.
func extraPullSecrets(computed map[string]any) ([]extraPullSecret, error) {
	value, ok := valuesAt(computed, extraSecretsPath)
	if !ok {
		return nil, nil
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", extraSecretsPath, err)
	}
	var extra []extraPullSecret
	if err := json.Unmarshal(raw, &extra); err != nil {
		return nil, fmt.Errorf("read %s: %w", extraSecretsPath, err)
	}
	return extra, nil
}

// write puts the login into the Secret, and keeps its other keys and labels. It
// makes a Secret that does not exist.
func (e extraPullSecret) write(ctx context.Context, k *kube, token release.RegistryToken, credential registrycred.Credential) error {
	labels := secretLabels(k.release)
	data, annotations := credential.SecretData()
	secretType := registrycred.SecretType
	switch e.Format {
	case formatDockerConfigJSON:
	case formatArgoCDRepository:
		secretType = "Opaque"
		data = map[string][]byte{"username": []byte(token.Username), "password": []byte(token.Password)}
	default:
		return fmt.Errorf("%w: %s: Secret %s/%s has the format %q, not %s or %s", ErrInvalidOption, extraSecretsPath, e.Namespace, e.Name, e.Format, formatDockerConfigJSON, formatArgoCDRepository)
	}

	target := k.in(e.Namespace)
	existing, _, found, err := readSecret(ctx, target, e.Name)
	if err != nil {
		return err
	}
	if found && existing.Type != secretType {
		return fmt.Errorf("%w: %s: Secret %s/%s is of type %s, not %s. Delete it, and run the command again", ErrInvalidOption, extraSecretsPath, e.Namespace, e.Name, existing.Type, secretType)
	}
	if found {
		return mergePatchSecret(ctx, target, e.Name, map[string]any{"metadata": map[string]any{"annotations": annotations}, "data": encodeData(data)})
	}

	if e.Format == formatArgoCDRepository {
		labels["argocd.argoproj.io/secret-type"] = "repository"
		data["type"], data["enableOCI"], data["url"] = []byte("helm"), []byte("true"), []byte(token.Registry+"/nullify/charts")
	}
	manifest, err := json.Marshal(map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata":   map[string]any{"name": e.Name, "namespace": e.Namespace, "labels": labels, "annotations": annotations},
		"type":       secretType,
		"data":       encodeData(data),
	})
	if err != nil {
		return fmt.Errorf("encode Secret %s/%s: %w", e.Namespace, e.Name, err)
	}
	if _, err := capture(ctx, bytes.NewReader(manifest), "kubectl create", "kubectl", target.kubectlArgs([]string{"--namespace", e.Namespace, "create", "-f", "-"})...); err != nil {
		return fmt.Errorf("create Secret %s/%s of %s: %w", e.Namespace, e.Name, extraSecretsPath, err)
	}
	return nil
}

// registryToken gets a registry login with the licence credential of
// --license, else of the licence Secret of the release when k is not nil. A
// renewal file of --license has no credential, so the credential of the
// licence Secret is used with it. values is nil without a release.
func (s *settings) registryToken(ctx context.Context, k *kube, values *chartValues) (release.RegistryToken, distributionAddress, error) {
	lic, err := s.installedLicense(ctx, k)
	if err != nil {
		return release.RegistryToken{}, distributionAddress{}, err
	}
	return s.registryTokenFor(ctx, lic, values)
}

// registryTokenFor gets a registry login from the address of distributionFor.
func (s *settings) registryTokenFor(ctx context.Context, lic parsedLicense, values *chartValues) (release.RegistryToken, distributionAddress, error) {
	client, err := s.distributionClient(lic, values, forOperation)
	if err != nil {
		return release.RegistryToken{}, distributionAddress{}, err
	}
	address, err := s.distributionFor(lic.claims, values)
	if err != nil {
		return release.RegistryToken{}, distributionAddress{}, err
	}
	token, err := client.RegistryToken(ctx)
	if err != nil {
		return release.RegistryToken{}, address, fmt.Errorf("get a registry login from %s: %w", address, err)
	}
	return token, address, nil
}

// licenseSecretBundle reads the licence bundle of the licence Secret of the release.
func licenseSecretBundle(ctx context.Context, k *kube) (LicenseBundle, error) {
	refs, err := readReleaseSecrets(ctx, k)
	if err != nil {
		return LicenseBundle{}, err
	}
	raw, err := licenseSecretFile(ctx, k, refs.License)
	if err != nil {
		return LicenseBundle{}, err
	}
	return parseLicenseBundle(raw)
}

// distributionFix returns the action for an error of the distribution
// service, or empty when err does not come from a call to it. A refusal
// names the licence, so a check of the network is the wrong action for it.
func distributionFix(err error) string {
	var network *url.Error
	var name *net.DNSError
	switch {
	case errors.Is(err, release.ErrUnauthorized):
		return "use " + LicenseFileName + " exactly as Nullify sent it, with its \"credential\" key; if Nullify rotated the credential, ask Nullify for a new licence file"
	case errors.Is(err, release.ErrForbidden), errors.Is(err, release.ErrNotEntitled):
		return "run nullify selfhosted license show <licence file> to see its dates, its install and its products; the service refuses a licence that is not valid yet, past its grace days, revoked, or for an install that Nullify did not register: ask Nullify support for a licence file that is valid for this install"
	case errors.Is(err, release.ErrQuotaExceeded):
		return "the daily limit of the licence is used: run the command again after 00:00 UTC, when it resets, or ask Nullify support to raise the limit. The install keeps running"
	case errors.Is(err, registrycred.ErrRefused):
		return "the distribution service refused the licence for the reason above: ask Nullify support for a licence file that is valid for this install"
	case errors.As(err, &name) && name.IsNotFound:
		return "the name " + name.Name + " has no address: give the address of your distribution service with --dist-url https://<host> (" + tokenServiceValue + " in the values of the release names the one that the cluster uses), or check the DNS of this machine"
	case errors.As(err, &network):
		return "check the HTTPS egress of this machine to the distribution service (set HTTPS_PROXY when a proxy is necessary), or give the address with --dist-url"
	default:
		return ""
	}
}

// withDistributionFix adds the action of distributionFix to err.
func withDistributionFix(err error) error {
	fix := distributionFix(err)
	if fix == "" {
		return err
	}
	return fmt.Errorf("%w; %s", err, fix)
}
