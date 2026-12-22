package operator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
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
			token, err := s.registryToken(cmd.Context(), nil)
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
			if s.installProfile().IsAirgapped() {
				r.skip("registry login", "the install is air-gapped")
			} else {
				lic, claims, p, err := s.installedLicense(cmd.Context(), k)
				switch {
				case err != nil && s.g.license == "" && s.installLicense == nil && !errors.Is(err, ErrLicenseInvalid):
					r.skip("registry login", "no --license, no licence in the install profile and no readable cluster licence Secret")
				case err != nil:
					r.add(checkResult{check: "registry login", status: statusFail, detail: err.Error(), fix: distributionFix(err)})
				case p.IsAirgapped():
					r.skip("registry login", "the install is air-gapped")
				default:
					if token, err := s.registryTokenFor(cmd.Context(), lic, claims); err != nil {
						r.add(checkResult{check: "registry login", status: statusFail, detail: err.Error(), fix: distributionFix(err)})
					} else {
						r.pass("registry login", token.Registry+" until "+token.ExpiresAt.UTC().Format(time.RFC3339))
					}
				}
			}

			var values *chartValues
			err := kubeErr
			if err == nil {
				values, _, err = installedValues(cmd.Context(), k)
			}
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

func registryPullSecretCommand(s *settings) *cobra.Command {
	cmd := &cobra.Command{Use: "pull-secret", Short: "Work with the image pull Secrets of the release"}
	var apply bool
	var secret, jobsNamespace string
	refresh := &cobra.Command{
		Use:   "refresh",
		Short: "Write fresh image pull Secrets with a registry login of the licence credential",
		Long: "refresh gets a registry login with the credential of --license, or of the licence Secret of the release,\n" +
			"and writes it to the image pull Secret of the release namespace and of the Job namespace. The pull-credentials\n" +
			"CronJob refreshes them on its schedule; run this when a credential expired and the CronJob cannot pull its\n" +
			"own image. Without --apply it prints the Secrets it would write.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			secretName := firstNonEmpty(secret, name(k.release, "registry"))
			jobs := jobsNamespace
			var values *chartValues
			if jobs == "" {
				if v, _, err := installedValues(cmd.Context(), k); err == nil {
					values = v
					jobs = values.jobsNamespace(k.namespace)
					secretName = firstNonEmpty(secret, values.Advanced.Images.PullCredentials.SecretName, name(k.release, "registry"))
				} else {
					jobs = k.namespace + "-jobs"
				}
			}
			namespaces := []string{k.namespace}
			if jobs != k.namespace {
				namespaces = append(namespaces, jobs)
			}
			plan := PullSecretPlan{Secrets: []string{}}
			for _, namespace := range namespaces {
				plan.Secrets = append(plan.Secrets, namespace+"/"+secretName)
			}
			if !apply {
				return emit(cmd, plan, func(w io.Writer) error {
					_, err := fmt.Fprintf(w, "Preview: add --apply to write %s.\n", strings.Join(plan.Secrets, " and "))
					return err
				})
			}

			if values == nil {
				values, _, _ = installedValues(cmd.Context(), k)
			}
			if plan, err = s.writePullSecrets(cmd.Context(), k, values, secretName, namespaces); err != nil {
				return err
			}
			return emit(cmd, plan, func(w io.Writer) error {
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
// of the values in the release namespace and the Job namespace.
func (s *settings) refreshPullSecrets(ctx context.Context, k *kube, values *chartValues) error {
	namespaces := []string{k.namespace}
	if jobs := values.jobsNamespace(k.namespace); jobs != k.namespace {
		namespaces = append(namespaces, jobs)
	}
	secretName := firstNonEmpty(values.Advanced.Images.PullCredentials.SecretName, name(k.release, "registry"))
	_, err := s.writePullSecrets(ctx, k, values, secretName, namespaces)
	return err
}

// writePullSecrets gets a registry login with the licence credential, checks
// it and writes it to the image pull Secret secretName of each namespace that
// exists. The release namespace must exist.
func (s *settings) writePullSecrets(ctx context.Context, k *kube, values *chartValues, secretName string, namespaces []string) (PullSecretPlan, error) {
	plan := PullSecretPlan{Secrets: []string{}}
	token, err := s.registryToken(ctx, k)
	if err != nil {
		return plan, err
	}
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
		if namespace != k.namespace {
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
	plan.Applied, plan.Registry, plan.ExpiresAt = true, token.Registry, token.ExpiresAt
	return plan, nil
}

// registryToken gets a registry login with the licence credential of
// --license, else of the licence Secret of the release when k is not nil. A
// renewal file of --license has no credential, so the credential of the
// licence Secret is used with it.
func (s *settings) registryToken(ctx context.Context, k *kube) (release.RegistryToken, error) {
	lic, claims, _, err := s.installedLicense(ctx, k)
	if err != nil {
		return release.RegistryToken{}, err
	}
	return s.registryTokenFor(ctx, lic, claims)
}

func (s *settings) registryTokenFor(ctx context.Context, lic LicenseBundle, claims LicenseClaims) (release.RegistryToken, error) {
	client, err := s.distributionClient(lic, claims)
	if err != nil {
		return release.RegistryToken{}, err
	}
	return client.RegistryToken(ctx)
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
	switch {
	case errors.Is(err, release.ErrUnauthorized):
		return "use " + LicenseFileName + " exactly as Nullify sent it, with its \"credential\" key; if Nullify rotated the credential, ask Nullify for a new licence file"
	case errors.Is(err, release.ErrForbidden), errors.Is(err, release.ErrNotEntitled):
		return "run nullify selfhosted license show <licence file> to see its dates, its install and its products; the service refuses a licence that is not valid yet, past its grace days, revoked, or for an install that Nullify did not register: ask Nullify support for a licence file that is valid for this install"
	case errors.Is(err, release.ErrQuotaExceeded):
		return "the daily limit of the licence is used: run the command again after 00:00 UTC, when it resets, or ask Nullify support to raise the limit. The install keeps running"
	case errors.Is(err, registrycred.ErrRefused):
		return "the distribution service refused the licence for the reason above: ask Nullify support for a licence file that is valid for this install"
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
