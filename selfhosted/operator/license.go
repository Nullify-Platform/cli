package operator

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/nullify-platform/cli/selfhosted/registrycred"
)

// Keys of the Secrets that the usage export reads.
const (
	licenseSecretKey = "license.json"
	// revocationsSecretKey is the key of the signed revocation list in the
	// licence Secret. The release reads it next to license.json.
	revocationsSecretKey = "revocations.json"
	revocationsFormat    = "nullify-revocations/v1"
	// pendingSecretKey is the key of the licence Secret with a newer licence that the licence sync did not
	// install, because it changes settings of the release.
	pendingSecretKey    = "pending-license.json"
	usageSigningKeyName = "usage-signing-key.pem"
)

type usageExportOptions struct {
	from           string
	to             string
	output         string
	licenseSecret  string
	signingSecret  string
	signingKeyName string
}

func licenseCommand(s *settings) *cobra.Command {
	cmd := &cobra.Command{Use: "license", Short: "Work with the licence of an installed release"}
	cmd.AddCommand(licenseInstallCommand(s), licenseShowCommand(s), licensePublicKeyCommand(s), pullSecretCommand(s))
	return cmd
}

func licensePublicKeyCommand(s *settings) *cobra.Command {
	var secret, keyName string
	cmd := &cobra.Command{
		Use:          "public-key",
		Short:        "Print the install public key for a licence request",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			refs, err := readReleaseSecrets(cmd.Context(), k)
			if err != nil {
				return err
			}
			secret, keyName := refs.signingRef(secret, keyName)
			key, err := readUsageSigningKey(cmd.Context(), k, secret, keyName)
			if err != nil {
				return err
			}
			if _, err := fmt.Fprintln(k.stdout, encodePublicKey(key.Public().(ed25519.PublicKey))); err != nil {
				return fmt.Errorf("print the install public key: %w", err)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&secret, "signing-secret", "", "Secret with the install usage signing key (default: the Secret of the release)")
	cmd.Flags().StringVar(&keyName, "signing-key", "", "key of the usage signing key in --signing-secret (default "+usageSigningKeyName+")")
	return cmd
}

type licenseInstallOptions struct {
	secret          string
	generatedSecret string
	signingSecret   string
	signingKeyName  string
	revocations     string
	// pending installs the licence that the licence sync put in the licence Secret under pendingSecretKey.
	pending bool
}

func licenseInstallCommand(s *settings) *cobra.Command {
	o := licenseInstallOptions{}
	var apply bool
	cmd := &cobra.Command{
		Use:   "install <" + LicenseFileName + ">",
		Short: "Check the licence file of the install and put it in the licence Secret of the release",
		Long: "install reads the licence bundle (" + LicenseFileName + ") or a signed licence file (as a positional argument\n" +
			"or with --license), and a Job of the release checks the licence signature, the install id and, when the\n" +
			"licence names an install public key, its match to the usage signing key. It also checks that the install will\n" +
			"accept the licence: the revocation list, the dates and the newest licence that the install accepted. The\n" +
			"command then writes the licence bundle to the licence Secret of the release under " + licenseSecretKey + ".\n" +
			"The Secret names come from the values of the installed release.\n" +
			"A renewal bundle without a credential keeps the credential of the installed bundle.\n" +
			"--pending installs the newer licence that the licence sync of a connected install received but did not\n" +
			"install, because it changes settings of the release. It takes no licence file.\n" +
			"When the new licence decides other settings (billing mode, AI mode, region), it upgrades the\n" +
			"release on its installed chart with them, which restarts the Pods that read them.\n" +
			"To request an install licence or a renewal, send Nullify the token that nullify selfhosted license request\n" +
			"prints. It holds the install id and the install public key. A download licence, which names no install, only\n" +
			"gets the release and the registry credentials: no install accepts it.\n" +
			"Without --apply it checks the licence against the Secrets of the cluster, prints the unverified licence and the\n" +
			"Secret it would write, and changes nothing.",
		Example: "  nullify selfhosted license install " + LicenseFileName + " --apply\n" +
			"  nullify selfhosted license install --license " + LicenseFileName + " --apply",
		Args:         cobra.MaximumNArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			flagLicense := cmd.Flags().Changed("license")
			if flagLicense && len(args) == 1 {
				return fmt.Errorf("%w: give the licence file as an argument or with --license, not both", ErrInvalidOption)
			}
			if o.pending && (len(args) == 1 || flagLicense) {
				return fmt.Errorf("%w: give the licence file or --pending, not both", ErrInvalidOption)
			}
			var licensePath string
			switch {
			case o.pending:
			case len(args) == 1:
				licensePath = args[0]
			case flagLicense && s.g.license != "":
				licensePath = s.g.license
			default:
				return fmt.Errorf("%w: give the licence file (positional or --license) or --pending", ErrInvalidOption)
			}
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			refs, err := readReleaseSecrets(cmd.Context(), k)
			if err != nil {
				return err
			}
			o = o.withDefaults(refs)
			var bundle LicenseBundle
			if o.pending {
				bundle, err = pendingLicense(cmd.Context(), k, o.secret)
				if apply && refs.Installed && errors.Is(err, errNoPendingLicense) {
					return s.finishPendingLicense(cmd, k, err)
				}
			} else {
				bundle, err = readLicenseBundle(licensePath)
			}
			if err != nil {
				return err
			}
			if !apply {
				if err := checkLicenseInstall(cmd.Context(), k, o, bundle, time.Now()); err != nil {
					return err
				}
				return previewLicenseInstall(cmd, k, o, bundle)
			}
			if o.pending && refs.Installed {
				if err := checkReleaseFree(cmd.Context(), k, time.Now()); err != nil {
					return fmt.Errorf("%w. Nothing changed", err)
				}
			}
			if err := installLicense(cmd.Context(), k, o, bundle); err != nil {
				return err
			}
			if !refs.Installed {
				return nil
			}
			if err := checkReleaseFree(cmd.Context(), k, time.Now()); err != nil {
				return fmt.Errorf("the licence is stored in Secret %s, but its settings are not applied to the release: %w. "+
					"After that, run the same license install command again", o.secret, err)
			}
			if err := s.applyLicenseSettings(cmd, k); err != nil {
				return fmt.Errorf("the licence is stored in Secret %s and stays there; only its settings are not applied to the release: %w. "+
					"To try again, run the same license install command again", o.secret, err)
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.BoolVar(&apply, "apply", false, "verify the licence and write it to the Secret (default: preview only)")
	f.StringVar(&o.secret, "secret", "", "Secret to write (default: the licence Secret of the release)")
	f.StringVar(&o.generatedSecret, "generated-secret", "", "Secret with install-id (default: the generated Secret of the release)")
	f.StringVar(&o.signingSecret, "signing-secret", "", "Secret with the install usage signing key (default: billing.cloud.installKeySecret of the release, else --generated-secret)")
	f.StringVar(&o.signingKeyName, "signing-key", "", "key in the signing Secret (default "+usageSigningKeyName+")")
	f.BoolVar(&o.pending, "pending", false, "install the newer licence that the licence sync received and did not install")
	f.StringVar(&o.revocations, "revocations", "", "signed revocation list ("+revocationsSecretKey+") from Nullify to write next to the licence (default: keep the installed list)")
	return cmd
}

// withDefaults fills the Secret names that the flags leave empty from the release.
func (o licenseInstallOptions) withDefaults(refs releaseSecrets) licenseInstallOptions {
	if o.generatedSecret != "" {
		refs.Generated = o.generatedSecret
		if o.signingSecret == "" {
			o.signingSecret = o.generatedSecret
		}
	}
	o.secret = firstNonEmpty(o.secret, refs.License)
	o.generatedSecret = refs.Generated
	o.signingSecret, o.signingKeyName = refs.signingRef(o.signingSecret, o.signingKeyName)
	return o
}

var errNoPendingLicense = fmt.Errorf("%w: there is no pending licence", ErrInvalidOption)

// pendingLicense reads the licence that the licence sync put in the licence Secret for the operator.
func pendingLicense(ctx context.Context, k *kube, secret string) (LicenseBundle, error) {
	_, data, _, err := readSecret(ctx, k, secret)
	if err != nil {
		return LicenseBundle{}, err
	}
	raw := data[pendingSecretKey]
	if len(raw) == 0 {
		return LicenseBundle{}, fmt.Errorf("%w in Secret %s. nullify selfhosted license show prints the installed one; to renew, install the licence file that Nullify sent",
			errNoPendingLicense, secret)
	}
	return parseLicenseBundle(raw)
}

// finishPendingLicense applies the settings of a pending licence that an
// earlier run installed. It returns none, the error of a Secret without a
// pending licence, when the release has them.
func (s *settings) finishPendingLicense(cmd *cobra.Command, k *kube, none error) error {
	drift, err := s.releaseLicenseDrift(cmd.Context(), k)
	if err != nil {
		return err
	}
	if len(drift) == 0 {
		return none
	}
	if err := checkReleaseFree(cmd.Context(), k, time.Now()); err != nil {
		return fmt.Errorf("%w. Nothing changed", err)
	}
	return s.applyLicenseSettings(cmd, k)
}

// applyLicenseSettings gives the release the settings of its licence under the
// maintenance Lease. It takes no Lease when the release has them. A helm command
// that a signal ended leaves a pending revision, which helm refuses to upgrade: it is
// marked failed, so that the same command can run again.
func (s *settings) applyLicenseSettings(cmd *cobra.Command, k *kube) error {
	drift, err := s.releaseLicenseDrift(cmd.Context(), k)
	if err != nil || len(drift) == 0 {
		return err
	}
	if err := checkReleaseFree(cmd.Context(), k, time.Now()); err != nil {
		return err
	}
	return holdFor(cmd.Context(), k, operationConfig, "", func(ctx, cleanup context.Context) error {
		if err := freeStaleRevision(ctx, k, nil, s.timeoutValue(), time.Now()); err != nil {
			return err
		}
		err := s.reapplyLicenseValues(ctx, cmd, k)
		if interruption(ctx) == nil {
			return err
		}
		return errors.Join(err, endPendingRevision(cleanup, k))
	})
}

// applyLicenseCommand applies the settings of the stored licence to the release.
const applyLicenseCommand = "nullify selfhosted license install --pending --apply"

// licenseAfterRollback is applyLicenseSettings after a rollback, which the operator
// must not run again when only the licence settings fail.
func (s *settings) licenseAfterRollback(cmd *cobra.Command, k *kube) error {
	if err := s.applyLicenseSettings(cmd, k); err != nil {
		return fmt.Errorf("the rollback is complete, do not run it again. The licence settings need your action, and %s applies them: %w", applyLicenseCommand, err)
	}
	return nil
}

func licenseShowCommand(s *settings) *cobra.Command {
	return &cobra.Command{
		Use:   "show [<" + LicenseFileName + ">]",
		Short: "Print the fields of a licence file, or of the installed licence, as JSON, without a check of its signature",
		Long: "show decodes the licence bundle or signed licence file and prints its fields and expiry summary as JSON.\n" +
			"With no file it reads the licence Secret of the release. Run nullify selfhosted license status for a\n" +
			"human-readable summary. It does not check the signature: nullify selfhosted license install and doctor\n" +
			"check it in the cluster.",
		Args:         cobra.MaximumNArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			bundle, err := readLicenseArgOrInstalled(cmd, s, args)
			if err != nil {
				return err
			}
			claims, err := bundle.claims()
			if err != nil {
				return err
			}
			result := licenseShowResult(claims, bundle.Credential != "", s.now())
			return emit(cmd, result, func(w io.Writer) error {
				encoder := json.NewEncoder(w)
				encoder.SetIndent("", "  ")
				return encoder.Encode(result)
			})
		},
	}
}

func readLicenseArgOrInstalled(cmd *cobra.Command, s *settings, args []string) (LicenseBundle, error) {
	if cmd.Flags().Changed("license") && len(args) == 1 {
		return LicenseBundle{}, fmt.Errorf("%w: give the licence file as an argument or with --license, not both", ErrInvalidOption)
	}
	if path := licenseArg(cmd, s, args); path != "" {
		return readLicenseBundle(path)
	}
	return installedLicenseBundle(cmd, s)
}

// licenseArg returns the licence file that the command line names, or an empty
// string for the installed licence.
func licenseArg(cmd *cobra.Command, s *settings, args []string) string {
	switch {
	case len(args) == 1:
		return args[0]
	case cmd.Flags().Changed("license"):
		return s.g.license
	default:
		return ""
	}
}

// installedLicenseBundle reads the licence bundle of the licence Secret of the
// release.
func installedLicenseBundle(cmd *cobra.Command, s *settings) (LicenseBundle, error) {
	k, err := s.kube(cmd)
	if err != nil {
		return LicenseBundle{}, err
	}
	raw, err := licenseFile(cmd.Context(), "", k)
	if err != nil {
		return LicenseBundle{}, err
	}
	return parseLicenseBundle(raw)
}

// previewLicenseInstall prints the licence of bundle and the Secret that
// license install --apply would write. It changes nothing.
func previewLicenseInstall(cmd *cobra.Command, k *kube, o licenseInstallOptions, bundle LicenseBundle) error {
	claims, err := bundle.claims()
	if err != nil {
		return err
	}
	secretName := firstNonEmpty(o.secret, name(k.release, "license"))
	result := map[string]any{"apply": false, "secretName": secretName, "namespace": k.namespace, "hasCredential": bundle.Credential != "", "license": claims}
	return emit(cmd, result, func(w io.Writer) error {
		_, err := fmt.Fprintf(w, "dry run: would verify licence %s (customer %s, plan %s) in the cluster and write it to Secret %s in namespace %s. Add --apply\n",
			claims.ID, claims.Customer, claims.Plan, secretName, k.namespace)
		return err
	})
}

// checkLicenseInstall reads the cluster for the preview of license install
// and refuses what the install would refuse: a licence for another install
// or another install key, a licence older than the installed one, and a
// licence whose grace period has ended. It changes nothing.
func checkLicenseInstall(ctx context.Context, k *kube, o licenseInstallOptions, bundle LicenseBundle, now time.Time) error {
	claims, err := bundle.claims()
	if err != nil {
		return err
	}
	generatedSecret := firstNonEmpty(o.generatedSecret, name(k.release, "generated"))
	request := k.licenseRequestCommand()
	if err := k.refuseDownloadLicense(claims); err != nil {
		return err
	}
	_, data, _, err := readSecret(ctx, k, generatedSecret)
	if err != nil {
		return err
	}
	switch installID := strings.TrimSpace(string(data["install-id"])); {
	case installID == "":
		return fmt.Errorf("%w: licence %s is for install %s, and this cluster has no install id yet (Secret %s). Nothing changed. "+
			"Run %s, send Nullify the token, and install the licence file that Nullify sends for it",
			ErrLicenseWrongInstall, claims.ID, claims.InstallID, generatedSecret, request)
	case installID != claims.InstallID:
		return fmt.Errorf("%w: licence %s is for install %s, and this cluster is install %s. Nothing changed. "+
			"Use the cluster that the licence names, or send Nullify the token of %s and install the licence file that Nullify sends for it",
			ErrLicenseWrongInstall, claims.ID, claims.InstallID, installID, request)
	}
	if claims.InstallPublicKey != "" {
		signingSecret := firstNonEmpty(o.signingSecret, generatedSecret)
		key, err := readUsageSigningKey(ctx, k, signingSecret, o.signingKeyName)
		if err != nil {
			return fmt.Errorf("check the licence install key in Secret %s: %w", signingSecret, err)
		}
		if public := encodePublicKey(key.Public().(ed25519.PublicKey)); public != claims.InstallPublicKey {
			return fmt.Errorf("%w: licence %s names install key %s, and the install key of this cluster (Secret %s key %s) is %s. Nothing changed. "+
				"Check --signing-secret and --signing-key, or send Nullify the token of %s",
				ErrLicenseInstallKey, claims.ID, claims.InstallPublicKey, signingSecret, o.signingKeyName, public, request)
		}
	}

	_, installed, _, err := readSecret(ctx, k, firstNonEmpty(o.secret, name(k.release, "license")))
	if err != nil {
		return err
	}
	split, _, err := splitCredentialFact(ctx, k)
	if err != nil {
		return err
	}
	_, err = renewedLicenseData(withInstalledLicense(bundle, installed), installed, split, now)
	return err
}

// installLicense verifies the licence of bundle for the install and writes
// the bundle to the licence Secret of the release. o has the Secret names (withDefaults).
func installLicense(ctx context.Context, k *kube, o licenseInstallOptions, bundle LicenseBundle) error {
	claims, err := bundle.claims()
	if err != nil {
		return err
	}
	if err := k.refuseDownloadLicense(claims); err != nil {
		return err
	}
	installID, err := secretValue(ctx, k, o.generatedSecret, "install-id")
	if err != nil {
		return fmt.Errorf("read the install id of the licence for install %s: %w. Run %s, send Nullify the token, and install the licence file that Nullify sends for it",
			claims.InstallID, err, k.licenseRequestCommand())
	}
	current, installed, _, err := readSecret(ctx, k, o.secret)
	if err != nil {
		return err
	}
	split, _, err := splitCredentialFact(ctx, k)
	if err != nil {
		return err
	}
	bundle = withInstalledLicense(bundle, installed)
	data, err := renewedLicenseData(bundle, installed, split, time.Now())
	if err != nil {
		return err
	}
	if o.revocations != "" {
		if data[revocationsSecretKey], err = readRevocations(o.revocations); err != nil {
			return err
		}
	}

	summary, err := k.licenseAuthority().Verify(ctx, LicenseRequest{License: bundle.License, Revocations: data[revocationsSecretKey], InstallID: string(installID), Admit: true})
	verified := err == nil
	if errors.Is(err, ErrReleaseMissing) {
		summary, err = unverifiedLicenseSummary(bundle, string(installID))
	}
	if err != nil {
		return fmt.Errorf("verify the licence file (Secret %s is not changed): %w", o.secret, err)
	}
	if claims, err = bundle.claims(); err != nil || claims.ID != summary.ID {
		return fmt.Errorf("%w: the check answered for licence %q, not for this file; Secret %s is not changed. Run the command again", ErrLicenseInvalid, summary.ID, o.secret)
	}
	if summary.InstallPublicKey != "" {
		key, err := readUsageSigningKey(ctx, k, o.signingSecret, o.signingKeyName)
		if err != nil {
			return fmt.Errorf("check the licence install key in Secret %s: %w", o.signingSecret, err)
		}
		if summary.InstallPublicKey != encodePublicKey(key.Public().(ed25519.PublicKey)) {
			return fmt.Errorf("%w: licence %s, Secret %s key %s; check the signing flags or request a licence with nullify selfhosted license request", ErrLicenseInstallKey, summary.ID, o.signingSecret, o.signingKeyName)
		}
	}

	if err := writeSecretVersion(ctx, k, k.namespace, o.secret, "Opaque", data, nil, current.Metadata.ResourceVersion); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(k.stdout, "wrote licence %s (customer %s, plan %s, expires %s) to Secret %s\n",
		summary.ID, summary.Customer, summary.Plan, summary.ExpiresAt.Format(time.DateOnly), o.secret)
	if summary.IntegrityNote != "" {
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: warning: %s\n", summary.IntegrityNote)
	}
	if !verified {
		_, _ = fmt.Fprintf(k.stdout, "the release is not installed yet: install id and install key match; the release checks the licence signature when it starts\n")
	}
	return nil
}

// unverifiedLicenseSummary returns the summary of the licence in bundle from
// its unverified claims, for an install that has no release yet. It refuses a
// licence that names another install.
func unverifiedLicenseSummary(bundle LicenseBundle, installID string) (LicenseSummary, error) {
	claims, err := bundle.claims()
	if err != nil {
		return LicenseSummary{}, err
	}
	if claims.InstallID != installID {
		return LicenseSummary{}, fmt.Errorf("%w: licence %s names install %q, this install is %q", ErrLicenseWrongInstall, claims.ID, claims.InstallID, installID)
	}
	return LicenseSummary{ID: claims.ID, Customer: claims.Customer, Plan: claims.Plan, InstallID: claims.InstallID,
		ExpiresAt: claims.ExpiresAt, InstallPublicKey: claims.InstallPublicKey}, nil
}

// renewedLicenseData returns the licence Secret data that replaces
// installed with bundle. It refuses a licence that the install would refuse
// as older than the installed one, and a licence whose grace period has
// ended. A bundle without a credential keeps the credential of the installed
// bundle, and the installed revocation list stays. It refuses to lose a
// credential that it cannot read. split is as in licenseSecretData.
func renewedLicenseData(bundle LicenseBundle, installed map[string][]byte, split bool, now time.Time) (map[string][]byte, error) {
	next, err := bundle.claims()
	if err != nil {
		return nil, err
	}
	if end := next.ExpiresAt.AddDate(0, 0, next.GraceDays); !next.ExpiresAt.IsZero() && !now.Before(end) {
		if next.GraceDays > 0 {
			return nil, fmt.Errorf("%w: licence %s expired on %s and its grace period ended on %s. Nothing changed. Ask Nullify for a renewal",
				ErrLicenseInvalid, next.ID, next.ExpiresAt.UTC().Format(time.DateOnly), end.UTC().Format(time.DateOnly))
		}
		return nil, fmt.Errorf("%w: licence %s expired on %s. Nothing changed. Ask Nullify for a renewal",
			ErrLicenseInvalid, next.ID, next.ExpiresAt.UTC().Format(time.DateOnly))
	}
	if current, err := parseLicenseBundle(installed[licenseSecretKey]); err == nil {
		if claims, err := current.claims(); err == nil && olderLicense(next, claims) {
			return nil, fmt.Errorf("%w: licence %s (serial %d, issued %s) is older than the installed licence %s (serial %d, issued %s), "+
				"and the install refuses an older licence. Nothing changed: the installed licence stays. It came from Nullify as a file or through the licence sync, and nullify selfhosted license show prints it",
				ErrLicenseInvalid, next.ID, next.Serial, next.IssuedAt.UTC().Format(time.DateOnly), claims.ID, claims.Serial, claims.IssuedAt.UTC().Format(time.DateOnly))
		}
	}

	if bundle.Credential == "" {
		if bundle.Credential, err = credentialOf(installed); err != nil {
			return nil, fmt.Errorf("the file has no credential and the installed licence cannot be read, so its credential would be lost: %w. "+
				"Nothing changed. Install the first licence file of this installation, which holds the credential", err)
		}
	}
	data, err := bundle.licenseSecretData(split)
	if err != nil {
		return nil, err
	}
	keepRevocations(data, installed)
	return data, nil
}

// olderLicense reports whether next comes before installed in the order of
// the install: a lower serial, or the same serial and an earlier issue time.
func olderLicense(next, installed LicenseClaims) bool {
	if next.ID == installed.ID {
		return false
	}
	if next.Serial != installed.Serial {
		return next.Serial < installed.Serial
	}
	return next.IssuedAt.Before(installed.IssuedAt)
}

// keepRevocations copies the revocation list of the installed licence Secret
// into data. A licence that names a revocation floor needs the list, and a
// list that is removed would undo no revocation but stop the install.
func keepRevocations(data, installed map[string][]byte) {
	if list, ok := installed[revocationsSecretKey]; ok && len(list) > 0 {
		data[revocationsSecretKey] = list
	}
}

// readRevocations reads a signed revocation list file. The release checks
// its signature; this checks only that it is a revocation list.
func readRevocations(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read the revocation list: %w", err)
	}
	var doc struct {
		Format string `json:"format"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || doc.Format != revocationsFormat {
		return nil, fmt.Errorf("%w: %s is not a signed revocation list (%s)", ErrLicenseInvalid, path, revocationsFormat)
	}
	return raw, nil
}

type pullSecretOptions struct {
	apply           bool
	tokenServiceURL string
	registry        string
	licenseFile     string
	licenseSecret   string
	secret          string
	jobsNamespace   string
}

func pullSecretCommand(s *settings) *cobra.Command {
	o := pullSecretOptions{}
	cmd := &cobra.Command{
		Use:   "pull-secret",
		Short: "Exchange the licence for a registry pull credential and write the image pull secret",
		Long: "pull-secret exchanges --license-file or the installed licence for an image pull credential.\n" +
			"With --license-file, it creates the release namespace if needed. Run it again after install\n" +
			"to write the Secret in the Job namespace. The CronJob refreshes both Secrets on its schedule.\n" +
			"Run this command again if the CronJob cannot pull its image after a credential expires.\n" +
			"Without --apply it reads the licence and prints the namespace and Secrets it would write; it gets no\n" +
			"credential and writes nothing.",
		Example: "  nullify selfhosted license pull-secret --license-file " + LicenseFileName + " --token-service-url https://token.example.com\n" +
			"  nullify selfhosted license pull-secret --license-file " + LicenseFileName + " --token-service-url https://token.example.com --apply",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			client, err := registrycred.New(o.tokenServiceURL)
			if err != nil {
				return fmt.Errorf("%w: --token-service-url: %w", ErrInvalidOption, err)
			}
			client.ExpectedRegistry = o.registry
			return writePullSecret(cmd.Context(), k, o, client)
		},
	}
	f := cmd.Flags()
	f.BoolVar(&o.apply, "apply", false, "get the credential and write the Secrets (default: preview only)")
	f.StringVar(&o.tokenServiceURL, "token-service-url", "", "https URL of the Nullify token service (advanced.images.pullCredentials.tokenServiceURL)")
	f.StringVar(&o.registry, "registry", "", "Expected registry host, including its port if used, without any repository path")
	f.StringVar(&o.licenseFile, "license-file", "", "licence file (default license.json of --license-secret)")
	f.StringVar(&o.licenseSecret, "license-secret", "", "Secret with the licence file (default: the licence Secret of the release)")
	f.StringVar(&o.secret, "secret", "", "image pull secret (default <release>-registry, advanced.images.pullCredentials.secretName)")
	f.StringVar(&o.jobsNamespace, "jobs-namespace", "", "Job namespace of the release (default <namespace>-jobs, advanced.jobs.namespace)")
	return cmd
}

// LicensePullSecretPlan is the data of license pull-secret without --apply.
type LicensePullSecretPlan struct {
	Apply           bool     `json:"apply"`
	LicenseID       string   `json:"licenseId,omitempty"`
	CreateNamespace bool     `json:"createNamespace"`
	Secrets         []string `json:"secrets"`
	// Skipped are the namespaces that do not exist, so that no Secret is
	// written there.
	Skipped []string `json:"skipped"`
}

func writePullSecret(ctx context.Context, k *kube, o pullSecretOptions, client registrycred.Client) error {
	exists, err := namespaceExists(ctx, k, k.namespace)
	if err != nil {
		return err
	}
	if !exists && o.licenseFile == "" {
		return fmt.Errorf("%w: namespace %s is missing: pass --license-file to bootstrap its image pull Secret", ErrReleaseMissing, k.namespace)
	}

	var raw []byte
	if o.licenseFile != "" {
		raw, err = os.ReadFile(o.licenseFile)
	} else {
		secret := o.licenseSecret
		if secret == "" {
			refs, err := readReleaseSecrets(ctx, k)
			if err != nil {
				return err
			}
			secret = refs.License
		}
		raw, err = licenseSecretFile(ctx, k, secret)
	}
	if err != nil {
		return fmt.Errorf("read the licence: %w", err)
	}
	bundle, err := parseLicenseBundle(raw)
	if err != nil {
		return err
	}
	secretName := firstNonEmpty(o.secret, name(k.release, "registry"))
	namespaces := []string{k.namespace}
	jobsNamespace := firstNonEmpty(o.jobsNamespace, k.namespace+"-jobs")
	if jobsNamespace != k.namespace {
		namespaces = append(namespaces, jobsNamespace)
	}
	if !o.apply {
		return previewPullSecret(ctx, k, bundle, !exists, secretName, namespaces)
	}

	if bundle.Credential == "" && o.licenseFile != "" && exists {
		_, data, _, err := readSecret(ctx, k, firstNonEmpty(o.licenseSecret, name(k.release, "license")))
		if err != nil {
			return err
		}
		if bundle.Credential, err = credentialOf(data); err != nil {
			return err
		}
	}
	if bundle.Credential == "" {
		return fmt.Errorf("%w: the licence has no install credential, so no registry login is possible. Nothing changed. %s", ErrLicenseInvalid, missingCredentialFix)
	}
	client.Credential = bundle.Credential
	credential, err := client.Exchange(ctx, bundle.License)
	if err != nil {
		return err
	}
	if credential.NewerLicenseID != "" {
		_, _ = fmt.Fprintln(k.stderr, registrycred.NewerLicenseNotice(credential.NewerLicenseID))
	}

	if !exists {
		if err := ensureNamespace(ctx, k); err != nil {
			return err
		}
	}

	data, annotations := credential.SecretData()
	for _, namespace := range namespaces {
		if namespace != k.namespace {
			exists, err := namespaceExists(ctx, k, namespace)
			if err != nil {
				return err
			}
			if !exists {
				_, _ = fmt.Fprintf(k.stderr, "namespace %s does not exist yet: run pull-secret again after install to create its image pull Secret\n", namespace)
				continue
			}
		}
		if err := writeSecret(ctx, k, namespace, secretName, registrycred.SecretType, data, annotations); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(k.stdout, "wrote %s/%s for %s, expires %s\n", namespace, secretName, credential.Registry, credential.ExpiresAt.Format(time.RFC3339))
	}
	return nil
}

// previewPullSecret prints the namespace and the Secrets that license
// pull-secret --apply would write. It gets no credential and changes nothing.
func previewPullSecret(ctx context.Context, k *kube, bundle LicenseBundle, createNamespace bool, secretName string, namespaces []string) error {
	plan := LicensePullSecretPlan{CreateNamespace: createNamespace, Secrets: []string{}, Skipped: []string{}}
	if claims, err := bundle.claims(); err == nil {
		plan.LicenseID = claims.ID
	}
	if createNamespace {
		_, _ = fmt.Fprintf(k.stdout, "dry run: would create namespace %s\n", k.namespace)
	}
	for _, namespace := range namespaces {
		if namespace != k.namespace {
			exists, err := namespaceExists(ctx, k, namespace)
			if err != nil {
				return err
			}
			if !exists {
				plan.Skipped = append(plan.Skipped, namespace)
				_, _ = fmt.Fprintf(k.stdout, "dry run: namespace %s does not exist yet; no Secret there\n", namespace)
				continue
			}
		}
		plan.Secrets = append(plan.Secrets, namespace+"/"+secretName)
		_, _ = fmt.Fprintf(k.stdout, "dry run: would write image pull Secret %s/%s\n", namespace, secretName)
	}
	setData(k.stdout, plan)
	_, _ = fmt.Fprintln(k.stdout, "dry run: nothing changed. Run the same command with --apply to get the credential and write the Secrets")
	return nil
}

func namespaceExists(ctx context.Context, k *kube, namespace string) (bool, error) {
	out, err := k.kubectl(ctx, "get", "namespace", namespace, "--ignore-not-found", "-o", "name")
	if err != nil {
		return false, fmt.Errorf("read namespace %s: %w", namespace, err)
	}
	return strings.TrimSpace(string(out)) != "", nil
}

func secretExists(ctx context.Context, k *kube, namespace, secretName string) (bool, error) {
	out, err := k.kubectl(ctx, "--namespace", namespace, "get", "secret", secretName, "--ignore-not-found", "-o", "name")
	if err != nil {
		return false, fmt.Errorf("read Secret %s/%s: %w", namespace, secretName, err)
	}
	return strings.TrimSpace(string(out)) != "", nil
}

// writeSecret creates the Secret, or replaces it when it exists, from
// standard input, so no value reaches a command line or a last-applied
// annotation.
func writeSecret(ctx context.Context, k *kube, namespace, secretName, secretType string, data map[string][]byte, annotations map[string]string) error {
	return writeSecretVersion(ctx, k, namespace, secretName, secretType, data, annotations, "")
}

// writeSecretVersion is writeSecret for a Secret that the command read at
// resource version version. Kubernetes refuses the replace when another
// writer changed the Secret after that read, so the command does not undo
// that change. An empty version replaces the Secret unconditionally.
func writeSecretVersion(ctx context.Context, k *kube, namespace, secretName, secretType string, data map[string][]byte, annotations map[string]string, version string) error {
	labels, keep := secretMetadata(k.release)
	for key, value := range keep {
		annotations = mergeAnnotation(annotations, key, value)
	}
	metadata := map[string]any{"name": secretName, "namespace": namespace, "labels": labels, "annotations": annotations}
	if version != "" {
		metadata["resourceVersion"] = version
	}
	manifest, err := json.Marshal(map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata":   metadata,
		"type":       secretType,
		"data":       encodeData(data),
	})
	if err != nil {
		return fmt.Errorf("encode Secret %s: %w", secretName, err)
	}

	exists, err := secretExists(ctx, k, namespace, secretName)
	if err != nil {
		return err
	}
	verb := "create"
	if exists {
		verb = "replace"
	}
	if _, err := capture(ctx, bytes.NewReader(manifest), "kubectl "+verb, "kubectl", k.kubectlArgs([]string{"--namespace", namespace, verb, "-f", "-"})...); err != nil {
		return fmt.Errorf("%s Secret %s/%s: %w", verb, namespace, secretName, err)
	}
	return nil
}

func mergeAnnotation(annotations map[string]string, key, value string) map[string]string {
	merged := make(map[string]string, len(annotations)+1)
	for k, v := range annotations {
		merged[k] = v
	}
	merged[key] = value
	return merged
}

func usageExport(ctx context.Context, k *kube, o usageExportOptions, now time.Time) error {
	from, to, err := usagePeriod(o.from, o.to, now)
	if err != nil {
		return err
	}

	refs, err := readReleaseSecrets(ctx, k)
	if err != nil {
		return err
	}
	signingSecret, signingKey := refs.signingRef(o.signingSecret, o.signingKeyName)
	licenseSecret := firstNonEmpty(o.licenseSecret, refs.License)
	for _, input := range []jobInput{{secret: licenseSecret, key: licenseSecretKey}, {secret: signingSecret, key: signingKey}} {
		if _, err := secretValue(ctx, k, input.secret, input.key); err != nil {
			return fmt.Errorf("the usage export needs this Secret: %w", err)
		}
	}

	report, summary, err := clusterUsageExporter{k: k}.Export(ctx, UsageRequest{
		From:           from,
		To:             to,
		LicenseSecret:  licenseSecret,
		SigningSecret:  signingSecret,
		SigningKeyName: signingKey,
	})
	if err != nil {
		return fmt.Errorf("export the usage of release %s: %w", k.release, err)
	}
	if err := os.WriteFile(o.output, report, 0o600); err != nil {
		return fmt.Errorf("write the usage bundle: %w", err)
	}
	if charge := summary.PlatformMicrocredits; charge != nil {
		_, _ = fmt.Fprintf(k.stdout, "wrote %s for licence %s, %s to %s, %d AI usage lines, %d scan lines, %d.%06d platform credits\n", o.output, summary.LicenseID, from.Format(time.DateOnly), to.Format(time.DateOnly), summary.AILines, summary.ScanLines, *charge/1_000_000, *charge%1_000_000)
		return nil
	}
	_, _ = fmt.Fprintf(k.stdout, "wrote %s: licence %s, %s to %s, %d AI usage lines, %d scan lines, US$%.2f\n",
		o.output, summary.LicenseID, from.Format(time.DateOnly), to.Format(time.DateOnly), summary.AILines, summary.ScanLines, float64(summary.TotalUSDMicros)/1e6)
	return nil
}

// usagePeriod returns [from, to) from the flag values. The default is the previous calendar month.
func usagePeriod(fromFlag, toFlag string, now time.Time) (time.Time, time.Time, error) {
	thisMonth := time.Date(now.UTC().Year(), now.UTC().Month(), 1, 0, 0, 0, 0, time.UTC)
	from, to := thisMonth.AddDate(0, -1, 0), thisMonth

	var err error
	if fromFlag != "" {
		if from, err = time.Parse(time.DateOnly, fromFlag); err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("--from: %w", err)
		}
	}
	if toFlag != "" {
		if to, err = time.Parse(time.DateOnly, toFlag); err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("--to: %w", err)
		}
	}
	if !to.After(from) {
		return time.Time{}, time.Time{}, fmt.Errorf("--to %s must be after --from %s", to.Format(time.DateOnly), from.Format(time.DateOnly))
	}
	return from, to, nil
}

func readUsageSigningKey(ctx context.Context, k *kube, secret, keyName string) (ed25519.PrivateKey, error) {
	raw, err := secretValue(ctx, k, secret, keyName)
	if err != nil {
		return nil, err
	}
	key, err := parsePrivateKeyPEM(raw)
	if err != nil {
		return nil, fmt.Errorf("read the usage signing key: %w", err)
	}
	return key, nil
}

func secretValue(ctx context.Context, k *kube, secret, key string) ([]byte, error) {
	var object struct {
		Data map[string]string `json:"data"`
	}
	if err := k.getJSON(ctx, &object, "secret", secret); err != nil {
		return nil, fmt.Errorf("read Secret %s: %w", secret, err)
	}
	encoded, ok := object.Data[key]
	if !ok {
		return nil, fmt.Errorf("%w: Secret %s has no %s", ErrReleaseMissing, secret, key)
	}
	value, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("decode %s of Secret %s: %w", key, secret, err)
	}
	return value, nil
}
