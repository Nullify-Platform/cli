package operator

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// Licence request token format. Nullify staff paste the token into the licence
// console, which checks the install key signature and issues a licence that
// names the install id and install public key.
const (
	licenseRequestFormat = "nullify-license-request/v1"
	licenseRequestPrefix = "nlr1."
	licenseRequestKeyID  = "install"
)

// licencePerInstall says why two installs never share a licence.
const licencePerInstall = "Do not copy the\n" +
	"generated Secret of one install to another: the two then share one licence, with its limits and its usage."

// licenseRequestPayload is the signed part of a licence request token.
type licenseRequestPayload struct {
	InstallID        string    `json:"install_id"`
	InstallPublicKey string    `json:"install_public_key"`
	Customer         string    `json:"customer,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
	Nonce            string    `json:"nonce"`
}

// LicenseRequestToken is the data of license request. The token carries no
// secret: it proves that the install holds the private half of the install
// key that the licence will name.
type LicenseRequestToken struct {
	Token            string    `json:"token"`
	InstallID        string    `json:"installId"`
	InstallPublicKey string    `json:"installPublicKey"`
	Customer         string    `json:"customer,omitempty"`
	CreatedAt        time.Time `json:"createdAt"`
}

// addLicenseCommands adds request, status, scope export and usage export to the license command.
func addLicenseCommands(license *cobra.Command, s *settings) {
	usage := &cobra.Command{Use: "usage", Short: "Work with the usage reports of the install"}
	usage.AddCommand(licenseUsageExportCommand(s))
	license.AddCommand(licenseRequestCommand(s), licenseStatusCommand(s), licenseScopeCommand(s), usage)
}

func licenseStatusCommand(s *settings) *cobra.Command {
	return &cobra.Command{
		Use:   "status [<" + LicenseFileName + ">]",
		Short: "Print a human-readable summary of a licence file or of the installed licence",
		Long: "status decodes the licence bundle or signed licence file and prints its identity, connectivity,\n" +
			"expiry state, days remaining, grace end date and renewal next step. With no file it reads the licence\n" +
			"Secret of the release. When license.existingSecret names another Secret than <release>-license, it says that\n" +
			"no renewal arrives by itself. It is informational and exits 0 regardless of expiry state; use nullify\n" +
			"selfhosted doctor or health for non-zero checks in CI. It does not check the signature: nullify selfhosted\n" +
			"license install and doctor check it in the cluster.",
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
			now := s.now()
			st := evaluateLicenseClaims(claims, bundle.Credential != "", now)
			if licenseArg(cmd, s, args) == "" {
				if st.RenewalNote, err = installedRenewalNote(cmd, s); err != nil {
					return err
				}
			}
			return emit(cmd, st, func(w io.Writer) error {
				return printLicenseStatus(w, st, now)
			})
		},
	}
}

func licenseRequestCommand(s *settings) *cobra.Command {
	var customer, secret, keyName string
	var apply bool
	cmd := &cobra.Command{
		Use:   "request",
		Short: "Print a licence request token (install id and install public key, signed by the install key)",
		Long: "request reads the install id and the install usage signing key of the release, and prints a token that\n" +
			"the install key signs. When the generated Secret of the release does not hold them yet, request --apply\n" +
			"makes them first (the namespace too), as secrets init does; without --apply it prints what it would make\n" +
			"and changes nothing. It never changes an install id or key that exists, and then needs no --apply.\n" +
			"Send the token to Nullify: staff check it and send back the licence bundle (" + LicenseFileName + ")\n" +
			"that names this install. Then run nullify selfhosted setup or license install with it. The token holds no\n" +
			"secret and is valid for 30 days.\n" +
			"Each install needs its own request and licence, a test install too. " + licencePerInstall,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if customer == "" && s.g.license != "" {
				lic, err := readInstallLicense(s.g.license)
				if err != nil {
					return err
				}
				customer = lic.claims.Customer
			}
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			refs, err := readReleaseSecrets(cmd.Context(), k)
			if err != nil {
				return err
			}
			if secret != "" {
				refs.Generated = secret
			}
			refs.Signing, refs.SigningKey = refs.signingRef(secret, keyName)
			if !apply && refs.Signing == refs.Generated && refs.SigningKey == usageSigningKeyName {
				missing, err := missingInstallIdentity(cmd.Context(), k, refs.Generated)
				if err != nil {
					return err
				}
				if len(missing) > 0 {
					return previewLicenseRequest(cmd, k, refs.Generated, missing)
				}
			}
			identity, err := requestIdentity(cmd.Context(), k, refs, apply)
			if err != nil {
				return err
			}
			request, err := newLicenseRequest(identity.ID, customer, identity.Key, s.now())
			if err != nil {
				return err
			}
			return emit(cmd, request, func(w io.Writer) error {
				_, err := fmt.Fprintf(w, "%s\n\nSend this licence request to Nullify. It names install %s and install key %s.\n", request.Token, request.InstallID, request.InstallPublicKey)
				return err
			})
		},
	}
	f := cmd.Flags()
	f.BoolVar(&apply, "apply", false, "make the install id and install key when the cluster has none (default: preview only)")
	f.StringVar(&customer, "customer", "", "your customer name, as on the order (default the one of the download licence of --license)")
	f.StringVar(&secret, "signing-secret", "", "Secret with install-id and the install usage signing key (default: the Secrets of the release)")
	f.StringVar(&keyName, "signing-key", "", "key of the usage signing key in --signing-secret (default "+usageSigningKeyName+")")
	return cmd
}

// LicenseRequestPreview is the data of license request without --apply, for a
// cluster that has no install id or install key yet.
type LicenseRequestPreview struct {
	Apply      bool     `json:"apply"`
	Namespace  string   `json:"namespace"`
	SecretName string   `json:"secretName"`
	WouldMake  []string `json:"wouldMake"`
}

// missingInstallIdentity returns the keys of the install id and the install
// key that the generated Secret does not hold.
func missingInstallIdentity(ctx context.Context, k *kube, generated string) ([]string, error) {
	_, data, _, err := readSecret(ctx, k, generated)
	if err != nil {
		return nil, err
	}

	var missing []string
	for _, key := range []string{"install-id", usageSigningKeyName} {
		if strings.TrimSpace(string(data[key])) == "" {
			missing = append(missing, key)
		}
	}
	return missing, nil
}

// previewLicenseRequest prints what license request --apply would make. It
// changes nothing.
func previewLicenseRequest(cmd *cobra.Command, k *kube, generated string, missing []string) error {
	preview := LicenseRequestPreview{Namespace: k.namespace, SecretName: generated, WouldMake: missing}
	return emit(cmd, preview, func(w io.Writer) error {
		_, err := fmt.Fprintf(w, "dry run: the cluster has no %s yet. Would make the namespace %s when it does not exist, write %s to Secret %s, "+
			"and print the licence request token. Add --apply\n", strings.Join(missing, " and no "), k.namespace, strings.Join(missing, " and "), generated)
		return err
	})
}

// licenseRequestCommand returns the command that prints the licence request
// token of this cluster.
func (k *kube) licenseRequestCommand() string {
	return fmt.Sprintf("nullify selfhosted license request --kube-context %s --namespace %s --release %s --customer '<your customer name>' --apply",
		k.context, k.namespace, k.release)
}

// downloadLicense says why no install accepts claims, which name no install.
func downloadLicense(claims LicenseClaims) string {
	return fmt.Sprintf("licence %s is a download licence: it gets the release and the registry credentials, and no install accepts it", claims.ID)
}

// installLicenseFix says how to get the licence of this cluster.
func (k *kube) installLicenseFix() string {
	return fmt.Sprintf("run %s, send Nullify the token, and use the licence file that Nullify sends for it", k.licenseRequestCommand())
}

// refuseDownloadLicense refuses a licence that names no install.
func (k *kube) refuseDownloadLicense(claims LicenseClaims) error {
	if claims.InstallID != "" {
		return nil
	}
	return fmt.Errorf("%w: %s. Nothing changed. Next: %s", ErrLicenseWrongInstall, downloadLicense(claims), k.installLicenseFix())
}

// requestIdentity returns the install id and install key that a licence
// request names. With --apply it can create missing keys in the generated Secret.
func requestIdentity(ctx context.Context, k *kube, refs releaseSecrets, apply bool) (installIdentity, error) {
	if apply && refs.Signing == refs.Generated && refs.SigningKey == usageSigningKeyName {
		var identity installIdentity
		var made bool
		ensure := func(ctx context.Context) (err error) {
			identity, made, err = ensureInstallIdentity(ctx, k, refs.Generated)
			return err
		}
		missing, err := missingInstallIdentity(ctx, k, refs.Generated)
		if err != nil {
			return installIdentity{}, err
		}
		if len(missing) == 0 {
			err = ensure(ctx)
		} else if err = ensureNamespace(ctx, k); err == nil {
			err = underLease(ctx, k, operationLicenseRequest, ensure)
		}
		if err != nil {
			return installIdentity{}, err
		}
		if made {
			_, _ = fmt.Fprintf(k.stderr, "made install %s and its install key in Secret %s/%s; secrets init and setup keep them\n", identity.ID, k.namespace, refs.Generated)
		}
		return identity, nil
	}

	installID, err := secretValue(ctx, k, refs.Generated, "install-id")
	if err != nil {
		return installIdentity{}, fmt.Errorf("read the install id (run nullify selfhosted secrets init --apply first): %w", err)
	}
	key, err := readUsageSigningKey(ctx, k, refs.Signing, refs.SigningKey)
	if err != nil {
		return installIdentity{}, err
	}
	return installIdentity{ID: strings.TrimSpace(string(installID)), Key: key}, nil
}

// newLicenseRequest returns the licence request token of the install, signed
// with the install key.
func newLicenseRequest(installID, customer string, key ed25519.PrivateKey, now time.Time) (LicenseRequestToken, error) {
	if installID == "" || len(key) != ed25519.PrivateKeySize {
		return LicenseRequestToken{}, fmt.Errorf("%w: a licence request needs the install id and the install key", ErrInvalidOption)
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return LicenseRequestToken{}, fmt.Errorf("make the request nonce: %w", err)
	}
	payload := licenseRequestPayload{
		InstallID:        installID,
		InstallPublicKey: encodePublicKey(key.Public().(ed25519.PublicKey)),
		Customer:         customer,
		CreatedAt:        now.UTC().Truncate(time.Second),
		Nonce:            hex.EncodeToString(nonce),
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return LicenseRequestToken{}, fmt.Errorf("encode the licence request: %w", err)
	}
	message := append([]byte(licenseRequestFormat+"\x00"), body...)
	doc, err := json.Marshal(signedLicense{
		Format:    licenseRequestFormat,
		KeyID:     licenseRequestKeyID,
		Payload:   base64.RawURLEncoding.EncodeToString(body),
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, message)),
	})
	if err != nil {
		return LicenseRequestToken{}, fmt.Errorf("encode the licence request: %w", err)
	}
	return LicenseRequestToken{
		Token:            licenseRequestPrefix + base64.RawURLEncoding.EncodeToString(doc),
		InstallID:        payload.InstallID,
		InstallPublicKey: payload.InstallPublicKey,
		Customer:         customer,
		CreatedAt:        payload.CreatedAt,
	}, nil
}

// UsageBundle is the data of license usage export.
type UsageBundle struct {
	File string `json:"file"`
	UsageSummary
}

func licenseUsageExportCommand(s *settings) *cobra.Command {
	o := usageExportOptions{}
	cmd := &cobra.Command{
		Use:   "export",
		Short: "Write a signed bundle of the AI usage and the scans of the release, to send to Nullify",
		Long: "export runs the usage-export Job of the release, which sums the AI usage, the credits and the scans over\n" +
			"[--from, --to) and signs the result with the install key, and writes the nullify-usage/v2 bundle to --file.\n" +
			"Without the two flags, the bundle holds every complete day of the installed licence. A day that Nullify has\n" +
			"already does not count twice. A bundle holds at most 50,000 lines: for more, export shorter periods, the\n" +
			"oldest first. It holds counts only, never code, findings or prompts. An air-gapped install sends the file to\n" +
			"Nullify.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			summary, err := usageExport(cmd.Context(), k, o)
			if err != nil {
				return err
			}
			return emit(cmd, UsageBundle{File: o.output, UsageSummary: summary}, func(w io.Writer) error {
				_, err := fmt.Fprintf(w, "wrote %s for licence %s, %s to %s, %d AI usage lines, %d scan lines, %d credits\n", o.output, summary.LicenseID,
					summary.From.Format(time.DateOnly), summary.To.Format(time.DateOnly), summary.AILines, summary.ScanLines, summary.Microcredits/1_000_000)
				return err
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&o.from, "from", "", "first UTC day, YYYY-MM-DD (default the first day of the installed licence)")
	f.StringVar(&o.to, "to", "", "UTC day after the last day, YYYY-MM-DD (default today)")
	f.StringVar(&o.output, "file", "nullify-usage.json", "bundle file to write")
	f.StringVar(&o.licenseSecret, "license-secret", "", "Secret with the licence file under "+licenseSecretKey+" (default: the licence Secret of the release)")
	f.StringVar(&o.signingSecret, "signing-secret", "", "Secret with the install usage signing key (default: the Secret of the release)")
	f.StringVar(&o.signingKeyName, "signing-key", "", "key of the usage signing key in --signing-secret (default "+usageSigningKeyName+")")
	return cmd
}
