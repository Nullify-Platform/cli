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

// addLicenseCommands adds request and usage export to the license command.
func addLicenseCommands(license *cobra.Command, s *settings) {
	usage := &cobra.Command{Use: "usage", Short: "Work with the usage reports of the install"}
	usage.AddCommand(licenseUsageExportCommand(s))
	license.AddCommand(licenseRequestCommand(s), usage)
}

func licenseRequestCommand(s *settings) *cobra.Command {
	var customer, secret, keyName string
	cmd := &cobra.Command{
		Use:   "request",
		Short: "Print a licence request token (install id and install public key, signed by the install key)",
		Long: "request reads the install id and the install usage signing key of the release, and prints a token that\n" +
			"the install key signs. When the generated Secret of the release does not hold them yet, request makes\n" +
			"them first (the namespace too), as secrets init does; it never changes an install id or key that exists.\n" +
			"Send the token to Nullify: staff check it and send back the licence bundle (" + LicenseFileName + ")\n" +
			"that names this install. Then run nullify selfhosted setup or license install with it. The token holds no\n" +
			"secret and is valid for 30 days.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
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
			identity, err := requestIdentity(cmd.Context(), k, refs)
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
	f.StringVar(&customer, "customer", "", "your customer name, as on the order")
	f.StringVar(&secret, "signing-secret", "", "Secret with install-id and the install usage signing key (default: the Secrets of the release)")
	f.StringVar(&keyName, "signing-key", "", "key of the usage signing key in --signing-secret (default "+usageSigningKeyName+")")
	return cmd
}

// requestIdentity returns the install id and install key that a licence
// request names. When the generated Secret holds both, it makes the ones
// that the Secret lacks, so a new cluster needs only this command.
func requestIdentity(ctx context.Context, k *kube, refs releaseSecrets) (installIdentity, error) {
	if refs.Signing == refs.Generated && refs.SigningKey == usageSigningKeyName {
		identity, made, err := ensureInstallIdentity(ctx, k, refs.Generated)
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

func licenseUsageExportCommand(s *settings) *cobra.Command {
	o := usageExportOptions{}
	cmd := &cobra.Command{
		Use:   "export",
		Short: "Write a signed bundle of the AI usage and the scans of the release, to send to Nullify",
		Long: "export runs the usage-export Job of the release, which sums the AI usage and counts the scans over\n" +
			"[--from, --to) and signs the result with the install key, and writes the nullify-usage/v2 bundle to --file.\n" +
			"The bundle holds counts and cost only, never code, findings or prompts. An air-gapped install sends the\n" +
			"file to Nullify.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			if err := usageExport(cmd.Context(), k, o, s.now()); err != nil {
				return err
			}
			return emit(cmd, map[string]string{"file": o.output}, func(io.Writer) error { return nil })
		},
	}
	f := cmd.Flags()
	f.StringVar(&o.from, "from", "", "first UTC day, YYYY-MM-DD (default the first day of the previous month)")
	f.StringVar(&o.to, "to", "", "UTC day after the last day, YYYY-MM-DD (default the first day of this month)")
	f.StringVar(&o.output, "file", "nullify-usage.json", "bundle file to write")
	f.StringVar(&o.licenseSecret, "license-secret", "", "Secret with the licence file under "+licenseSecretKey+" (default: the licence Secret of the release)")
	f.StringVar(&o.signingSecret, "signing-secret", "", "Secret with the install usage signing key (default: the Secret of the release)")
	f.StringVar(&o.signingKeyName, "signing-key", "", "key of the usage signing key in --signing-secret (default "+usageSigningKeyName+")")
	return cmd
}
