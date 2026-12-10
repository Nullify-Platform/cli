package selfupdate

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/theupdateframework/go-tuf/v2/metadata/fetcher"
)

// Verifier checks that a release's checksums.txt was signed by whoever may
// publish releases.
type Verifier interface {
	// Verify checks bundleJSON, the signature bundle of the artifact, and
	// returns an error that wraps ErrSignature when it is not valid.
	Verify(ctx context.Context, artifact, bundleJSON []byte) error
}

// Sigstore verifies a keyless Sigstore bundle, as `cosign sign-blob --bundle`
// writes it. The signing certificate must name SAN, the identity of the
// workflow that signed, and Issuer, the OIDC issuer that vouched for it.
type Sigstore struct {
	Issuer      string
	SAN         string
	TrustedRoot func(context.Context) (root.TrustedMaterial, error)
}

// releaseSigner is the GitHub Actions release workflow of this repository on
// main, which is the only workflow that signs releases.
func releaseSigner() Sigstore {
	return Sigstore{
		Issuer:      "https://token.actions.githubusercontent.com",
		SAN:         "https://github.com/Nullify-Platform/cli/.github/workflows/release.yml@refs/heads/main",
		TrustedRoot: fetchTrustedRoot,
	}
}

// Verify checks the bundle against the Sigstore trusted root: the
// certificate chain, its certificate transparency timestamp, the
// transparency log entry, the identity and the signature over checksums.
func (s Sigstore) Verify(ctx context.Context, artifact, bundleJSON []byte) error {
	var b bundle.Bundle
	if err := b.UnmarshalJSON(bundleJSON); err != nil {
		return fmt.Errorf("%w: read the signature bundle: %v", ErrSignature, err)
	}

	trusted, err := s.TrustedRoot(ctx)
	if err != nil {
		return fmt.Errorf("load the Sigstore trusted root: %w", err)
	}
	verifier, err := verify.NewVerifier(trusted,
		verify.WithSignedCertificateTimestamps(1),
		verify.WithTransparencyLog(1),
		verify.WithObserverTimestamps(1),
	)
	if err != nil {
		return fmt.Errorf("set up signature verification: %w", err)
	}
	identity, err := verify.NewShortCertificateIdentity(s.Issuer, "", s.SAN, "")
	if err != nil {
		return fmt.Errorf("set up signature verification: %w", err)
	}

	policy := verify.NewPolicy(verify.WithArtifact(bytes.NewReader(artifact)), verify.WithCertificateIdentity(identity))
	if _, err := verifier.Verify(&b, policy); err != nil {
		return fmt.Errorf("%w: %v", ErrSignature, err)
	}
	return nil
}

func fetchTrustedRoot(ctx context.Context) (root.TrustedMaterial, error) {
	const trustedRootTimeout = 30 * time.Second
	ctx, cancel := context.WithTimeout(ctx, trustedRootTimeout)
	defer cancel()
	opts := tuf.DefaultOptions()
	tufFetcher, ok := opts.Fetcher.(*fetcher.DefaultFetcher)
	if !ok {
		return nil, fmt.Errorf("unexpected TUF fetcher type %T", opts.Fetcher)
	}
	client := &http.Client{Timeout: trustedRootTimeout}
	tufFetcher.SetHTTPClient(rootHTTPClient(func(req *http.Request) (*http.Response, error) {
		return client.Do(req.WithContext(ctx))
	}))
	tufFetcher.SetRetry(0, 1)
	return root.FetchTrustedRootWithOptions(opts)
}

type rootHTTPClient func(*http.Request) (*http.Response, error)

func (c rootHTTPClient) Do(req *http.Request) (*http.Response, error) {
	return c(req)
}
