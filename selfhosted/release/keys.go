package release

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"time"

	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/sigstore/sigstore/pkg/signature/options"
)

// SigningAlgorithm is the algorithm of the release signing key, as release.json records it.
const SigningAlgorithm = "ecdsa-p256-sha256"

// Key is a trusted release signing public key and the time window in which the CLI trusts it.
// A zero NotBefore or NotAfter sets no limit on that side.
type Key struct {
	PublicKey *ecdsa.PublicKey
	// Fingerprint is the SHA-256 of the DER SubjectPublicKeyInfo, in lowercase hex.
	Fingerprint string
	NotBefore   time.Time
	NotAfter    time.Time
}

// KeySet gives the trusted release signing keys.
type KeySet interface {
	ReleaseKeys() []Key
}

// Keys is a fixed KeySet.
type Keys []Key

// ReleaseKeys returns the keys.
func (k Keys) ReleaseKeys() []Key {
	return k
}

// ParseKey reads one PEM "PUBLIC KEY" block of an ECDSA P-256 key and trusts it from notBefore until notAfter.
func ParseKey(pemBytes []byte, notBefore, notAfter time.Time) (Key, error) {
	block, rest := pem.Decode(pemBytes)
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return Key{}, fmt.Errorf("%w: the release key must be exactly one PEM PUBLIC KEY block", ErrInvalidManifest)
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return Key{}, fmt.Errorf("parse release key: %w", err)
	}
	public, ok := parsed.(*ecdsa.PublicKey)
	if !ok || public.Curve != elliptic.P256() {
		return Key{}, fmt.Errorf("%w: the release key is not an ECDSA P-256 key", ErrInvalidManifest)
	}

	fingerprint, err := Fingerprint(public)
	if err != nil {
		return Key{}, err
	}
	return Key{PublicKey: public, Fingerprint: fingerprint, NotBefore: notBefore, NotAfter: notAfter}, nil
}

// Fingerprint returns the SHA-256 of the DER SubjectPublicKeyInfo of key, in lowercase hex. It is the value of
// release.json signing.keyFingerprint and of `openssl pkey -pubin -outform DER | sha256sum`.
func Fingerprint(key *ecdsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return "", fmt.Errorf("encode release key: %w", err)
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

// ValidAt reports whether the key was trusted at the time at.
func (k Key) ValidAt(at time.Time) bool {
	if !k.NotBefore.IsZero() && at.Before(k.NotBefore) {
		return false
	}
	return k.NotAfter.IsZero() || at.Before(k.NotAfter)
}

// VerifyBlob checks a `cosign sign-blob` signature of blob with the keys of set that are valid at at. It
// returns the key that verified the signature. Give at the signed publication time of the blob, and the
// current time only for a blob that carries no signed time.
func VerifyBlob(set KeySet, at time.Time, blob, sig []byte) (Key, error) {
	sum := sha256.Sum256(blob)
	return VerifyDigest(set, at, sum, sig)
}

// VerifyDigest checks a `cosign sign-blob` signature of the content with SHA-256 digest with the keys of set
// that are valid at at. It returns the key that verified the signature.
func VerifyDigest(set KeySet, at time.Time, digest [sha256.Size]byte, sig []byte) (Key, error) {
	raw, err := decodeSignature(sig)
	if err != nil {
		return Key{}, err
	}

	trusted := 0
	for _, key := range set.ReleaseKeys() {
		if key.PublicKey == nil || !key.ValidAt(at) {
			continue
		}
		trusted++

		verifier, err := signature.LoadECDSAVerifier(key.PublicKey, crypto.SHA256)
		if err != nil {
			return Key{}, fmt.Errorf("load release key %s: %w", key.Fingerprint, err)
		}
		if verifier.VerifySignature(bytes.NewReader(raw), nil, options.WithDigest(digest[:])) == nil {
			return key, nil
		}
	}
	if trusted == 0 {
		return Key{}, ErrNoTrustedKeys
	}
	return Key{}, ErrBadSignature
}

// VerifyDigestUntimed checks a `cosign sign-blob` signature of the content with SHA-256 digest with every key
// of set, whatever its validity window, and returns the key that verified it. Use it only when the signed
// time of the content is known after the check, and then refuse a key that is not ValidAt that time.
func VerifyDigestUntimed(set KeySet, digest [sha256.Size]byte, sig []byte) (Key, error) {
	raw, err := decodeSignature(sig)
	if err != nil {
		return Key{}, err
	}

	trusted := 0
	for _, key := range set.ReleaseKeys() {
		if key.PublicKey == nil {
			continue
		}
		trusted++

		verifier, err := signature.LoadECDSAVerifier(key.PublicKey, crypto.SHA256)
		if err != nil {
			return Key{}, fmt.Errorf("load release key %s: %w", key.Fingerprint, err)
		}
		if verifier.VerifySignature(bytes.NewReader(raw), nil, options.WithDigest(digest[:])) == nil {
			return key, nil
		}
	}
	if trusted == 0 {
		return Key{}, ErrNoTrustedKeys
	}
	return Key{}, ErrBadSignature
}

// CheckKeyTime refuses key when it was not valid at signedAt, the signed time of the content it signed.
func CheckKeyTime(key Key, signedAt time.Time) error {
	if key.ValidAt(signedAt) {
		return nil
	}
	return fmt.Errorf("%w: key %s, signed %s", ErrKeyNotValid, key.Fingerprint, signedAt.UTC().Format(time.RFC3339))
}

// decodeSignature accepts the base64 text that `cosign sign-blob --output-signature` writes, and raw DER.
func decodeSignature(sig []byte) ([]byte, error) {
	text := bytes.TrimSpace(sig)
	if len(text) == 0 {
		return nil, fmt.Errorf("%w: the signature is empty", ErrBadSignature)
	}
	decoded := make([]byte, base64.StdEncoding.DecodedLen(len(text)))
	n, err := base64.StdEncoding.Decode(decoded, text)
	if err != nil {
		return sig, nil
	}
	return decoded[:n], nil
}
