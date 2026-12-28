// Package trust holds the public keys that sign Nullify self-hosted releases,
// with the time window in which each key is valid.
package trust

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/sigstore/sigstore/pkg/signature/options"
)

// Headers of a PUBLIC KEY block: what the key signs, and its validity window in
// RFC 3339.
const (
	HeaderPurpose   = "Purpose"
	HeaderNotBefore = "Not-Before"
	HeaderNotAfter  = "Not-After"
)

// Purpose is what a key signs.
type Purpose string

const (
	// PurposeRelease signs release.json, the release index, the chart, the
	// images and the offline bundles.
	PurposeRelease Purpose = "release"
	// PurposeVulnData signs the vulnerability data and its database snapshots.
	PurposeVulnData Purpose = "vuln-data"
)

// ErrNoReleaseKeys is returned when the key set has no key.
var ErrNoReleaseKeys = errors.New("this CLI build has no Nullify release signing key, so it accepts no self-hosted release")

// ErrMalformedKeys is returned for a key file that does not parse.
var ErrMalformedKeys = errors.New("malformed release key file")

// ErrBadSignature is returned when no key of the set verifies a signature.
var ErrBadSignature = errors.New("the signature does not verify with a trusted release key")

// ErrNoTrustedKeys is returned for a verification with an empty key set.
var ErrNoTrustedKeys = errors.New("no release key is trusted")

// ErrKeyNotValid is returned when the key that verified a signature was not
// valid at the signed time of the content.
var ErrKeyNotValid = errors.New("the release key was not valid at the signed time")

//go:embed release-keys.pem
var releaseKeys []byte

// Key is a public key that signs releases or vulnerability data.
type Key struct {
	PublicKey *ecdsa.PublicKey
	Purpose   Purpose
	// Fingerprint is the lowercase hex SHA-256 of the DER (PKIX) public key,
	// as release.json states it in signing.
	Fingerprint string
	NotBefore   time.Time
	// NotAfter is the end of the window, or zero when the key has no end.
	NotAfter time.Time
}

// ValidAt reports whether the key is valid at t.
func (k Key) ValidAt(t time.Time) bool {
	return !t.Before(k.NotBefore) && (k.NotAfter.IsZero() || t.Before(k.NotAfter))
}

// CheckTime refuses the key when it was not valid at signedAt, the signed time
// of the content that it signed.
func (k Key) CheckTime(signedAt time.Time) error {
	if k.ValidAt(signedAt) {
		return nil
	}
	return fmt.Errorf("%w: key %s, signed %s", ErrKeyNotValid, k.Fingerprint, signedAt.UTC().Format(time.RFC3339))
}

// KeySet is a list of signing keys.
type KeySet []Key

// For returns the keys of the set with purpose. A signature counts only for the
// purpose of its key.
func (s KeySet) For(purpose Purpose) KeySet {
	var keys KeySet
	for _, key := range s {
		if key.Purpose == purpose {
			keys = append(keys, key)
		}
	}
	return keys
}

// ReleaseKeys returns the signing keys that the CLI embeds, of every purpose.
// It returns ErrNoReleaseKeys when none of them signs releases.
func ReleaseKeys() (KeySet, error) {
	keys, err := ParseKeys(releaseKeys)
	if err != nil {
		return nil, err
	}
	if len(keys.For(PurposeRelease)) == 0 {
		return nil, ErrNoReleaseKeys
	}
	return keys, nil
}

// ParseKeys reads the PUBLIC KEY blocks of a key file. Text outside the blocks
// is ignored. Each block needs a Purpose and a Not-Before header.
func ParseKeys(raw []byte) (KeySet, error) {
	var keys KeySet
	rest := raw
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return keys, nil
		}
		if block.Type != "PUBLIC KEY" {
			return nil, fmt.Errorf("%w: a %s block, want PUBLIC KEY", ErrMalformedKeys, block.Type)
		}
		key, err := parseKey(block)
		if err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
}

func parseKey(block *pem.Block) (Key, error) {
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return Key{}, fmt.Errorf("%w: %w", ErrMalformedKeys, err)
	}
	public, ok := parsed.(*ecdsa.PublicKey)
	if !ok || public.Curve != elliptic.P256() {
		return Key{}, fmt.Errorf("%w: a %T key, want ECDSA P-256", ErrMalformedKeys, parsed)
	}
	purpose := Purpose(block.Headers[HeaderPurpose])
	if purpose != PurposeRelease && purpose != PurposeVulnData {
		return Key{}, fmt.Errorf("%w: %s header %q, want %s or %s", ErrMalformedKeys, HeaderPurpose, purpose, PurposeRelease, PurposeVulnData)
	}
	notBefore, err := time.Parse(time.RFC3339, block.Headers[HeaderNotBefore])
	if err != nil {
		return Key{}, fmt.Errorf("%w: %s header: %w", ErrMalformedKeys, HeaderNotBefore, err)
	}
	var notAfter time.Time
	if value := block.Headers[HeaderNotAfter]; value != "" {
		if notAfter, err = time.Parse(time.RFC3339, value); err != nil {
			return Key{}, fmt.Errorf("%w: %s header: %w", ErrMalformedKeys, HeaderNotAfter, err)
		}
		if !notAfter.After(notBefore) {
			return Key{}, fmt.Errorf("%w: %s is not after %s", ErrMalformedKeys, HeaderNotAfter, HeaderNotBefore)
		}
	}
	sum := sha256.Sum256(block.Bytes)
	return Key{PublicKey: public, Purpose: purpose, Fingerprint: hex.EncodeToString(sum[:]), NotBefore: notBefore, NotAfter: notAfter}, nil
}

// Verify checks a `cosign sign-blob` signature of the content with SHA-256
// digest and returns the key that verified it. It does not check the validity
// window of the key: the caller gives the signed time of the content to
// CheckTime.
func (s KeySet) Verify(digest [sha256.Size]byte, sig []byte) (Key, error) {
	raw, err := decodeSignature(sig)
	if err != nil {
		return Key{}, err
	}
	if len(s) == 0 {
		return Key{}, ErrNoTrustedKeys
	}
	for _, key := range s {
		verifier, err := signature.LoadECDSAVerifier(key.PublicKey, crypto.SHA256)
		if err != nil {
			return Key{}, fmt.Errorf("load release key %s: %w", key.Fingerprint, err)
		}
		if verifier.VerifySignature(bytes.NewReader(raw), nil, options.WithDigest(digest[:])) == nil {
			return key, nil
		}
	}
	return Key{}, ErrBadSignature
}

// VerifyBlob checks a `cosign sign-blob` signature of blob and that the key
// that made it was valid at signedAt, and returns the key. Give the signed
// publication time of the blob, and the current time only for a blob that
// carries no signed time.
func (s KeySet) VerifyBlob(blob, sig []byte, signedAt time.Time) (Key, error) {
	key, err := s.Verify(sha256.Sum256(blob), sig)
	if err != nil {
		return Key{}, err
	}
	if err := key.CheckTime(signedAt); err != nil {
		return Key{}, err
	}
	return key, nil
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
