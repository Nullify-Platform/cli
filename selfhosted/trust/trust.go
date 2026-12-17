// Package trust holds the public keys that sign Nullify self-hosted releases,
// with the time window in which each key is valid.
package trust

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"time"
)

// Headers of a PUBLIC KEY block that give its validity window, in RFC 3339.
const (
	HeaderNotBefore = "Not-Before"
	HeaderNotAfter  = "Not-After"
)

// ErrNoReleaseKeys is returned when the key set has no key.
var ErrNoReleaseKeys = errors.New("this CLI build has no Nullify release signing key, so it accepts no self-hosted release")

// ErrMalformedKeys is returned for a key file that does not parse.
var ErrMalformedKeys = errors.New("malformed release key file")

// ErrNoValidKey is returned when no key of the set is valid at a time.
var ErrNoValidKey = errors.New("no release signing key is valid at that time")

//go:embed release-keys.pem
var releaseKeys []byte

// Key is a release signing public key.
type Key struct {
	PublicKey *ecdsa.PublicKey
	// Fingerprint is the lowercase hex SHA-256 of the DER (PKIX) public key,
	// as release.json signing.keyFingerprint states it.
	Fingerprint string
	NotBefore   time.Time
	// NotAfter is the end of the window, or zero when the key has no end.
	NotAfter time.Time
}

// ValidAt reports whether the key is valid at t.
func (k Key) ValidAt(t time.Time) bool {
	return !t.Before(k.NotBefore) && (k.NotAfter.IsZero() || t.Before(k.NotAfter))
}

// KeySet is a list of release signing keys.
type KeySet []Key

// ReleaseKeys returns the release signing keys that the CLI embeds. It returns
// ErrNoReleaseKeys when the build lists none.
func ReleaseKeys() (KeySet, error) {
	keys, err := ParseKeys(releaseKeys)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, ErrNoReleaseKeys
	}
	return keys, nil
}

// ParseKeys reads the PUBLIC KEY blocks of a key file. Text outside the blocks
// is ignored. Each block needs a Not-Before header.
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
	return Key{PublicKey: public, Fingerprint: hex.EncodeToString(sum[:]), NotBefore: notBefore, NotAfter: notAfter}, nil
}

// ValidAt returns the keys that are valid at t, or ErrNoValidKey.
func (s KeySet) ValidAt(t time.Time) (KeySet, error) {
	var valid KeySet
	for _, key := range s {
		if key.ValidAt(t) {
			valid = append(valid, key)
		}
	}
	if len(valid) == 0 {
		return nil, fmt.Errorf("%w: %s", ErrNoValidKey, t.UTC().Format(time.RFC3339))
	}
	return valid, nil
}

// ByFingerprint returns the key with the fingerprint.
func (s KeySet) ByFingerprint(fingerprint string) (Key, bool) {
	for _, key := range s {
		if key.Fingerprint == fingerprint {
			return key, true
		}
	}
	return Key{}, false
}
