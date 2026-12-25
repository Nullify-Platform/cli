package operator

import (
	"context"
)

// releaseSecrets are the Secrets of the licence and the install identity that the release reads.
type releaseSecrets struct {
	// Installed is false when the cluster has no release. The names are then the defaults of the chart.
	Installed bool
	// License holds license.json and revocations.json (license.existingSecret).
	License string
	// Generated holds install-id (advanced.secrets.generatedSecret).
	Generated string
	// Signing and SigningKey name the install usage signing key (billing.cloud.installKeySecret).
	Signing    string
	SigningKey string
}

// readReleaseSecrets returns the Secrets that the values of the installed release name. A name that the
// values leave empty is the default of the chart.
func readReleaseSecrets(ctx context.Context, k *kube) (releaseSecrets, error) {
	refs := defaultReleaseSecrets(k)
	installed, err := k.releaseInstalled(ctx)
	if err != nil || !installed {
		return refs, err
	}
	refs.Installed = true

	values, raw, err := installedValues(ctx, k)
	if err != nil {
		return refs, err
	}
	refs.License = firstNonEmpty(values.License.ExistingSecret, refs.License)
	refs.Generated = firstNonEmpty(values.Advanced.Secrets.GeneratedSecret, refs.Generated)
	refs.Signing = refs.Generated
	if secret, _ := lookupValue(raw, []string{"billing", "cloud", "installKeySecret", "name"}); secret != "" {
		key, _ := lookupValue(raw, []string{"billing", "cloud", "installKeySecret", "key"})
		refs.Signing, refs.SigningKey = secret, firstNonEmpty(key, usageSigningKeyName)
	}
	return refs, nil
}

func defaultReleaseSecrets(k *kube) releaseSecrets {
	generated := name(k.release, "generated")
	return releaseSecrets{License: firstNonEmpty(k.licenseSecret, name(k.release, "license")), Generated: generated, Signing: generated, SigningKey: usageSigningKeyName}
}

// signingRef returns the Secret and the key of the install usage signing key. The flags secret and key win
// over the values of the release. A secret flag without a key flag uses the default key name.
func (r releaseSecrets) signingRef(secret, key string) (string, string) {
	if secret != "" {
		return secret, firstNonEmpty(key, usageSigningKeyName)
	}
	return r.Signing, firstNonEmpty(key, r.SigningKey)
}
