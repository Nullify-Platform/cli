package operator

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// licenseCredentialKey is the key of the install credential in the licence Secret of a release that keeps it
// apart from the signed licence, so that only the Pods that call Nullify mount it.
const licenseCredentialKey = "install-credential"

// missingCredentialFix is the way out of a licence Secret that has no install credential.
const missingCredentialFix = "The first licence file of this installation holds the credential: run nullify selfhosted license install <that file> --apply. " +
	"It gives back the credential and keeps a newer installed licence. When the file is lost, ask Nullify for a new credential"

// joinedLicense returns the licence file of the data of a licence Secret, with the install credential that
// the Secret keeps under licenseCredentialKey. A licence file that has a credential stays as it is.
func joinedLicense(data map[string][]byte) ([]byte, error) {
	raw := data[licenseSecretKey]
	credential := strings.TrimSpace(string(data[licenseCredentialKey]))
	if len(raw) == 0 || credential == "" {
		return raw, nil
	}
	bundle, err := parseLicenseBundle(raw)
	if err != nil {
		return nil, err
	}
	if bundle.Credential != "" {
		return raw, nil
	}
	bundle.Credential = credential
	return bundle.encode()
}

// licenseSecretFile returns the licence file of a licence Secret, with the install credential.
func licenseSecretFile(ctx context.Context, k *kube, secret string) ([]byte, error) {
	_, data, found, err := readSecret(ctx, k, secret)
	if err != nil {
		return nil, err
	}
	if !found || len(data[licenseSecretKey]) == 0 {
		return nil, fmt.Errorf("%w: Secret %s has no %s", ErrReleaseMissing, secret, licenseSecretKey)
	}
	return joinedLicense(data)
}

// credentialOf returns the install credential in the data of a licence Secret, or an empty string when it
// holds none. It fails for a licence file that it cannot read, which can hold a credential.
func credentialOf(installed map[string][]byte) (string, error) {
	if raw := installed[licenseSecretKey]; len(raw) > 0 {
		bundle, err := parseLicenseBundle(raw)
		if err != nil {
			return "", err
		}
		if bundle.Credential != "" {
			return bundle.Credential, nil
		}
	}
	return strings.TrimSpace(string(installed[licenseCredentialKey])), nil
}

// withInstalledLicense returns bundle, or the installed licence with the credential of bundle when the Secret
// has no credential and bundle is older. So the first licence file gives back a credential that was lost.
func withInstalledLicense(bundle LicenseBundle, installed map[string][]byte) LicenseBundle {
	credential, err := credentialOf(installed)
	if err != nil || credential != "" || bundle.Credential == "" || len(installed[licenseSecretKey]) == 0 {
		return bundle
	}
	current, err := parseLicenseBundle(installed[licenseSecretKey])
	if err != nil {
		return bundle
	}
	currentClaims, currentErr := current.claims()
	claims, err := bundle.claims()
	if currentErr != nil || err != nil || claims.InstallID != currentClaims.InstallID || !olderLicense(claims, currentClaims) {
		return bundle
	}
	return LicenseBundle{License: current.License, Credential: bundle.Credential}
}

// splitCredentialFact reports whether the chart of the installed release reads the install credential under
// licenseCredentialKey. found is false when the cluster has no release.
func splitCredentialFact(ctx context.Context, k *kube) (split, found bool, err error) {
	configMap := name(k.release, "operator")
	out, err := k.kubectlIn(ctx, "get", "configmap", configMap, "--ignore-not-found", "--output=json")
	if err != nil {
		return false, false, fmt.Errorf("read the facts of release %s: %w", k.release, err)
	}
	if strings.TrimSpace(string(out)) == "" {
		return false, false, nil
	}
	var object manifestObject
	if err := json.Unmarshal(out, &object); err != nil {
		return false, true, fmt.Errorf("decode ConfigMap %s: %w", configMap, err)
	}
	var facts chartFacts
	if raw := object.Data["facts.json"]; raw != "" {
		if err := json.Unmarshal([]byte(raw), &facts); err != nil {
			return false, true, fmt.Errorf("%w: decode facts.json of ConfigMap %s: %w", ErrCommand, configMap, err)
		}
	}
	return facts.splitsCredential(), true, nil
}

func (f chartFacts) splitsCredential() bool {
	return f.LicenseCredentialKey == licenseCredentialKey
}

// joinLicenseSecretFor puts the install credential back into the licence file before helm rolls the release
// back to a revision whose chart reads it only there. Every chart accepts that form.
func joinLicenseSecretFor(ctx context.Context, k *kube, revision int) error {
	values, _, err := installedValues(ctx, k)
	if err != nil {
		return err
	}
	secret := firstNonEmpty(values.License.ExistingSecret, name(k.release, "license"))
	current, data, _, err := readSecret(ctx, k, secret)
	if err != nil {
		return err
	}
	if len(data[licenseCredentialKey]) == 0 {
		return nil
	}

	manifest, err := k.helm(ctx, "get", "manifest", k.release, "--revision", strconv.Itoa(revision))
	if err != nil {
		return fmt.Errorf("read the manifest of revision %d: %w", revision, err)
	}
	plan := helmPlan{Manifest: string(manifest)}
	if document, err := plan.document("ConfigMap", name(k.release, "operator")); err == nil && strings.Contains(string(document), licenseCredentialKey) {
		return nil
	}

	joined, err := joinedLicense(data)
	if err != nil {
		return fmt.Errorf("read the licence of Secret %s: %w", secret, err)
	}
	data[licenseSecretKey] = joined
	delete(data, licenseCredentialKey)
	return writeSecretVersion(ctx, k, k.namespace, secret, "Opaque", data, nil, current.Metadata.ResourceVersion)
}
