package operator

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// installLicenseFile is the licence bundle of nullify selfhosted install --license.
type installLicenseFile struct {
	path   string
	bundle LicenseBundle
	claims LicenseClaims
	secret string
}

// readInstallLicense reads the licence bundle of --license.
func readInstallLicense(path string) (*installLicenseFile, error) {
	bundle, err := readLicenseBundle(path)
	if err != nil {
		return nil, err
	}
	claims, err := bundle.claims()
	if err != nil {
		return nil, err
	}
	return &installLicenseFile{path: path, bundle: bundle, claims: claims}, nil
}

// prepareInstallLicense refuses values that conflict with the licence, and
// adds a values file with the settings that the licence decides after the
// other values files, so that they apply. The licence is the one that
// writeInstallLicense leaves in the licence Secret: a newer installed licence
// of the same install decides the settings in place of the file. It returns a
// function that removes that file.
func prepareInstallLicense(ctx context.Context, k *kube, o *releaseOptions) (func(), error) {
	lic := o.license
	lic.secret = name(k.release, "license")
	secretSet := false
	if secret, ok := valuesSetting(o.values, []string{"license", "existingSecret"}); ok && secret != "" {
		lic.secret, secretSet = secret, true
	}

	_, installed, _, err := readSecret(ctx, k, lic.secret)
	if err != nil {
		return nil, err
	}
	bundle := withInstalledLicense(lic.bundle, installed)
	if kept, _, ok := newerInstalledLicense(lic.bundle, installed); ok {
		bundle = kept
	}
	claims, err := bundle.claims()
	if err != nil {
		return nil, err
	}
	settings, err := licenseSettings(claims)
	if err != nil {
		return nil, err
	}
	if err := checkLicenseSettings(settings, o.values, o.set); err != nil {
		return nil, err
	}
	if !secretSet {
		settings = append(settings, licenseSetting{path: []string{"license", "existingSecret"}, value: lic.secret})
	}

	file, cleanup, err := writeLicenseValues(settings)
	if err != nil {
		return nil, err
	}
	o.values = append(o.values, file)

	var names []string
	for _, setting := range settings {
		names = append(names, setting.option()+"="+setting.value)
	}
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: licence %s (customer %s, not verified yet) sets %s\n", claims.ID, claims.Customer, strings.Join(names, ", "))
	return cleanup, nil
}

// valuesSetting returns the last value of path in the values files.
func valuesSetting(files []string, path []string) (string, bool) {
	var found string
	var ok bool
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		var values map[string]any
		if yaml.Unmarshal(raw, &values) != nil {
			continue
		}
		if value, set := lookupValue(values, path); set {
			found, ok = value, true
		}
	}
	return found, ok
}

// writeInstallLicense writes the licence bundle to the licence Secret of the
// release. The credential gets its own key when the chart of values and the
// chart of a release that runs now both read it there. When the Secret holds a
// newer licence of the same install, for example one that the licence sync
// installed, it keeps that licence and lic then holds it.
func writeInstallLicense(ctx context.Context, k *kube, values *chartValues, lic *installLicenseFile) error {
	current, installed, _, err := readSecret(ctx, k, lic.secret)
	if err != nil {
		return err
	}
	if kept, claims, ok := newerInstalledLicense(lic.bundle, installed); ok {
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: Secret %s has licence %s, newer than licence %s of %s; kept it\n",
			lic.secret, claims.ID, lic.claims.ID, filepath.Base(lic.path))
		lic.bundle, lic.claims = kept, claims
		return nil
	}
	lic.bundle = withInstalledLicense(lic.bundle, installed)
	if lic.claims, err = lic.bundle.claims(); err != nil {
		return err
	}
	split := values != nil && values.facts.splitsCredential()
	if split {
		running, found, err := splitCredentialFact(ctx, k)
		if err != nil {
			return err
		}
		split = running || !found
	}
	data, err := renewedLicenseData(lic.bundle, installed, split, time.Now())
	if err != nil {
		return err
	}
	if err := writeSecretVersion(ctx, k, k.namespace, lic.secret, "Opaque", data, nil, current.Metadata.ResourceVersion); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: wrote %s to Secret %s\n", filepath.Base(lic.path), lic.secret)
	return nil
}

// verifyInstallLicense checks the installed licence with the release.
func verifyInstallLicense(ctx context.Context, k *kube, lic *installLicenseFile) error {
	installID, err := secretValue(ctx, k, name(k.release, "generated"), "install-id")
	if err != nil {
		return fmt.Errorf("read the install id: %w", err)
	}
	summary, err := k.licenseAuthority().Verify(ctx, LicenseRequest{License: lic.bundle.License, Secret: lic.secret, InstallID: string(installID)})
	if err != nil {
		return fmt.Errorf("verify the licence: %w", err)
	}
	if len(summary.Problems) > 0 {
		var details []string
		for _, problem := range summary.Problems {
			details = append(details, problem.Check+": "+problem.Detail)
		}
		return fmt.Errorf("%w: %s", ErrLicenseConflict, strings.Join(details, "; "))
	}
	_, _ = fmt.Fprintf(k.stdout, "licence %s verified: customer %s, plan %s, install %s\n", summary.ID, summary.Customer, summary.Plan, summary.InstallID)
	return nil
}

// newerInstalledLicense returns the licence in the data of the licence Secret,
// with its install credential, when it is a newer licence of the install of
// bundle and the Secret has a credential. Then the Secret needs no write.
func newerInstalledLicense(bundle LicenseBundle, installed map[string][]byte) (LicenseBundle, LicenseClaims, bool) {
	credential, err := credentialOf(installed)
	if err != nil || credential == "" {
		return LicenseBundle{}, LicenseClaims{}, false
	}
	current, err := parseLicenseBundle(installed[licenseSecretKey])
	if err != nil {
		return LicenseBundle{}, LicenseClaims{}, false
	}
	currentClaims, currentErr := current.claims()
	claims, err := bundle.claims()
	if currentErr != nil || err != nil || claims.InstallID != currentClaims.InstallID || !olderLicense(claims, currentClaims) {
		return LicenseBundle{}, LicenseClaims{}, false
	}
	return LicenseBundle{License: current.License, Credential: credential}, currentClaims, true
}
