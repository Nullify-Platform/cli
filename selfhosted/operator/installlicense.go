package operator

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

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
// other values files, so that they apply. It returns a function that removes
// that file.
func prepareInstallLicense(k *kube, o *releaseOptions) (func(), error) {
	lic := o.license
	settings, err := licenseSettings(lic.claims)
	if err != nil {
		return nil, err
	}
	if err := checkLicenseSettings(settings, o.values, o.set); err != nil {
		return nil, err
	}

	lic.secret = name(k.release, "license")
	if secret, ok := valuesSetting(o.values, []string{"license", "existingSecret"}); ok && secret != "" {
		lic.secret = secret
	} else {
		settings = append(settings, licenseSetting{path: []string{"license", "existingSecret"}, value: lic.secret})
	}

	dir, err := os.MkdirTemp("", "nullify-license-values-")
	if err != nil {
		return nil, fmt.Errorf("create the licence values file: %w", err)
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	raw, err := yaml.Marshal(licenseValues(settings))
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("encode the licence values: %w", err)
	}
	file := filepath.Join(dir, "license-values.yaml")
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		cleanup()
		return nil, fmt.Errorf("write the licence values file: %w", err)
	}
	o.values = append(o.values, file)

	var names []string
	for _, setting := range settings {
		names = append(names, setting.option()+"="+setting.value)
	}
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: licence %s (customer %s, not verified yet) sets %s\n", lic.claims.ID, lic.claims.Customer, strings.Join(names, ", "))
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
// release.
func writeInstallLicense(ctx context.Context, k *kube, lic *installLicenseFile) error {
	data, err := lic.bundle.licenseSecretData()
	if err != nil {
		return err
	}
	if err := writeSecret(ctx, k, k.namespace, lic.secret, "Opaque", data, nil); err != nil {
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
