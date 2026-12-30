package operator

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// installLicenseFile is the licence bundle of nullify selfhosted install --license.
// file and fileClaims are the licence of the file. bundle and claims are the
// licence that the run installs: the file, or a newer installed licence that
// resolveInstallLicense keeps.
type installLicenseFile struct {
	path       string
	file       LicenseBundle
	fileClaims LicenseClaims
	secret     string
	// parsedLicense is the licence that the run installs.
	parsedLicense
	// write is false only when the run keeps a newer installed licence that
	// the licence Secret holds with its credential. The run then writes
	// nothing to the Secret.
	write bool
}

// readInstallLicense reads the licence bundle of --license.
func readInstallLicense(path string) (*installLicenseFile, error) {
	bundle, err := readLicenseBundle(path)
	if err != nil {
		return nil, err
	}
	lic, err := newParsedLicense(bundle)
	if err != nil {
		return nil, err
	}
	return &installLicenseFile{path: path, file: bundle, fileClaims: lic.claims, parsedLicense: lic, write: true}, nil
}

// resolveInstallLicense names the licence Secret of the release (the
// license.existingSecret of the values files, else <release>-license), reads
// it, and makes lic hold the licence that the run installs
// (keptInstallLicense). The answers, the settings and the summary of the run
// then come from that licence, and s reads it in place of --license. It
// prints a line when the Secret holds a newer licence than the file.
func resolveInstallLicense(ctx context.Context, k *kube, s *settings, lic *installLicenseFile, values []string) error {
	lic.secret = name(k.release, "license")
	if secret, ok := valuesSetting(values, []string{"license", "existingSecret"}); ok && secret != "" {
		lic.secret = secret
	}
	_, installed, _, err := readSecret(ctx, k, lic.secret)
	if err != nil {
		return err
	}
	bundle, write := keptInstallLicense(lic.file, installed)
	kept, err := newParsedLicense(bundle)
	if err != nil {
		return err
	}
	lic.parsedLicense, lic.write = kept, write
	s.installLicense = lic
	if kept.claims.ID != lic.fileClaims.ID {
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: Secret %s has licence %s, which is newer than licence %s of %s. The installed licence stays, and its settings apply\n",
			lic.secret, kept.claims.ID, lic.fileClaims.ID, filepath.Base(lic.path))
	}
	return nil
}

// keptInstallLicense returns the licence that the licence Secret holds after
// an install of file: a newer installed licence of the same install, with the
// credential of the file when the Secret lost it, else file. write is false
// only when the newer installed licence stays with its own credential.
func keptInstallLicense(file LicenseBundle, installed map[string][]byte) (bundle LicenseBundle, write bool) {
	if kept, ok := newerInstalledLicense(file, installed); ok {
		return kept, false
	}
	return withInstalledLicense(file, installed), true
}

// prepareInstallLicense refuses values that conflict with the licence, and
// adds a values file with the settings that the licence decides after the
// other values files, so that they apply. The licence is the one that
// resolveInstallLicense chose, which must run first. It returns a function
// that removes that file.
func prepareInstallLicense(k *kube, o *releaseOptions) (func(), error) {
	lic := o.license
	claims := lic.claims
	settings, err := licenseSettings(claims)
	if err != nil {
		return nil, err
	}
	if err := checkLicenseSettings(settings, o.values, o.set); err != nil {
		return nil, err
	}
	if secret, ok := valuesSetting(o.values, []string{"license", "existingSecret"}); !ok || secret == "" {
		settings = append(settings, licenseSetting{path: []string{"license", "existingSecret"}, value: lic.secret})
	}

	file, cleanup, err := writeLicenseValues(settings)
	if err != nil {
		return nil, err
	}
	o.values = append(o.values, file)

	var names []string
	for _, setting := range settings {
		if !setting.limitOnly {
			names = append(names, setting.option()+"="+setting.value)
		}
	}
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: licence %s (customer %s, not verified yet%s) sets %s\n", claims.ID, claims.Customer, licenceSource(lic), strings.Join(names, ", "))
	return cleanup, nil
}

// licenceSource says where the licence of lic comes from when it is not the
// file: the licence Secret, which holds a newer licence.
func licenceSource(lic *installLicenseFile) string {
	if lic.claims.ID == lic.fileClaims.ID {
		return ""
	}
	return fmt.Sprintf(", installed in Secret %s and newer than licence %s of %s", lic.secret, lic.fileClaims.ID, filepath.Base(lic.path))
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

// writeInstallLicense writes the licence that resolveInstallLicense chose to
// the licence Secret of the release. The credential gets its own key when the
// chart of values and the chart of a release that runs now both read it there.
// It writes nothing only when it keeps a newer installed licence that the
// Secret holds with its own credential. It stops the run when the Secret
// changed after resolveInstallLicense read it.
func writeInstallLicense(ctx context.Context, k *kube, values *chartValues, lic *installLicenseFile) error {
	current, installed, _, err := readSecret(ctx, k, lic.secret)
	if err != nil {
		return err
	}
	bundle, write := keptInstallLicense(lic.file, installed)
	if !bytes.Equal(bundle.License, lic.bundle.License) || bundle.Credential != lic.bundle.Credential {
		return fmt.Errorf("%w: %s. The run did not write the licence Secret. Run the command again",
			ErrLicenseSecretChanged, licenceSecretChange(lic, installed))
	}
	if !write {
		return nil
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

// licenceSecretChange says how the licence Secret of lic changed after
// resolveInstallLicense read it. When the Secret still holds the planned
// licence, only its install credential changed.
func licenceSecretChange(lic *installLicenseFile, installed map[string][]byte) string {
	if len(installed[licenseSecretKey]) == 0 {
		return fmt.Sprintf("Secret %s now holds no licence, but the run planned with licence %s", lic.secret, lic.claims.ID)
	}
	bundle, err := parseLicenseBundle(installed[licenseSecretKey])
	if err != nil {
		return fmt.Sprintf("Secret %s now holds a licence that cannot be read, but the run planned with licence %s", lic.secret, lic.claims.ID)
	}
	claims, err := bundle.claims()
	if err != nil {
		return fmt.Sprintf("Secret %s now holds a licence that cannot be read, but the run planned with licence %s", lic.secret, lic.claims.ID)
	}
	if claims.ID == lic.claims.ID {
		return fmt.Sprintf("the install credential of licence %s in Secret %s changed during the run", lic.claims.ID, lic.secret)
	}
	return fmt.Sprintf("Secret %s now holds licence %s, but the run planned with licence %s", lic.secret, claims.ID, lic.claims.ID)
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
func newerInstalledLicense(bundle LicenseBundle, installed map[string][]byte) (LicenseBundle, bool) {
	credential, err := credentialOf(installed)
	if err != nil || credential == "" {
		return LicenseBundle{}, false
	}
	current, ok := supersedingLicense(bundle, installed)
	return LicenseBundle{License: current.License, Credential: credential}, ok
}

// supersedingLicense returns the bundle in the data of a licence Secret when
// it is a newer licence of the install of bundle.
func supersedingLicense(bundle LicenseBundle, installed map[string][]byte) (LicenseBundle, bool) {
	raw, err := parseLicenseBundle(installed[licenseSecretKey])
	if err != nil {
		return LicenseBundle{}, false
	}
	current, currentErr := newParsedLicense(raw)
	given, err := newParsedLicense(bundle)
	return raw, currentErr == nil && err == nil && current.newerThan(given)
}
