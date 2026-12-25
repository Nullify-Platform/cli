package operator

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// DoctorFix is one fix that doctor --fix found.
type DoctorFix struct {
	// Name is pull-secret, license, install-keys, secrets-init, object-store-users, helm-pending or lock.
	Name   string `json:"name"`
	Detail string `json:"detail"`
	// Command is the command that makes the fix.
	Command string `json:"command"`
	// Safe is true when doctor --fix --apply makes the fix: it changes no
	// workload and loses no data. Other fixes are printed only.
	Safe    bool   `json:"safe"`
	Applied bool   `json:"applied,omitempty"`
	Error   string `json:"error,omitempty"`
}

// doctorFixes finds the fixes of the problems that doctor found, and with
// apply makes the safe fixes: new image pull Secrets, the licence Secret
// from a newer --license file, the Secrets that secrets init makes, and the
// object store users and the admission policies.
func (s *settings) doctorFixes(ctx context.Context, k *kube, values *chartValues, r *report, apply bool) ([]DoctorFix, error) {
	var fixes []DoctorFix
	var runs []func(context.Context) error
	add := func(fix DoctorFix, run func(context.Context) error) {
		fixes = append(fixes, fix)
		runs = append(runs, run)
	}
	state, stateErr := readMaintenanceState(ctx, k)
	addLocked := func(fix DoctorFix, run func(context.Context) error) {
		if !apply && stateErr == nil && (state.running() || state.Journal.unfinished() && !state.Journal.allowsRepair()) {
			fix.Safe, fix.Command = false, state.endCommand()
			fix.Detail += ". An open operation must end first: see the command, then run doctor --fix again"
		} else if stateErr == nil && state.Journal.allowsRepair() {
			fix.Command = "nullify selfhosted doctor --fix --apply"
		}
		add(fix, func(ctx context.Context) error { return repairUnderLease(ctx, k, operationDoctor, run) })
	}

	pull, initNeeded, keysLost, usersMissing, policies := false, false, false, false, false
	for _, result := range r.results {
		if result.status != statusFail && result.status != statusWarn {
			continue
		}
		if strings.HasPrefix(result.check, "image pull credentials") {
			pull = true
		}
		if result.fix == secretsInitFix {
			initNeeded = true
		}
		if result.fix == lostKeysFix {
			keysLost = true
		}
		if result.fix == objectStoreUsersFix {
			usersMissing = true
		}
		if result.fix == policyFix {
			policies = true
		}
	}
	if pull && values != nil && values.Advanced.Images.PullCredentials.Enabled {
		secret := firstNonEmpty(values.Advanced.Images.PullCredentials.SecretName, name(k.release, "registry"))
		namespaces := []string{k.namespace}
		if jobs := values.jobsNamespace(k.namespace); jobs != k.namespace {
			namespaces = append(namespaces, jobs)
		}
		add(DoctorFix{Name: "pull-secret", Safe: true, Detail: "write new image pull Secrets " + secret + " with a registry login of the licence credential",
			Command: pullSecretFix}, func(ctx context.Context) error {
			_, err := s.writePullSecrets(ctx, k, values, secret, namespaces)
			return err
		})
	}

	if fix, run := s.licenseFix(ctx, k); fix != nil {
		add(*fix, run)
	}
	if keysLost {
		add(DoctorFix{Name: "install-keys", Detail: "the installed release has lost encryption keys, and new keys cannot read its stored credentials: " + lostKeysFix,
			Command: "nullify selfhosted restore --from <backup> --secrets-key <key> --secrets-only --only-missing"}, nil)
	}
	if initNeeded && values != nil {
		addLocked(DoctorFix{Name: "secrets-init", Safe: true, Detail: "add the missing install keys and generated Secrets; existing values do not change",
			Command: secretsInitFix}, func(ctx context.Context) error {
			return initSecretsChecked(ctx, k, values, keyGuard{newKeys: func(ctx context.Context) error { return s.checkNewKeys(ctx, k, values, "") }})
		})
	}
	if usersMissing && values != nil {
		addLocked(DoctorFix{Name: "object-store-users", Safe: true, Detail: "run the bucket Job again, which makes the object store users and fills Secret " + values.facts.Blob.UsersSecret,
			Command: "nullify selfhosted doctor --fix --apply"}, func(ctx context.Context) error { return rerunBucketJob(ctx, k, values) })
	}
	if policies {
		addLocked(DoctorFix{Name: "admission-policies", Safe: true, Detail: "write the missing and changed admission policies of the installed release again",
			Command: "nullify selfhosted doctor --fix --apply"}, func(ctx context.Context) error { return restorePolicies(ctx, k) })
	}
	if p, err := readPendingRevision(ctx, k); err == nil && p != nil {
		fix, run := DoctorFix{Name: "helm-pending", Detail: p.explain(ctx, k).Error()}, func(ctx context.Context) error {
			return repairUnderLease(ctx, k, operationDoctor, func(ctx context.Context) error { return freeStaleRevision(ctx, k, nil, s.timeoutValue(), time.Now()) })
		}
		switch {
		case stateErr != nil:
			fix.Command, run = "nullify selfhosted maintenance status", nil
		case state.Journal.unfinished() || state.Lease != nil:
			fix.Command, run = state.endCommand(), nil
		case p.Info.Status == pendingInstall:
			fix.Command, run = k.helmHint("uninstall "+k.release), nil
		default:
			fix.Command, fix.Safe = "nullify selfhosted doctor --fix --apply", true
			_, recordErr := readHelmRecord(ctx, k, p.Version)
			if err := errors.Join(recordErr, detectReleaseOwner(ctx, k).checkMutation(k)); err != nil {
				fix.Detail, fix.Command, fix.Safe, run = fmt.Sprintf("%v: %s, and the CLI cannot free the release: %v", ErrHelmPending, p.describe(k), err), k.helmHint("history "+k.release), false, nil
			}
		}
		add(fix, run)
	}
	if stateErr == nil {
		if result := state.judge(ctx, k); result.status == statusFail || result.status == statusWarn && !state.running() {
			add(DoctorFix{Name: "lock", Detail: result.detail + ". " + result.fix, Command: state.endCommand()}, nil)
		}
	}

	if !apply {
		return fixes, nil
	}
	var errs []error
	for i := range fixes {
		if !fixes[i].Safe || runs[i] == nil {
			continue
		}
		if err := runs[i](ctx); err != nil {
			fixes[i].Error = err.Error()
			errs = append(errs, fmt.Errorf("fix %s: %w", fixes[i].Name, err))
			continue
		}
		fixes[i].Applied = true
	}
	return fixes, errors.Join(errs...)
}

// checkLicenseFile warns about a licence file of --license or the profile that
// cannot be read. Without the warning, doctor would offer no licence fix and
// give no reason.
func (s *settings) checkLicenseFile(r *report) {
	if s.g.license == "" {
		return
	}
	if _, err := readInstallLicense(s.g.license); err != nil {
		r.add(checkResult{check: "licence file", status: statusWarn, detail: s.g.license + ": " + err.Error(),
			fix: "pass the licence file of this install with --license, or correct the path in the install profile"})
	}
}

// licenseFix returns the fix that writes the --license file to the licence
// Secret of the release, when the file is newer than the Secret, the Secret
// is missing, or the Secret lost the install credential that the file has.
func (s *settings) licenseFix(ctx context.Context, k *kube) (*DoctorFix, func(context.Context) error) {
	if s.g.license == "" {
		return nil, nil
	}
	lic, err := readInstallLicense(s.g.license)
	if err != nil {
		return nil, nil
	}
	lic.secret = name(k.release, "license")
	values, computed, valuesErr := installedValues(ctx, k)
	if valuesErr == nil && values.License.ExistingSecret != "" {
		lic.secret = values.License.ExistingSecret
	}
	installed, err := licenseSecretFile(ctx, k, lic.secret)
	detail := "write " + s.g.license + " (licence " + lic.claims.ID + ", expires " + lic.claims.ExpiresAt.UTC().Format(time.DateOnly) + ") to Secret " + lic.secret
	if err == nil {
		if bytes.Equal(bytes.TrimSpace(installed), bytes.TrimSpace(mustLicenseJSON(lic))) {
			return nil, nil
		}
		current, err := parseLicenseBundle(installed)
		if err == nil {
			returnsCredential := current.Credential == "" && lic.bundle.Credential != ""
			if claims, err := current.claims(); err == nil && !returnsCredential && (claims.ID == lic.claims.ID || olderLicense(lic.claims, claims)) {
				return nil, nil
			}
		}
		detail = "renew: " + detail
	}
	fix := &DoctorFix{Name: "license", Safe: true, Detail: detail, Command: "nullify selfhosted license install " + s.g.license + " --apply"}
	run := func(ctx context.Context) error {
		refs, err := readReleaseSecrets(ctx, k)
		if err != nil {
			return err
		}
		return installLicense(ctx, k, licenseInstallOptions{secret: lic.secret}.withDefaults(refs), lic.bundle)
	}
	if valuesErr != nil {
		released, err := k.releaseInstalled(ctx)
		switch {
		case err != nil:
			return uncheckedLicenseFix(fix, "doctor cannot find out if release "+k.release+" is installed ("+err.Error()+")", k.helmHint(strings.Join(append(append([]string{"list"}, helmListAnyStatus...), "--filter", "'^"+k.release+"$'"), " "))), nil
		case released:
			return uncheckedLicenseFix(fix, "the values of release "+k.release+" cannot be read ("+valuesErr.Error()+")", k.helmHint("get values "+k.release+" --all")), nil
		}
		return fix, run
	}

	kept, err := keptLicenseClaims(ctx, k, lic)
	if err != nil {
		return uncheckedLicenseFix(fix, "Secret "+lic.secret+" cannot be read ("+err.Error()+")", k.kubectlHint("get secret "+lic.secret)), nil
	}
	settings, err := licenseSettings(kept)
	if err != nil {
		show := "nullify selfhosted license show " + s.g.license
		if kept.ID != lic.claims.ID {
			show = "nullify selfhosted license show" + k.clusterFlags("--kube-context") + " --namespace " + shellWord(k.namespace) + " --release " + shellWord(k.release)
		}
		return uncheckedLicenseFix(fix, "the settings of licence "+kept.ID+" cannot be read ("+err.Error()+")", show), nil
	}
	if drift := licenseDrift(settings, computed); len(drift) > 0 {
		fix.Safe = false
		fix.Detail += ". The licence changes " + strings.Join(drift, ", ") + ", so the command also upgrades the release on its chart and restarts Pods"
	}
	return fix, run
}

// uncheckedLicenseFix makes fix a fix that doctor does not apply, because it
// cannot check the settings that the licence decides. The reason says what
// failed, and command is the next step of the operator.
func uncheckedLicenseFix(fix *DoctorFix, reason, command string) *DoctorFix {
	fix.Safe = false
	fix.Detail += ". " + reason + ", so doctor cannot check the settings that the licence decides. Inspect the problem with the command below, correct it, then run doctor --fix again"
	fix.Command = command
	return fix
}

// keptLicenseClaims returns the licence that the licence Secret of lic holds
// after the file of lic is installed (keptInstallLicense): a file that gives
// back a lost credential keeps a newer installed licence, and that licence
// decides the settings of the release.
func keptLicenseClaims(ctx context.Context, k *kube, lic *installLicenseFile) (LicenseClaims, error) {
	_, data, _, err := readSecret(ctx, k, lic.secret)
	if err != nil {
		return LicenseClaims{}, err
	}
	bundle, _ := keptInstallLicense(lic.file, data)
	return bundle.claims()
}

// mustLicenseJSON returns the licence document of the Secret data of lic,
// or nil.
func mustLicenseJSON(lic *installLicenseFile) []byte {
	data, err := lic.bundle.licenseSecretData(false)
	if err != nil {
		return nil
	}
	return data[licenseSecretKey]
}

func printFixes(w io.Writer, fixes []DoctorFix, apply bool) {
	if len(fixes) == 0 {
		_, _ = fmt.Fprintln(w, "\nNo fixes: doctor found nothing that a command fixes.")
		return
	}
	_, _ = fmt.Fprintln(w, "\nFixes:")
	for _, fix := range fixes {
		state := "run"
		switch {
		case fix.Applied:
			state = "done"
		case fix.Error != "":
			state = "failed: " + fix.Error
		case fix.Safe && !apply:
			state = "doctor --fix --apply runs it"
		case !fix.Safe:
			state = "run it yourself after you check"
		}
		_, _ = fmt.Fprintf(w, "  - %s: %s\n    %s (%s)\n", fix.Name, fix.Detail, fix.Command, state)
	}
}
