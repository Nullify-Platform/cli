package operator

import (
	"fmt"
	"io"
	"time"
)

const (
	// licenseExpiryNotice is how long before expiry a licence warns the operator to renew.
	licenseExpiryNotice = 30 * 24 * time.Hour
	// licenseInstallHint is the command an operator runs to install a new licence file.
	licenseInstallHint = "nullify selfhosted license install <license.json> --apply"
	// licenseRenewFix tells the operator how to request and install a replacement licence.
	licenseRenewFix = "Ask Nullify for a new licence, then run " + licenseInstallHint
	// licenseRenewNextStep is the formatted next step for human-readable licence status output.
	licenseRenewNextStep = "Ask Nullify for a new licence, then run: " + licenseInstallHint
	// licenseNoRenewal says that the licence sync does not run for the install.
	licenseNoRenewal = "This install does not receive a renewal from Nullify: install each licence file with " + licenseInstallHint
)

// Licence status values returned by evaluateLicenseClaims.
const (
	licenseStateActive       = "active"
	licenseStateExpiringSoon = "expiring_soon"
	licenseStateGrace        = "grace"
	licenseStateExpired      = "expired"
	licenseStateNotYetValid  = "not_yet_valid"
	licenseStateUnknown      = "unknown"
)

// LicenseStatus is the decoded status of a licence file or of the installed
// licence. The CLI does not check the signature: license install and doctor
// verify it in the cluster.
type LicenseStatus struct {
	Verified          bool       `json:"verified"`
	HasCredential     bool       `json:"hasCredential"`
	ID                string     `json:"id,omitempty"`
	Customer          string     `json:"customer,omitempty"`
	Plan              string     `json:"plan,omitempty"`
	InstallID         string     `json:"installId,omitempty"`
	Connectivity      string     `json:"connectivity"`
	Region            string     `json:"region,omitempty"`
	AISource          string     `json:"aiSource,omitempty"`
	State             string     `json:"state"`
	NotBefore         *time.Time `json:"notBefore,omitempty"`
	ExpiresAt         *time.Time `json:"expiresAt,omitempty"`
	GraceEndsAt       *time.Time `json:"graceEndsAt,omitempty"`
	GraceDays         int        `json:"graceDays,omitempty"`
	DaysUntilExpiry   int        `json:"daysUntilExpiry"`
	DaysUntilGraceEnd int        `json:"daysUntilGraceEnd"`
	Warning           string     `json:"warning,omitempty"`
	NextStep          string     `json:"nextStep,omitempty"`
	// RenewalNote says that the installed licence is not renewed by itself, and what to do.
	RenewalNote string `json:"renewalNote,omitempty"`
}

// daysRemaining returns the whole days from now until target, or 0 when target is not after now.
func daysRemaining(target, now time.Time) int {
	if !target.After(now) {
		return 0
	}
	return int(target.Sub(now) / (24 * time.Hour))
}

// formatDaysRemaining formats the time left from now until target with unit (such as "left" or "remaining").
func formatDaysRemaining(target, now time.Time, unit string) string {
	if !target.After(now) {
		return "0 days " + unit
	}
	days := daysRemaining(target, now)
	switch days {
	case 0:
		return "<1 day " + unit
	case 1:
		return "1 day " + unit
	default:
		return fmt.Sprintf("%d days %s", days, unit)
	}
}

// evaluateLicenseClaims computes the operator-facing status of decoded licence claims at now.
func evaluateLicenseClaims(claims LicenseClaims, hasCredential bool, now time.Time) LicenseStatus {
	graceDays := max(claims.GraceDays, 0)
	p := InstallProfileFromLicense(claims)
	st := LicenseStatus{
		Verified:      false,
		HasCredential: hasCredential,
		ID:            claims.ID,
		Customer:      claims.Customer,
		Plan:          claims.Plan,
		InstallID:     claims.InstallID,
		Connectivity:  string(p.EffectiveConnectivity()),
		Region:        p.Region,
		AISource:      string(p.AISource),
		GraceDays:     graceDays,
		State:         licenseStateUnknown,
	}
	if !claims.NotBefore.IsZero() {
		notBefore := claims.NotBefore.UTC()
		st.NotBefore = &notBefore
	}
	var exp, graceEnd time.Time
	if !claims.ExpiresAt.IsZero() {
		exp = claims.ExpiresAt.UTC()
		graceEnd = claims.ExpiresAt.AddDate(0, 0, graceDays).UTC()
		st.ExpiresAt = &exp
		if graceDays > 0 {
			st.GraceEndsAt = &graceEnd
		}
		st.DaysUntilExpiry = daysRemaining(exp, now)
		st.DaysUntilGraceEnd = daysRemaining(graceEnd, now)
	}

	switch {
	case !claims.NotBefore.IsZero() && now.Before(claims.NotBefore):
		st.State = licenseStateNotYetValid
		st.Warning = fmt.Sprintf("licence is not valid until %s", claims.NotBefore.UTC().Format(time.DateOnly))
	case claims.ExpiresAt.IsZero():
		st.State = licenseStateUnknown
	case !now.Before(graceEnd):
		st.State = licenseStateExpired
		if graceDays > 0 {
			st.Warning = fmt.Sprintf("licence expired on %s and its grace period ended on %s (no new scans run; only administrators can sign in)",
				exp.Format(time.DateOnly), graceEnd.Format(time.DateOnly))
		} else {
			st.Warning = fmt.Sprintf("licence expired on %s (no new scans run; only administrators can sign in)",
				exp.Format(time.DateOnly))
		}
		st.NextStep = licenseRenewNextStep
	case !now.Before(exp):
		st.State = licenseStateGrace
		st.Warning = fmt.Sprintf("licence expired on %s and runs in grace until %s (%s)",
			exp.Format(time.DateOnly), graceEnd.Format(time.DateOnly), formatDaysRemaining(graceEnd, now, "left"))
		st.NextStep = licenseRenewNextStep
	case exp.Sub(now) <= licenseExpiryNotice:
		st.State = licenseStateExpiringSoon
		st.Warning = fmt.Sprintf("licence expires on %s (%s)",
			exp.Format(time.DateOnly), formatDaysRemaining(exp, now, "left"))
		st.NextStep = licenseRenewNextStep
	default:
		st.State = licenseStateActive
	}
	return st
}

// licenseShowResult builds the JSON payload of nullify selfhosted license show,
// keeping the original verified, hasCredential and license keys and adding computed summary fields.
func licenseShowResult(claims LicenseClaims, hasCredential bool, now time.Time) map[string]any {
	st := evaluateLicenseClaims(claims, hasCredential, now)
	result := map[string]any{
		"verified":          false,
		"hasCredential":     hasCredential,
		"state":             st.State,
		"connectivity":      st.Connectivity,
		"daysUntilExpiry":   st.DaysUntilExpiry,
		"daysUntilGraceEnd": st.DaysUntilGraceEnd,
		"license":           claims,
	}
	if st.GraceEndsAt != nil {
		result["graceEndsAt"] = *st.GraceEndsAt
	}
	if st.Warning != "" {
		result["warning"] = st.Warning
	}
	if st.NextStep != "" {
		result["nextStep"] = st.NextStep
	}
	return result
}

func humanLicenseState(state string) string {
	switch state {
	case licenseStateActive:
		return "active"
	case licenseStateExpiringSoon:
		return "expiring soon"
	case licenseStateGrace:
		return "grace"
	case licenseStateExpired:
		return "expired / read-only"
	case licenseStateNotYetValid:
		return "not yet valid"
	default:
		return "unknown"
	}
}

// printLicenseStatus prints a human-readable summary of a licence's identity,
// connectivity, expiry and renewal next step.
func printLicenseStatus(w io.Writer, st LicenseStatus, now time.Time) error {
	line := func(format string, args ...any) error {
		_, err := fmt.Fprintf(w, format+"\n", args...)
		return err
	}

	identity := firstNonEmpty(st.ID, "unknown")
	if st.Customer != "" || st.Plan != "" {
		identity += fmt.Sprintf(" (%s, plan %s)", firstNonEmpty(st.Customer, "-"), firstNonEmpty(st.Plan, "-"))
	}
	if err := line("Licence:      %s", identity); err != nil {
		return err
	}
	if st.InstallID != "" {
		if err := line("Install:      %s", st.InstallID); err != nil {
			return err
		}
	}
	if err := line("Connectivity: %s", st.Connectivity); err != nil {
		return err
	}
	if st.Region != "" {
		if err := line("Region:       %s", st.Region); err != nil {
			return err
		}
	}
	if st.AISource != "" {
		if err := line("AI:           %s", st.AISource); err != nil {
			return err
		}
	}
	if err := line("State:        %s", humanLicenseState(st.State)); err != nil {
		return err
	}
	if st.ExpiresAt != nil {
		expires := st.ExpiresAt.UTC().Format(time.DateOnly)
		if st.ExpiresAt.After(now) {
			expires += fmt.Sprintf(" (%s)", formatDaysRemaining(*st.ExpiresAt, now, "left"))
		} else {
			expires += " (expired)"
		}
		if err := line("Expires:      %s", expires); err != nil {
			return err
		}
	}
	if st.GraceEndsAt != nil {
		grace := st.GraceEndsAt.UTC().Format(time.DateOnly)
		if st.GraceEndsAt.After(now) {
			grace += fmt.Sprintf(" (%s)", formatDaysRemaining(*st.GraceEndsAt, now, "left"))
		} else {
			grace += " (ended)"
		}
		if err := line("Grace ends:   %s", grace); err != nil {
			return err
		}
	} else if st.ExpiresAt != nil {
		if err := line("Grace ends:   none"); err != nil {
			return err
		}
	}
	if err := line("Signature:    not verified (run nullify selfhosted doctor to verify in the cluster)"); err != nil {
		return err
	}
	if st.Warning != "" {
		label := "WARNING"
		if st.State == licenseStateExpired {
			label = "ACTION REQUIRED"
		}
		if err := line("%s: %s", label, st.Warning); err != nil {
			return err
		}
	}
	if st.NextStep != "" {
		if err := line("Next step:    %s", st.NextStep); err != nil {
			return err
		}
	}
	if st.RenewalNote != "" {
		if err := line("Renewal:      %s", st.RenewalNote); err != nil {
			return err
		}
	}
	return nil
}

// installLicenseWarning returns the warning or action-required banner for the
// licence reported by GET /admin/install, or empty strings when no action is needed.
func installLicenseWarning(lic InstallLicense, now time.Time) (label, message string) {
	switch lic.State {
	case "active":
		if lic.ExpiresAt == nil {
			return "", ""
		}
		if !lic.ExpiresAt.After(now) {
			return "WARNING", fmt.Sprintf("licence expired on %s. %s", lic.ExpiresAt.UTC().Format(time.DateOnly), licenseRenewFix)
		}
		if lic.ExpiresAt.Sub(now) <= licenseExpiryNotice {
			return "WARNING", fmt.Sprintf("licence expires on %s (%s). %s",
				lic.ExpiresAt.UTC().Format(time.DateOnly), formatDaysRemaining(*lic.ExpiresAt, now, "left"), licenseRenewFix)
		}
		return "", ""
	case "grace":
		switch {
		case lic.ExpiresAt != nil && lic.GraceEndsAt != nil:
			return "WARNING", fmt.Sprintf("licence expired on %s and runs in grace until %s (%s). %s",
				lic.ExpiresAt.UTC().Format(time.DateOnly), lic.GraceEndsAt.UTC().Format(time.DateOnly), formatDaysRemaining(*lic.GraceEndsAt, now, "left"), licenseRenewFix)
		case lic.GraceEndsAt != nil:
			return "WARNING", fmt.Sprintf("licence has expired and runs in grace until %s (%s). %s",
				lic.GraceEndsAt.UTC().Format(time.DateOnly), formatDaysRemaining(*lic.GraceEndsAt, now, "left"), licenseRenewFix)
		default:
			return "WARNING", "licence has expired and runs in its grace period. " + licenseRenewFix
		}
	case "read_only":
		switch {
		case lic.ExpiresAt != nil && !lic.ExpiresAt.After(now) && lic.GraceEndsAt != nil && lic.GraceEndsAt.After(*lic.ExpiresAt):
			return "ACTION REQUIRED", fmt.Sprintf("licence expired on %s and grace ended on %s (no new scans run; only administrators can sign in). %s",
				lic.ExpiresAt.UTC().Format(time.DateOnly), lic.GraceEndsAt.UTC().Format(time.DateOnly), licenseRenewFix)
		case lic.ExpiresAt != nil && !lic.ExpiresAt.After(now):
			return "ACTION REQUIRED", fmt.Sprintf("licence expired on %s (no new scans run; only administrators can sign in). %s",
				lic.ExpiresAt.UTC().Format(time.DateOnly), licenseRenewFix)
		default:
			return "ACTION REQUIRED", "licence is read-only (no new scans run; only administrators can sign in). " + licenseRenewFix
		}
	case "unlicensed":
		return "ACTION REQUIRED", "licence has expired or is not installed (no new scans run; only administrators can sign in). " + licenseRenewFix
	default:
		return "", ""
	}
}
