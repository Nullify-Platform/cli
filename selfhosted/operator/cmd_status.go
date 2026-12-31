package operator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// Planes of nullify selfhosted status.
const (
	planeAuto    = "auto"
	planeAPI     = "api"
	planeCluster = "cluster"
)

// StatusResult is the data of nullify selfhosted status. The fields from
// Release to Maintenance identify the installed release. They hold no time,
// so they change only when the release changes. An empty field is not
// known on that plane. Plane is "api" when the state comes from GET
// /admin/install and "cluster" when it comes from the cluster. APIError tells
// why the API was not used.
type StatusResult struct {
	Release          string `json:"release"`
	Namespace        string `json:"namespace"`
	Revision         int    `json:"revision,omitempty"`
	Version          string `json:"version,omitempty"`
	ChartVersion     string `json:"chartVersion,omitempty"`
	LicenseID        string `json:"licenseId,omitempty"`
	MigrationVersion string `json:"migrationVersion,omitempty"`
	Maintenance      *bool  `json:"maintenance,omitempty"`

	Plane    string        `json:"plane"`
	Install  *InstallState `json:"install,omitempty"`
	APIError string        `json:"apiError,omitempty"`
	Cluster  *ReleaseInfo  `json:"cluster,omitempty"`
}

func statusCommand(s *settings) *cobra.Command {
	plane := planeAuto
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show the state of the install: release, licence, limits, updates and maintenance, or the cluster workloads",
		Long: "status reads GET /admin/install of --host with an API token that has config:read (no cluster credentials):\n" +
			"the release version, the licence, the limits and their use, the billing and AI modes, the usage reports, an\n" +
			"available update, the vulnerability data, the migrations and the maintenance lock. With no host, or an API\n" +
			"without that route, it reads the cluster: the release, its workloads and why any pod is not ready.\n" +
			"--plane api or cluster selects one source.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			result := StatusResult{Release: settingFromEnv(s.release, "K8S_RELEASE", "nullify"), Namespace: settingFromEnv(s.namespace, "K8S_NAMESPACE", "nullify")}
			switch plane {
			case planeAuto, planeAPI, planeCluster:
			default:
				return fmt.Errorf("%w: --plane %q: use auto, api or cluster", ErrInvalidOption, plane)
			}

			if plane != planeCluster && (s.g.host != "" || plane == planeAPI) {
				state, err := s.installState(cmd.Context())
				if err == nil {
					result.Plane, result.Install = planeAPI, state
					held := state.Maintenance.Held
					result.Version = state.Release.Version
					result.LicenseID = state.License.ID
					result.MigrationVersion = state.Migrations.Key
					result.Maintenance = &held
					return emit(cmd, result, func(w io.Writer) error { return printInstallStateAt(w, state, s.now()) })
				}
				if plane == planeAPI || errors.Is(err, ErrAPIAuth) {
					return err
				}
				result.APIError = err.Error()
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "nullify selfhosted: %v; reading the cluster\n", err)
			}

			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			result.Plane = planeCluster
			result.Release, result.Namespace = k.release, k.namespace
			sink, jsonMode := jsonOutput(cmd)
			if jsonMode || s.g.host != "" {
				if info, err := releaseInfo(cmd.Context(), k); err == nil {
					if err := s.checkHost(info.PublicURL.API); err != nil {
						return err
					}
					result.Cluster = &info
				}
			}
			if jsonMode {
				clusterFacts(cmd.Context(), k, &result)
				sink.data, sink.hasData = result, true
			}
			return statusWithLicence(cmd.Context(), k)
		},
	}
	cmd.Flags().StringVar(&plane, "plane", planeAuto, "auto, api (GET /admin/install only) or cluster (kubectl and helm only)")
	return cmd
}

// statusWithLicence prints the status of the release and then checks its
// licence (checkInstalledLicense), which the cluster plane cannot read from
// GET /admin/install.
func statusWithLicence(ctx context.Context, k *kube) error {
	statusErr := status(ctx, k)
	if statusErr != nil && !errors.Is(statusErr, ErrChecksFailed) {
		return statusErr
	}
	r := &report{out: k.stdout}
	values, _, err := installedValues(ctx, k)
	if err != nil {
		r.add(licenseNotChecked("the values of the release cannot be read: " + err.Error()))
		return statusErr
	}
	checkInstalledLicense(ctx, k, values, r)
	return errors.Join(statusErr, r.result())
}

// overLimit explains a count above the limit of the licence, as after a
// renewal with a lower limit. The install keeps what it has and adds no more.
func overLimit(limit InstallLimit) string {
	if limit.Used == nil || limit.Limit <= 0 || *limit.Used <= limit.Limit {
		return ""
	}
	switch limit.Name {
	case "seats":
		return ": OVER THE LIMIT. The people who hold a seat still sign in, and no other person gets a seat until the count is below the limit"
	case "repositories":
		return ": OVER THE LIMIT. The enrolled repositories stay enrolled, and no repository is added until the count is below the limit"
	}
	return ": OVER THE LIMIT"
}

// printInstallState prints the install state as text.
func printInstallState(w io.Writer, state *InstallState) error {
	return printInstallStateAt(w, state, time.Now())
}

func printInstallStateAt(w io.Writer, state *InstallState, now time.Time) error {
	var b strings.Builder
	line := func(format string, args ...any) { _, _ = fmt.Fprintf(&b, format+"\n", args...) }

	line("Release:      %s", firstNonEmpty(state.Release.Version, "unknown"))
	lic := state.License
	licence := lic.State
	if lic.ID != "" {
		licence += fmt.Sprintf(", %s (%s, plan %s)", lic.ID, lic.Customer, lic.Plan)
	}
	if lic.ExpiresAt != nil {
		switch {
		case lic.State == "active" && lic.ExpiresAt.After(now):
			licence += fmt.Sprintf(", expires %s (%s)", lic.ExpiresAt.UTC().Format(time.DateOnly), formatDaysRemaining(*lic.ExpiresAt, now, "left"))
		case !lic.ExpiresAt.After(now):
			licence += ", expired " + lic.ExpiresAt.UTC().Format(time.DateOnly)
		default:
			licence += ", expires " + lic.ExpiresAt.UTC().Format(time.DateOnly)
		}
	}
	if lic.GraceEndsAt != nil {
		switch lic.State {
		case "grace":
			licence += fmt.Sprintf(", grace until %s (%s)", lic.GraceEndsAt.UTC().Format(time.DateOnly), formatDaysRemaining(*lic.GraceEndsAt, now, "left"))
		case "read_only":
			if !lic.GraceEndsAt.After(now) && (lic.ExpiresAt == nil || lic.GraceEndsAt.After(*lic.ExpiresAt)) {
				licence += ", grace ended " + lic.GraceEndsAt.UTC().Format(time.DateOnly)
			}
		}
	}
	if lic.Reason != "" {
		licence += ": " + lic.Reason
	}
	line("Licence:      %s", licence)
	if label, warning := installLicenseWarning(lic, now); warning != "" {
		line("              %s: %s", label, warning)
	}
	p := InstallProfileFromState(state)
	const licenseSyncOff = "off. " + licenseNoRenewal
	switch {
	case state.LicenseSync != nil:
		sync := licenseSyncLine(*state.LicenseSync)
		if sync == "" {
			sync = licenseSyncOff
		}
		line("Licence sync: %s", sync)
	case p.IsAirgapped():
		line("Licence sync: %s", licenseSyncOff)
	}
	if p.Region != "" || p.Connectivity != "" || p.AISource != "" {
		line("Profile:      region %s, %s, AI %s", firstNonEmpty(p.Region, "-"), firstNonEmpty(string(p.Connectivity), "-"), firstNonEmpty(string(p.AISource), "-"))
	}
	line("Modes:        billing %s, AI %s", state.Modes.Billing, state.Modes.AI)
	for _, limit := range state.Limits {
		used := "unknown"
		if limit.Used != nil {
			used = fmt.Sprintf("%g", *limit.Used)
		}
		max := "no limit"
		if limit.Limit > 0 {
			max = fmt.Sprintf("%g", limit.Limit)
		}
		period := ""
		if limit.Period != "" {
			period = " per " + limit.Period
		}
		line("Limit:        %s %s of %s%s%s%s", limit.Name, used, max, period, overLimit(limit), suffix(limit.Error))
	}
	var report string
	if p.IsAirgapped() && state.UsageReport.LastAcknowledgedAt == nil && state.UsageReport.PendingDays == 0 && state.UsageReport.OverdueAt == nil && state.UsageReport.Error == "" {
		report = "offline (export with nullify selfhosted license usage export)"
	} else {
		report = fmt.Sprintf("%d pending days", state.UsageReport.PendingDays)
		if state.UsageReport.LastAcknowledgedAt != nil {
			report = "last acknowledged " + state.UsageReport.LastAcknowledgedAt.UTC().Format(time.RFC3339) + ", " + report
		}
		if due := state.UsageReport.OverdueAt; due != nil {
			report += ", due " + due.UTC().Format(time.RFC3339)
		}
	}
	line("Usage report: %s%s", report, suffix(state.UsageReport.Error))
	if warning := usageReportWarning(state.UsageReport, now); warning != "" {
		line("              WARNING: %s", warning)
	}
	update := "up to date"
	switch {
	case state.Update.Unsupported:
		update = fmt.Sprintf("UNSUPPORTED: older than %s; upgrade to %s", state.Update.MinSupportedVersion, state.Update.LatestVersion)
	case state.Update.Available:
		update = "update available: " + state.Update.LatestVersion
	case state.Update.LatestVersion == "" && p.IsAirgapped():
		update = "offline (import offline bundles with nullify selfhosted bundle import and check with nullify selfhosted update check)"
	case state.Update.LatestVersion == "":
		update = "unknown (no usage report acknowledgement yet)"
	}
	line("Update:       %s%s", update, suffix(state.Update.Error))
	if notice := state.Update.Notice; notice != nil {
		if notice.Withdrawn != "" {
			line("              WARNING: this release is withdrawn: %s", notice.Withdrawn)
		}
		if notice.SecurityFix {
			if notice.SecurityFixVersion != "" {
				line("              WARNING: security fix available in %s", notice.SecurityFixVersion)
			} else {
				line("              WARNING: a newer release has a security fix")
			}
		}
		if notice.State == "stale" || notice.State == "unverified" {
			line("              release notice index: %s", notice.State)
		}
	}
	line("Vuln data:    %s%s", firstNonEmpty(state.VulnData.Status, "unknown"), suffix(state.VulnData.Error))
	migrations := "applied"
	if !state.Migrations.Applied {
		migrations = "NOT applied"
	}
	line("Migrations:   %s %s%s", state.Migrations.Key, migrations, suffix(state.Migrations.Error))
	maintenance := "off"
	if state.Maintenance.Held {
		maintenance = "ON, held by " + state.Maintenance.Holder
	}
	line("Maintenance:  %s%s", maintenance, suffix(state.Maintenance.Error))
	if tokens := state.ExpiringTokens; tokens != nil {
		switch {
		case tokens.Error != "":
			line("API tokens:   unknown%s", suffix(tokens.Error))
		case len(tokens.Tokens) > 0:
			line("API tokens:   %d expiring soon:", len(tokens.Tokens))
			for _, tok := range tokens.Tokens {
				when := "expired " + tok.ExpiresAt.UTC().Format(time.DateOnly)
				if tok.ExpiresAt.After(now) {
					when = fmt.Sprintf("expires %s (%s)", tok.ExpiresAt.UTC().Format(time.DateOnly), formatDaysRemaining(tok.ExpiresAt, now, "left"))
				}
				line("              %s %s", tok.ServiceAccountName, when)
			}
		}
	}
	var checklistIssues []InstallHealthCheck
	for _, check := range state.HealthChecklist {
		if check.Status == "fail" || check.Status == "warn" {
			checklistIssues = append(checklistIssues, check)
		}
	}
	if len(checklistIssues) > 0 {
		line("Health checks:")
		for _, check := range checklistIssues {
			detail := check.Summary
			if check.Detail != "" {
				detail += ": " + check.Detail
			}
			line("              [%s] %s: %s", strings.ToUpper(check.Status), firstNonEmpty(check.Title, check.ID), detail)
			if check.RemediationCommand != "" {
				line("                  fix: %s", check.RemediationCommand)
			}
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// usageReportNotice is how long before its deadline a missing usage report acknowledgement is a warning.
const usageReportNotice = 48 * time.Hour

// usageReportWarning returns the warning of a usage report deadline that is near or past, or an empty string.
func usageReportWarning(report InstallUsageReport, now time.Time) string {
	if report.OverdueAt == nil || now.Add(usageReportNotice).Before(*report.OverdueAt) {
		return ""
	}
	deadline := "the licence stops new AI work at " + report.OverdueAt.UTC().Format(time.RFC3339)
	if !now.Before(*report.OverdueAt) {
		deadline = "the licence stopped new AI work at " + report.OverdueAt.UTC().Format(time.RFC3339)
	}
	return deadline + ", because Nullify acknowledged no newer usage report. Check that the cluster reaches the billing URL, " +
		"and read the log of the last usage-report Job: nullify selfhosted support-bundle collects it"
}

// licenseSyncLine describes the last licence sync. It is empty for an install that does not sync its licence.
func licenseSyncLine(sync InstallLicenseSync) string {
	if sync.Error != "" {
		return "unknown" + suffix(sync.Error)
	}
	if !sync.Enabled {
		return ""
	}
	if sync.Result == "" {
		return "no sync has run yet"
	}

	text := strings.ReplaceAll(sync.Result, "_", " ")
	if sync.At != nil {
		text += " at " + sync.At.UTC().Format(time.RFC3339)
	}
	if sync.PendingLicenseID != "" {
		text += ", newer licence " + sync.PendingLicenseID + " is not installed"
	}
	if sync.Message != "" {
		text += ": " + sync.Message
	}
	if sync.CredentialEndsAt != nil {
		text += "\n              install credential ends " + sync.CredentialEndsAt.UTC().Format(time.RFC3339)
	}
	if sync.Next != "" {
		text += "\n              next: " + sync.Next
	}
	return text
}

func suffix(problem string) string {
	if problem == "" {
		return ""
	}
	return " (error: " + problem + ")"
}

// clusterFacts fills the facts of the release that the cluster holds. A fact
// that the cluster does not give stays empty. Maintenance is true while the
// maintenance Lease of the release exists.
func clusterFacts(ctx context.Context, k *kube, result *StatusResult) {
	if metadata, err := readReleaseMetadata(ctx, k); err == nil {
		result.Revision, result.ChartVersion = metadata.Revision, metadata.Version
	}
	if facts, err := readFacts(ctx, k); err == nil {
		result.Version, result.MigrationVersion = facts.Version, facts.MigrationKey
	}
	if lease, err := readLease(ctx, k); err == nil {
		held := lease != nil
		result.Maintenance = &held
	}
	refs, err := readReleaseSecrets(ctx, k)
	if err != nil {
		return
	}
	raw, err := secretValue(ctx, k, refs.License, licenseSecretKey)
	if err != nil {
		return
	}
	if bundle, err := parseLicenseBundle(raw); err == nil {
		if claims, err := bundle.claims(); err == nil {
			result.LicenseID = claims.ID
		}
	}
}
