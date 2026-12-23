package operator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/nullify-platform/cli/selfhosted/release"
	"github.com/nullify-platform/cli/selfhosted/trust"
)

// supportedFactsSchemas are the facts.json schemas that this CLI reads.
var supportedFactsSchemas = []int{1, 2}

// Verdicts of nullify selfhosted version.
const (
	VerdictOK                = "ok"
	VerdictUpdateAvailable   = "update-available"
	VerdictCLIUpdateRequired = "cli-update-required"
	VerdictUnsupportedFacts  = "unsupported-facts"
	VerdictNoReleaseKeys     = "no-release-keys"
	VerdictUnknown           = "unknown"
)

// VersionReport is the data of nullify selfhosted version.
type VersionReport struct {
	// CLI is the version of this CLI; empty for a development build.
	CLI string `json:"cli"`
	// Installed is the release version of the install, and Source where it
	// was read: api, cluster or empty.
	Installed string `json:"installed,omitempty"`
	Source    string `json:"source,omitempty"`
	// FactsSchema and ReleaseManifestSHA256 are the facts of the chart.
	FactsSchema           int    `json:"factsSchema,omitempty"`
	ReleaseManifestSHA256 string `json:"releaseManifestSHA256,omitempty"`
	// Latest is the newest release that the cached index or the install's
	// last usage report acknowledgement names.
	Latest string `json:"latest,omitempty"`
	// ReleaseKeys are the SHA-256 fingerprints of the release signing keys
	// that this CLI trusts. It is empty when the CLI has no key, and then the
	// CLI accepts no release.
	ReleaseKeys []string `json:"releaseKeys"`
	// Verdict is ok, update-available, cli-update-required,
	// unsupported-facts, no-release-keys or unknown.
	Verdict  string   `json:"verdict"`
	Problems []string `json:"problems,omitempty"`
}

// installedFacts are the version facts of the chart of an installed release.
type installedFacts struct {
	Version               string `json:"version"`
	FactsSchema           int    `json:"factsSchema"`
	ReleaseManifestSHA256 string `json:"releaseManifestSHA256"`
	MigrationKey          string `json:"migrationKey"`
}

func versionCommand(s *settings) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the CLI and release versions and whether this CLI can operate the release",
		Long: "version prints the CLI version, the release version of the install (from GET /admin/install of --host, else\n" +
			"the facts of the chart in the cluster), the newest release that the cached release index names, and a verdict:\n" +
			"ok, update-available, cli-update-required (the release needs a newer CLI: run nullify update),\n" +
			"unsupported-facts (the chart is newer than this CLI understands), no-release-keys (this CLI has no release signing key) or unknown. It makes no call to Nullify. It fails when the cluster does not answer.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			report, reportErr := s.versionReport(cmd)
			err := emit(cmd, report, func(w io.Writer) error {
				_, _ = fmt.Fprintf(w, "CLI:       %s\n", firstNonEmpty(report.CLI, "development build"))
				installed := firstNonEmpty(report.Installed, "unknown")
				if report.Source != "" {
					installed += " (from the " + report.Source + ")"
				}
				_, _ = fmt.Fprintf(w, "Installed: %s\n", installed)
				if report.FactsSchema > 0 {
					_, _ = fmt.Fprintf(w, "Facts:     schema %d\n", report.FactsSchema)
				}
				_, _ = fmt.Fprintf(w, "Latest:    %s\n", firstNonEmpty(report.Latest, "unknown (run nullify selfhosted update check)"))
				_, _ = fmt.Fprintf(w, "Keys:      %s\n", firstNonEmpty(strings.Join(report.ReleaseKeys, ", "), "none (this CLI has no Nullify release signing key, so it accepts no self-hosted release)"))
				_, _ = fmt.Fprintf(w, "Verdict:   %s\n", report.Verdict)
				for _, problem := range report.Problems {
					_, _ = fmt.Fprintf(w, "  - %s\n", problem)
				}
				return nil
			})
			return errors.Join(reportErr, err)
		},
	}
}

// versionReport reads the versions and the skew verdict. A source that
// cannot be read adds a problem. The error is that of a cluster that does not
// answer: its release is not known, which is not the same as no release.
func (s *settings) versionReport(cmd *cobra.Command) (VersionReport, error) {
	report := VersionReport{CLI: s.opts.CLIVersion, ReleaseKeys: []string{}, Verdict: VerdictUnknown}
	ctx := cmd.Context()

	facts, source, latest, err := s.installedVersion(ctx, cmd)
	var clusterErr error
	if err != nil {
		report.Problems = append(report.Problems, err.Error())
	}
	if noAnswer(err) {
		clusterErr = err
	}
	report.Installed, report.Source, report.Latest = facts.Version, source, latest
	report.FactsSchema, report.ReleaseManifestSHA256 = facts.FactsSchema, facts.ReleaseManifestSHA256

	keys, err := s.releaseKeys()
	keyProblemRecorded := false
	if err != nil {
		keyProblemRecorded = true
		if errors.Is(err, trust.ErrNoReleaseKeys) {
			report.Problems = append(report.Problems, noReleaseKeyError(err, "").Error())
		} else {
			report.Problems = append(report.Problems, err.Error())
		}
	}
	if err == nil {
		report.ReleaseKeys = fingerprints(keys)
		if cache, err := s.releaseCache(); err == nil {
			if index, err := cache.Index(keys, s.now()); err == nil {
				if entry, ok := index.Latest(); ok && (report.Latest == "" || release.Compare(entry.Version, report.Latest) > 0) {
					report.Latest = entry.Version
				}
			}
			if report.Installed != "" {
				if m, err := cache.Manifest(keys, s.now(), report.Installed); err == nil {
					if err := m.CheckCLI(s.opts.CLIVersion); err != nil {
						report.Verdict = VerdictCLIUpdateRequired
						report.Problems = append(report.Problems, err.Error())
						return report, clusterErr
					}
				}
			}
		}
	}

	switch {
	case report.FactsSchema > 0 && !slices.Contains(supportedFactsSchemas, report.FactsSchema):
		report.Verdict = VerdictUnsupportedFacts
		report.Problems = append(report.Problems, fmt.Sprintf("the chart has facts schema %d; this CLI reads %v: update the CLI", report.FactsSchema, supportedFactsSchemas))
	case report.Installed == "":
	case report.Latest != "" && release.ValidVersion(report.Installed) && release.Compare(report.Latest, report.Installed) > 0:
		report.Verdict = VerdictUpdateAvailable
	case len(report.ReleaseKeys) == 0:
		report.Verdict = VerdictNoReleaseKeys
		if !keyProblemRecorded {
			report.Problems = append(report.Problems, noReleaseKeyError(err, "").Error())
		}
	default:
		report.Verdict = VerdictOK
	}
	return report, clusterErr
}

// installedVersion reads the release version of the install from the API of
// --host, else from the facts of the chart in the cluster. latest is the
// newest version that the install learnt from Nullify, when the API names it.
func (s *settings) installedVersion(ctx context.Context, cmd *cobra.Command) (installedFacts, string, string, error) {
	var problems []error
	if s.g.host != "" {
		state, err := s.installState(ctx)
		if err == nil && state.Release.Version != "" {
			return installedFacts{Version: state.Release.Version}, planeAPI, state.Update.LatestVersion, nil
		}
		if err != nil {
			problems = append(problems, fmt.Errorf("read the API: %w", err))
		}
	}

	k, err := s.quietKube(cmd)
	if err != nil {
		return installedFacts{}, "", "", errors.Join(append(problems, err)...)
	}
	facts, err := readInstalledFacts(ctx, k)
	if err != nil {
		return installedFacts{}, "", "", errors.Join(append(problems, err)...)
	}
	return facts, planeCluster, "", nil
}

// quietKube returns the cluster client without the target line on stderr.
func (s *settings) quietKube(cmd *cobra.Command) (*kube, error) {
	quiet := &cobra.Command{}
	quiet.SetContext(cmd.Context())
	quiet.SetOut(io.Discard)
	quiet.SetErr(io.Discard)
	k, err := s.kube(quiet)
	if err != nil {
		return nil, err
	}
	k.stdout, k.stderr = cmd.OutOrStdout(), cmd.ErrOrStderr()
	return k, nil
}

// readInstalledFacts reads the version facts of the release, and the chart
// version of helm when the chart is older than facts schema 2.
func readInstalledFacts(ctx context.Context, k *kube) (installedFacts, error) {
	var configMap manifestObject
	if err := k.getJSON(ctx, &configMap, "configmap", name(k.release, "operator")); err != nil {
		return installedFacts{}, fmt.Errorf("read the facts of release %s: %w", k.release, unreachable(err))
	}
	var facts installedFacts
	if raw := configMap.Data["facts.json"]; raw != "" {
		if err := json.Unmarshal([]byte(raw), &facts); err != nil {
			return installedFacts{}, fmt.Errorf("%w: decode facts.json: %w", ErrCommand, err)
		}
	}
	if facts.Version == "" {
		metadata, err := readReleaseMetadata(ctx, k)
		if err != nil {
			return facts, err
		}
		facts.Version = metadata.Version
	}
	facts.Version = strings.TrimPrefix(facts.Version, "v")
	return facts, nil
}
