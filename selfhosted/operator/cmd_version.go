package operator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/nullify-platform/cli/selfhosted/release"
	"github.com/nullify-platform/cli/selfhosted/trust"
)

// supportedFactsSchemas are the facts.json schemas that this CLI reads.
var supportedFactsSchemas = []int{2, 3}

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
	// VulnDataKeys are the SHA-256 fingerprints of the vulnerability data
	// signing keys that this CLI trusts.
	VulnDataKeys []string `json:"vulnDataKeys,omitempty"`
	// Verdict is ok, update-available, cli-update-required,
	// unsupported-facts, no-release-keys or unknown.
	Verdict  string   `json:"verdict"`
	Problems []string `json:"problems,omitempty"`
}

func versionCommand(s *settings) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the CLI and release versions and whether this CLI can operate the release",
		Long: "version prints the CLI version, the release version of the install (from GET /admin/install of --host, else\n" +
			"the facts of the chart in the cluster), the newest release that the cached release index names, and a verdict:\n" +
			"ok, update-available, cli-update-required (the release needs a newer CLI),\n" +
			"unsupported-facts (this CLI does not read the facts of the chart: it is too old or too new), no-release-keys (this CLI has no release signing key) or unknown. It makes no call to Nullify. It fails when the cluster does not answer.",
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
	outdated := facts.checkCLI(s.opts.CLIVersion)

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
		report.ReleaseKeys = fingerprints(keys.For(trust.PurposeRelease))
		report.VulnDataKeys = fingerprints(keys.For(trust.PurposeVulnData))
		if cache, err := s.releaseCache(); err == nil {
			if index, err := cache.Index(keys, s.now()); err == nil {
				if entry, ok := index.Latest(); ok && (report.Latest == "" || release.Compare(entry.Version, report.Latest) > 0) {
					report.Latest = entry.Version
				}
			}
			if source == planeAPI {
				if m, err := cache.Manifest(keys, s.now(), report.Installed); err == nil {
					outdated = s.checkOperable(m)
				}
			}
		}
	}

	switch {
	case outdated != nil:
		report.Verdict = VerdictCLIUpdateRequired
		if errors.Is(outdated, release.ErrUnsupportedSchema) {
			report.Verdict = VerdictUnsupportedFacts
		}
		s.facts = facts
		next, problem := s.cliUpdate(outdated, report.Installed)
		if next != "" {
			problem = fmt.Errorf("%w. Next: %s", problem, next)
		}
		report.Problems = append(report.Problems, problem.Error())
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

// airgappedGuide is the page that installs the CLI of an offline bundle.
const airgappedGuide = "https://docs.nullify.ai/self-hosted/platforms/air-gapped"

// keepCLIVersion says how to stay on a CLI that is older than the newest one.
const keepCLIVersion = "Set NULLIFY_DISABLE_AUTOUPDATE=1 in your shell profile to keep that version, because automatic updates can install a newer CLI"

// cliUpdate adds to err, the refusal of a CLI that is too old or too new for
// release version, where this machine gets one that operates it. It returns the
// command that installs that CLI, or "" when err already says what to do.
func (s *settings) cliUpdate(err error, version string) (string, error) {
	if cache, cacheErr := s.releaseCache(); cacheErr == nil {
		if dir, dirErr := cache.Dir(version); dirErr == nil {
			folder := filepath.Join(dir, "public-cli")
			if _, statErr := os.Stat(folder); statErr == nil {
				return "", fmt.Errorf("%w. The CLI of release %s is in %s. %s shows how to check and install it", err, version, folder, airgappedGuide)
			}
		}
	}
	if s.installProfile().IsAirgapped() || installProfileFromFacts(s.facts).IsAirgapped() {
		return "", fmt.Errorf("%w. The offline bundle of release %s holds the CLI in the folder public-cli. %s shows how to check and install it", err, version, airgappedGuide)
	}

	var tooNew *release.TooNewCLIError
	switch {
	case !errors.As(err, &tooNew):
		return "nullify update", err
	case tooNew.CLIVersion != "":
		return "nullify update --version v" + tooNew.CLIVersion, fmt.Errorf("%w. %s", err, keepCLIVersion)
	case version != "":
		return "", fmt.Errorf("%w. To get release.json, run nullify selfhosted release download %s --no-chart --no-infra. Then run nullify update --version <version>. %s", err, version, keepCLIVersion)
	default:
		return "", fmt.Errorf("%w. Then run nullify update --version <version>. %s", err, keepCLIVersion)
	}
}

// installedVersion reads the release version of the install from the API of
// --host, else from the facts of the chart in the cluster. latest is the
// newest version that the install learnt from Nullify, when the API names it.
func (s *settings) installedVersion(ctx context.Context, cmd *cobra.Command) (chartFacts, string, string, error) {
	var problems []error
	if s.g.host != "" {
		state, err := s.installState(ctx)
		if err == nil && state.Release.Version != "" {
			return chartFacts{Version: state.Release.Version}, planeAPI, state.Update.LatestVersion, nil
		}
		if err != nil {
			problems = append(problems, fmt.Errorf("read the API: %w", err))
		}
	}

	k, err := s.quietKube(cmd)
	if err != nil {
		return chartFacts{}, "", "", errors.Join(append(problems, err)...)
	}
	facts, err := readFacts(ctx, k)
	if err != nil {
		return chartFacts{}, "", "", errors.Join(append(problems, err)...)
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
