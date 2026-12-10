package seccmd

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/output"
)

const (
	vulnUsage = "/vuln <CVE id>"
	// maxVulnRows bounds the packages and the findings that a vulnerability report lists.
	maxVulnRows = 10
)

// vulnID matches a CVE or GHSA identifier.
var vulnID = regexp.MustCompile(`^(?i)(CVE-\d{4}-\d{4,}|GHSA(-[23456789cfghjmpqrvwx]{4}){3})$`)

// VulnReport is what Nullify knows about a vulnerability: the advisory, the exposure of the organisation, the affected
// packages and the open findings. Each field holds the response of the server.
type VulnReport struct {
	Vulnerability json.RawMessage `json:"vulnerability"`
	Packages      json.RawMessage `json:"packages"`
	Findings      json.RawMessage `json:"findings"`
}

// LookupVulnerability reads the advisory, the affected packages and the first open findings of a vulnerability.
func LookupVulnerability(ctx context.Context, c *api.Client, id string) (VulnReport, error) {
	if !vulnID.MatchString(id) {
		return VulnReport{}, fmt.Errorf("%w: %q is not a CVE or GHSA id, such as CVE-2025-22869", ErrUsage, output.Cell(id, 40))
	}
	base := "/sca/vulnerabilities/" + url.PathEscape(strings.ToUpper(id))

	var r VulnReport
	var err error
	if r.Vulnerability, err = c.GetRaw(ctx, base); err != nil {
		return VulnReport{}, fmt.Errorf("look up %s: %w", id, err)
	}
	if r.Packages, err = c.GetRaw(ctx, base+"/packages"); err != nil {
		return VulnReport{}, fmt.Errorf("list the packages of %s: %w", id, err)
	}
	open, err := c.ListScaVulnerabilitiesCveIdFindings(ctx, api.ListScaVulnerabilitiesCveIdFindingsInput{
		CveID: strings.ToUpper(id), IsResolved: new(false), Limit: new(maxVulnRows),
	})
	if err != nil {
		return VulnReport{}, fmt.Errorf("list the findings of %s: %w", id, err)
	}
	if r.Findings, err = json.Marshal(open); err != nil {
		return VulnReport{}, err
	}
	return r, nil
}

type vulnDetail struct {
	CveID string `json:"cveId"`
	Intel struct {
		Title       string   `json:"title"`
		Description string   `json:"description"`
		CWEs        []string `json:"cwes"`
		PublishedAt string   `json:"publishedAt"`
		CVSS        []struct {
			Version   string  `json:"version"`
			BaseScore float64 `json:"baseScore"`
		} `json:"cvss"`
		EPSS *struct {
			Score      float64 `json:"score"`
			Percentile float64 `json:"percentile"`
		} `json:"epss"`
		References []struct {
			URL  string   `json:"url"`
			Tags []string `json:"tags"`
		} `json:"references"`
	} `json:"intel"`
	Exposure struct {
		Verdict          string `json:"verdict"`
		OpenFindingCount int    `json:"openFindingCount"`
		RepositoryCount  int    `json:"repositoryCount"`
		ReachableCount   int    `json:"reachableCount"`
		FixableCount     int    `json:"fixableCount"`
		KEV              bool   `json:"kev"`
		EvaluatedAt      string `json:"evaluatedAt"`
	} `json:"exposure"`
}

type vulnPackages struct {
	Packages []struct {
		Ecosystem     string   `json:"ecosystem"`
		Name          string   `json:"name"`
		Versions      []string `json:"versions"`
		FixedVersions []string `json:"fixedVersions"`
		FindingCount  int      `json:"findingCount"`
	} `json:"packages"`
}

type vulnFindings struct {
	DependencyFindings []vulnFinding `json:"dependencyFindings"`
	ContainerFindings  []vulnFinding `json:"containerFindings"`
}

type vulnFinding struct {
	ID               string `json:"id"`
	Repository       string `json:"repository"`
	Package          string `json:"package"`
	Version          string `json:"version"`
	SuggestedVersion string `json:"suggestedVersion"`
	PriorityLabel    string `json:"priorityLabel"`
	PriorityOverride string `json:"priorityOverride"`
}

// Text returns the report for a person to read.
func (r VulnReport) Text() (string, error) {
	var d vulnDetail
	var p vulnPackages
	var f vulnFindings
	for _, part := range []struct {
		data json.RawMessage
		into any
	}{{r.Vulnerability, &d}, {r.Packages, &p}, {r.Findings, &f}} {
		if err := json.Unmarshal(part.data, part.into); err != nil {
			return "", fmt.Errorf("%w: vulnerability: %w", ErrUnreadableResponse, err)
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%s: %s\n", output.Cell(d.CveID, 40), output.Cell(d.Intel.Title, 160))
	var facts []string
	for _, s := range d.Intel.CVSS {
		facts = append(facts, fmt.Sprintf("CVSS %s %.1f", output.Cell(s.Version, 8), s.BaseScore))
	}
	if d.Intel.EPSS != nil {
		facts = append(facts, fmt.Sprintf("EPSS %.2f%% (percentile %.0f)", d.Intel.EPSS.Score*100, d.Intel.EPSS.Percentile*100))
	}
	if d.Exposure.KEV {
		facts = append(facts, "on the CISA known exploited list")
	}
	if len(d.Intel.CWEs) > 0 {
		facts = append(facts, output.Cell(strings.Join(d.Intel.CWEs, ", "), 60))
	}
	if d.Intel.PublishedAt != "" {
		facts = append(facts, "published "+prefix(d.Intel.PublishedAt, 10))
	}
	if len(facts) > 0 {
		fmt.Fprintln(&b, strings.Join(facts, ". ")+".")
	}
	if d.Intel.Description != "" {
		fmt.Fprintln(&b, output.Cell(d.Intel.Description, 400))
	}

	fmt.Fprintf(&b, "\nYour organisation: %s. %d open findings in %d repositories, %d reachable, %d with a fix.\n",
		strings.ReplaceAll(output.Cell(d.Exposure.Verdict, 40), "_", " "), d.Exposure.OpenFindingCount, d.Exposure.RepositoryCount, d.Exposure.ReachableCount, d.Exposure.FixableCount)

	if len(p.Packages) > 0 {
		fmt.Fprintln(&b, "\nAffected packages")
		for _, pkg := range p.Packages[:min(len(p.Packages), maxVulnRows)] {
			fixed := "no fixed version"
			if len(pkg.FixedVersions) > 0 {
				fixed = "fixed in " + strings.Join(pkg.FixedVersions, ", ")
			}
			fmt.Fprintf(&b, "- %s %s %s: %s, %d findings\n", output.Cell(pkg.Ecosystem, 20), output.Cell(pkg.Name, 80),
				output.Cell(strings.Join(pkg.Versions, ", "), 60), output.Cell(fixed, 60), pkg.FindingCount)
		}
	}

	rows := append(f.DependencyFindings, f.ContainerFindings...)
	if len(rows) > 0 {
		fmt.Fprintln(&b, "\nOpen findings")
		for _, row := range rows[:min(len(rows), maxVulnRows)] {
			priority := row.PriorityOverride
			if priority == "" {
				priority = row.PriorityLabel
			}
			fmt.Fprintf(&b, "%s  %-13s %s  %s %s", output.Cell(row.ID, 26), output.Cell(priority, 13), output.Cell(row.Repository, 50),
				output.Cell(row.Package, 60), output.Cell(row.Version, 30))
			if row.SuggestedVersion != "" {
				fmt.Fprintf(&b, " -> %s", output.Cell(row.SuggestedVersion, 30))
			}
			b.WriteString("\n")
		}
		if d.Exposure.OpenFindingCount > len(rows) {
			fmt.Fprintf(&b, "%d more open findings.\n", d.Exposure.OpenFindingCount-len(rows))
		}
	}

	for _, ref := range d.Intel.References {
		if strings.Contains(strings.Join(ref.Tags, ","), "ADVISORY") {
			fmt.Fprintf(&b, "\nAdvisory: %s", output.Cell(ref.URL, 200))
			break
		}
	}
	return strings.TrimRight(b.String(), "\n"), nil
}

// Vuln shows a vulnerability and how it affects the organisation.
func (s *Service) Vuln(ctx context.Context, line string) (Result, error) {
	id := strings.TrimSpace(line)
	if id == "" || strings.Contains(id, " ") {
		return Result{}, fmt.Errorf("%w: %s", ErrUsage, vulnUsage)
	}
	c, err := s.deps.Client(ctx)
	if err != nil {
		return Result{}, err
	}
	report, err := LookupVulnerability(ctx, c, id)
	if err != nil {
		return Result{}, err
	}
	text, err := report.Text()
	return Result{Text: text}, err
}
