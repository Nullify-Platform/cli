package gitfirewall

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
)

type coordinate struct {
	ecosystem, name, version string
}

type artifact struct {
	coordinate
	host, resolved, integrity string
}

type occurrence struct {
	artifact
	location string
}

func enabledDependencyRule(mode Mode) bool {
	return mode.Enabled()
}

// DependencyCheck checks the exact package versions in changed Git objects.
func DependencyCheck(client *api.Client, policy Policy, gateway string) Check {
	if client != nil && client.HTTPClient == nil {
		client = nil
	}
	if client != nil {
		cloned := *client
		hc := *client.HTTPClient
		hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		cloned.HTTPClient = &hc
		client = &cloned
	}

	return func(ctx context.Context, changes []Change) ([]Finding, error) {
		sca := enabledDependencyRule(policy.Dependencies) || enabledDependencyRule(policy.Integrity)
		packages := enabledDependencyRule(policy.Packages)
		if !sca && !packages {
			return nil, nil
		}

		ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
		defer cancel()
		items, findings := changedArtifacts(ctx, changes, policy, gateway)
		if len(items) == 0 {
			return findings, ctx.Err()
		}

		var artifacts []artifact
		var coords []coordinate
		byArtifact := make(map[artifact][]Finding)
		byPackage := make(map[coordinate][]Finding)
		for _, item := range items {
			if _, seen := byArtifact[item.artifact]; !seen {
				artifacts = append(artifacts, item.artifact)
				byArtifact[item.artifact] = nil
			}
			if _, seen := byPackage[item.coordinate]; !seen {
				coords = append(coords, item.coordinate)
				byPackage[item.coordinate] = nil
			}
		}

		if sca {
			checkArtifacts(ctx, client, policy, artifacts, byArtifact)
		}
		if packages {
			checkPackageRules(ctx, client, gateway, coords, byPackage)
		}
		for _, item := range items {
			for _, results := range [][]Finding{byArtifact[item.artifact], byPackage[item.coordinate]} {
				for _, f := range results {
					f.Message = item.location + " " + item.name + "@" + item.version + " " + f.Message
					findings = append(findings, f)
				}
			}
		}

		return findings, ctx.Err()
	}
}

func checkArtifacts(ctx context.Context, client *api.Client, policy Policy, artifacts []artifact, results map[artifact][]Finding) {
	limit := 1000
	if enabledDependencyRule(policy.Integrity) {
		limit = 200
	}
	for batch := range slices.Chunk(artifacts, limit) {
		if ctx.Err() != nil {
			return
		}
		input := api.CreateScpmDependenciesQueryBatchInput{}
		for _, a := range batch {
			q := models.EndpointsBatchQueryDependencyPackage{Ecosystem: a.ecosystem, Name: a.name, Version: a.version}
			if a.host != "" {
				q.RegistryHost = &a.host
				q.ResolvedURL = &a.resolved
			}
			if enabledDependencyRule(policy.Integrity) && a.integrity != "" {
				q.Integrity = &a.integrity
			}
			input.Packages = append(input.Packages, q)
		}
		var out *models.EndpointsBatchQueryDependenciesOutput
		if client != nil {
			response, err := client.CreateScpmDependenciesQueryBatch(ctx, input)
			if err == nil {
				out = response
			}
		}
		for i, a := range batch {
			if out == nil || len(out.Results) != len(batch) || !sameCoordinate(a.coordinate, out.Results[i]) {
				results[a] = []Finding{{Rule: "incomplete", Message: "could not verify the dependency analysis response"}}
				continue
			}
			results[a] = artifactFindings(policy, a, out.Results[i])
		}
	}
}

func sameCoordinate(c coordinate, r models.EndpointsBatchQueryDependencyResult) bool {
	return r.Ecosystem != nil && *r.Ecosystem == c.ecosystem && r.Name != nil && *r.Name == c.name && r.Version != nil && *r.Version == c.version
}

func affirmative(b *bool) bool { return b != nil && *b }

func vulnSeverity(v models.EndpointsBatchQueryVulnInfo) string {
	if v.Severity != nil && *v.Severity != "" && *v.Severity != models.ModelsSeverityUnknown {
		return string(*v.Severity)
	}
	if v.CvssScore != nil {
		score := *v.CvssScore
		switch {
		case score >= 9.0:
			return "critical"
		case score >= 7.0:
			return "high"
		case score >= 4.0:
			return "medium"
		case score > 0:
			return "low"
		}
	}
	return ""
}

func hasMatchingVulnerability(vulns []models.EndpointsBatchQueryVulnInfo, minSeverity string) (matched bool, hasMalware bool) {
	minRank := severityLevel(minSeverity)
	for _, v := range vulns {
		if affirmative(v.IsMalware) {
			return true, true
		}
		if minRank == 0 {
			matched = true
			continue
		}
		rank := severityLevel(vulnSeverity(v))
		if rank >= minRank {
			matched = true
		}
	}
	return matched, false
}

func artifactFindings(p Policy, a artifact, r models.EndpointsBatchQueryDependencyResult) []Finding {
	var findings []Finding
	if enabledDependencyRule(p.Dependencies) {
		verdict := ""
		if r.MalwareVerdict != nil {
			verdict = *r.MalwareVerdict
		}
		vulnMatched, vulnMalware := hasMatchingVulnerability(r.Vulnerabilities, p.VulnMinSeverity)
		switch {
		case affirmative(r.IsMalicious) || vulnMalware || verdict == "confirmed_malicious" || verdict == "suspicious":
			findings = append(findings, Finding{Rule: "dependencies", Message: "has a malware warning"})
		case vulnMatched:
			findings = append(findings, Finding{Rule: "dependencies", Message: "has a known security advisory"})
		case !affirmative(r.Found) || r.IsMalicious == nil || r.AnalysisStatus == nil || *r.AnalysisStatus != "complete" || affirmative(r.AdvisoriesUnavailable) || r.Vulnerabilities == nil || (verdict != "" && verdict != "benign"):
			findings = append(findings, Finding{Rule: "incomplete", Message: "lacks a complete malware and advisory assessment"})
		}
	}
	if enabledDependencyRule(p.Integrity) {
		switch {
		case affirmative(r.IdentityMismatch):
			findings = append(findings, Finding{Rule: "integrity", Message: "does not match the registry artifact"})
		case a.integrity == "" || affirmative(r.IntegrityUnchecked) || !affirmative(r.IntegrityVerified):
			findings = append(findings, Finding{Rule: "incomplete", Message: "has no verified artifact digest"})
		}
	}
	return findings
}

func pkgPolicyEcosystem(eco string) pkgpolicy.Ecosystem {
	switch eco {
	case "crates.io":
		return pkgpolicy.EcosystemCargo
	case "rubygems":
		return pkgpolicy.EcosystemGem
	default:
		return pkgpolicy.Ecosystem(eco)
	}
}

type gitExplainer struct {
	client *api.Client
}

func (e gitExplainer) Explain(ctx context.Context, eco pkgpolicy.Ecosystem, name, version string) (pkgpolicy.Decision, error) {
	if e.client == nil {
		return pkgpolicy.Decision{}, pkgpolicy.ErrFirewall
	}
	apiExplainer := pkgpolicy.APIExplainer{Client: func(context.Context) (*api.Client, error) { return e.client, nil }}
	d, err := apiExplainer.Explain(ctx, eco, name, version)
	if err != nil {
		return pkgpolicy.Decision{}, err
	}
	if d.Name != name || d.PackageVersion != version || d.Ecosystem != string(eco) {
		return pkgpolicy.Decision{}, errors.New("package decision does not match the requested version")
	}
	return d, nil
}

const mandatoryPackageBlock = "mandatoryPackageBlock"

func checkPackageRules(ctx context.Context, client *api.Client, gateway string, coords []coordinate, results map[coordinate][]Finding) {
	checker := pkgpolicy.NewChecker(pkgpolicy.Config{Gateway: gateway, Explainer: gitExplainer{client: client}, DenyUnchecked: true})
	for batch := range slices.Chunk(coords, 50) {
		if ctx.Err() != nil {
			return
		}
		var input []pkgpolicy.Package
		coordByPkg := make(map[coordinate]coordinate, len(batch))
		for _, c := range batch {
			eco := pkgPolicyEcosystem(c.ecosystem)
			input = append(input, pkgpolicy.Package{Ecosystem: eco, Name: c.name, Version: c.version})
			coordByPkg[coordinate{string(eco), c.name, c.version}] = c
			results[c] = []Finding{{Rule: "incomplete", Message: "has no verified package policy decision"}}
		}
		report := checker.Check(ctx, input)
		for _, v := range report.Verdicts {
			key := coordinate{string(v.Package.Ecosystem), v.Package.Name, v.Package.Version}
			c, ok := coordByPkg[key]
			if !ok {
				c = key
			}
			switch v.Status {
			case pkgpolicy.StatusBlocked:
				if v.Action == "audit" || v.Action == "warn" || v.EnforcementTier == pkgpolicy.TierAudit || v.EnforcementTier == pkgpolicy.TierWarn {
					results[c] = nil
					continue
				}
				message := "is denied by the Developer firewall package policy"
				switch v.Rule {
				case "canary", "tenant_deny", "malware", "suspicious", "reserved_name", "typosquat", "private_namespace", "vulnerability", "not_approved", "cooldown", "license":
					message += " (" + v.Rule + ")"
				}
				rule := "packages"
				if pkgpolicy.MandatoryBlockRule(v.Rule) {
					rule = mandatoryPackageBlock
				}
				results[c] = []Finding{{Rule: rule, Message: message}}
			case pkgpolicy.StatusAllowed:
				if v.Action == "allow" {
					results[c] = nil
				} else {
					results[c] = []Finding{{Rule: "incomplete", Message: "requires a package decision independent of download exceptions and warnings"}}
				}
			}
		}
	}
}
