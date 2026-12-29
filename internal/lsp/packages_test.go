package lsp

import (
	"testing"

	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/stretchr/testify/require"
)

func TestChangedDependencies(t *testing.T) {
	type dep struct {
		name, version string
		line          int
	}
	tests := []struct {
		name, path, text string
		base             *string
		want             []dep
	}{
		{
			"package.json, one added", "web/package.json", "{\n  \"name\": \"left-pad\",\n  \"dependencies\": {\n    \"react\": \"^18.2.0\",\n    \"left-pad\": \"1.3.0\"\n  }\n}",
			new("{\"dependencies\":{\"react\":\"^18.2.0\"}}"), []dep{{"left-pad", "1.3.0", 4}},
		},
		{
			"package.json, new file with a range", "package.json", "{\"devDependencies\": {\n\"@types/node\": \"^20\"}}",
			nil, []dep{{"@types/node", "20.0.0", 1}},
		},
		{"half typed", "package.json", `{"dependencies": {"a": "1`, nil, nil},
		{"requirements", "requirements.txt", "# flask is used\r\nFlask==2.0.1\r\nmy_pkg>=1.2\r\n", new("Flask==2.0.0\r\nmy_pkg>=1.2"), []dep{{"Flask", "2.0.1", 1}}},
		{"go.mod", "go.mod", "module x\n\ngo 1.26\n\nrequire (\n\tgithub.com/a/b v1.2.3\n\tgithub.com/a/b/v2 v2.0.0\n)\n", nil, []dep{{"github.com/a/b", "v1.2.3", 5}, {"github.com/a/b/v2", "v2.0.0", 6}}},
		{"Cargo.toml", "Cargo.toml", "[dependencies]\nserde = \"1.0\"\n", nil, []dep{{"serde", "1.0.0", 1}}},
		{"installed package", "node_modules/x/package.json", `{"dependencies":{"a":"1.0.0"}}`, nil, nil},
		{"lock file", "package-lock.json", `{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0"}}}`, nil, nil},
		{"not a manifest", "main.go", "package main", nil, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []dep
			for _, d := range changedDependencies(tt.path, tt.text, tt.base) {
				got = append(got, dep{d.pkg.Name, d.version, d.line})
			}
			require.Equal(t, tt.want, got)
		})
	}
}

func TestPackageVerdicts(t *testing.T) {
	pinned := dependency{pkg: pkgpolicy.Package{Ecosystem: pkgpolicy.EcosystemNPM, Name: "left-pad", Spec: "1.3.0", Version: "1.3.0"}, version: "1.3.0"}
	ranged := dependency{pkg: pkgpolicy.Package{Ecosystem: pkgpolicy.EcosystemNPM, Name: "left-pad", Spec: "^1.3.0"}, version: "1.3.0"}
	clean := models.EndpointsBatchQueryDependencyResult{Found: new(true), AnalysisStatus: new("complete"), MalwareVerdict: new("benign")}
	tests := []struct {
		name   string
		dep    dependency
		result models.EndpointsBatchQueryDependencyResult
		policy pkgpolicy.Verdict
		want   verdict
	}{
		{"clean", pinned, clean, pkgpolicy.Verdict{Status: pkgpolicy.StatusAllowed}, verdict{}},
		{
			"malicious", ranged, models.EndpointsBatchQueryDependencyResult{Found: new(true), IsMalicious: new(true)}, pkgpolicy.Verdict{},
			verdict{level: levelError, message: "Nullify flags left-pad 1.3.0 (the lowest version the range allows) as malicious. Do not install it."},
		},
		{
			"exploited", pinned, models.EndpointsBatchQueryDependencyResult{Found: new(true), Vulnerabilities: []models.EndpointsBatchQueryVulnInfo{{AdvisoryID: new("CVE-2026-1"), IsKev: new(true), FixedVersion: new("1.3.1")}}}, pkgpolicy.Verdict{},
			verdict{level: levelError, message: "left-pad 1.3.0 has 1 known vulnerability.\nCVE-2026-1, known exploited, fixed in 1.3.1"},
		},
		{
			"not analysed is not safe", pinned, models.EndpointsBatchQueryDependencyResult{Found: new(false)}, pkgpolicy.Verdict{},
			verdict{level: levelInformation, message: "Nullify has not analysed left-pad 1.3.0 yet, so it is not known to be safe."},
		},
		{
			"blocked, without the rule", pinned, clean, pkgpolicy.Verdict{Status: pkgpolicy.StatusBlocked, Rule: "min-age-7d", Reason: "the release is 2 days old"},
			verdict{level: levelError, message: "Your organisation's package firewall blocks left-pad 1.3.0. The release is 2 days old."},
		},
		{
			"warning tier", pinned, clean, pkgpolicy.Verdict{Status: pkgpolicy.StatusBlocked, EnforcementTier: pkgpolicy.TierWarn},
			verdict{level: levelWarning, message: "Your organisation's package firewall warns about left-pad 1.3.0."},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, withPolicy(intelligence(tt.dep, tt.result), tt.dep, tt.policy))
		})
	}
}
