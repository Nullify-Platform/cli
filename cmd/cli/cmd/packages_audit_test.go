package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/stretchr/testify/require"
)

type auditStubExplainer struct {
	decisions map[string]pkgpolicy.Decision
}

func (e auditStubExplainer) Explain(_ context.Context, eco pkgpolicy.Ecosystem, name, version string) (pkgpolicy.Decision, error) {
	key := string(eco) + ":" + name + "@" + version
	if d, ok := e.decisions[key]; ok {
		d.Ecosystem = string(eco)
		d.Name = name
		d.PackageVersion = version
		return d, nil
	}
	return pkgpolicy.Decision{
		Ecosystem:      string(eco),
		Name:           name,
		PackageVersion: version,
		Action:         "allow",
	}, nil
}

func TestPackagesAuditTextJSONAndFailOn(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, "package-lock.json"), []byte(`{
		"name": "demo",
		"lockfileVersion": 3,
		"packages": {
			"": {"name": "demo"},
			"node_modules/lodash": {"version": "4.17.21"},
			"node_modules/fresh-pkg": {"version": "2.0.0"},
			"node_modules/warn-pkg": {"version": "1.0.0"}
		}
	}`), 0644))
	require.NoError(t, os.MkdirAll(filepath.Join(root, "backend"), 0755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "backend", "go.mod"), []byte("module demo\n\ngo 1.26\n\nrequire github.com/spf13/cobra v1.10.2\n"), 0644))

	checker := pkgpolicy.NewChecker(pkgpolicy.Config{
		Explainer: auditStubExplainer{
			decisions: map[string]pkgpolicy.Decision{
				"npm:fresh-pkg@2.0.0": {
					Action:      "hide",
					Rule:        "cooldown",
					Reason:      "Published 2 hours ago.",
					Requestable: true,
				},
				"npm:warn-pkg@1.0.0": {
					Action: "warn",
					Rule:   "license",
					Reason: "GPL-3.0 requires review.",
				},
			},
		},
	})

	// Text mode with blocked package returns ExitFindings and prints request hint.
	var textOut bytes.Buffer
	err := runPackagesAudit(t.Context(), &textOut, checker, root, nil, "deny", false)
	require.Error(t, err)
	require.Equal(t, ExitFindings, ExitCodeForError(err))
	require.Contains(t, textOut.String(), "package-lock.json")
	require.Contains(t, textOut.String(), "backend/go.mod")
	require.Contains(t, textOut.String(), "npm:fresh-pkg@2.0.0")
	require.Contains(t, textOut.String(), "npm:warn-pkg@1.0.0")
	require.Contains(t, textOut.String(), `nullify packages request npm:fresh-pkg@2.0.0 --reason "<reason>"`)

	// JSON mode captures summary, lockfiles, and findings cleanly.
	var jsonBuf bytes.Buffer
	err = runPackagesAudit(t.Context(), &jsonBuf, checker, root, nil, "deny", true)
	require.Error(t, err)
	var parsed packagesAuditOutput
	require.NoError(t, json.Unmarshal(jsonBuf.Bytes(), &parsed))
	require.Equal(t, pkgpolicy.RulingDeny, parsed.Verdict)
	require.Equal(t, 2, parsed.Summary.Lockfiles)
	require.Equal(t, 4, parsed.Summary.Packages)
	require.Equal(t, 2, parsed.Summary.Allowed)
	require.Equal(t, 1, parsed.Summary.Blocked)
	require.Equal(t, 1, parsed.Summary.Warned)
	require.Len(t, parsed.Findings, 2)

	// Warn-only audit exits 0 under --fail-on deny, and ExitFindings under --fail-on warn.
	warnChecker := pkgpolicy.NewChecker(pkgpolicy.Config{
		Explainer: auditStubExplainer{
			decisions: map[string]pkgpolicy.Decision{
				"npm:warn-pkg@1.0.0": {
					Action: "warn",
					Rule:   "license",
					Reason: "Review license.",
				},
			},
		},
	})
	var warnOut bytes.Buffer
	require.NoError(t, runPackagesAudit(t.Context(), &warnOut, warnChecker, root, []string{filepath.Join(root, "package-lock.json")}, "deny", false))
	err = runPackagesAudit(t.Context(), &warnOut, warnChecker, root, []string{filepath.Join(root, "package-lock.json")}, "warn", false)
	require.Error(t, err)
	require.Equal(t, ExitFindings, ExitCodeForError(err))
}
