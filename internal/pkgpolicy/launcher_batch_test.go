package pkgpolicy

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLargeLauncherInstall(t *testing.T) {
	dir := t.TempDir()
	deps := make(map[string]string)
	for i := range 130 {
		deps[fmt.Sprintf("demo-%03d", i)] = "1.0.0"
	}
	data, err := json.Marshal(map[string]any{"dependencies": deps})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "package.json"), data, 0600))
	pkgs, ok := InstallPackages("pnpm install --frozen-lockfile --offline", dir, false)
	require.True(t, ok)
	require.Len(t, pkgs, 130)

	exp := &batchTestExplainer{}
	checker := NewChecker(Config{Explainer: exp, DenyUnchecked: true})
	report := checker.CheckManager(t.Context(), pkgs, "pnpm")
	require.Len(t, report.Verdicts, 130)
	require.Equal(t, int32(130), exp.calls.Load())
	require.LessOrEqual(t, exp.maxFlight.Load(), int32(launcherConcurrency))
	require.Equal(t, OutcomeAllowed, report.Outcome())

	pkgs[129].Name = "evil-pkg-74"
	report = checker.CheckManager(t.Context(), pkgs, "pnpm")
	require.Len(t, report.Verdicts, 130)
	require.Equal(t, StatusBlocked, report.Verdicts[0].Status)
	require.Equal(t, "evil-pkg-74", report.Verdicts[0].Package.Name)
	require.Equal(t, OutcomeBlocked, report.Outcome())

	unsigned := NewChecker(Config{DenyUnchecked: true})
	report = unsigned.CheckManager(t.Context(), pkgs, "pnpm")
	require.Len(t, report.Verdicts, 130)
	require.Equal(t, OutcomeBlocked, report.Outcome())
	for _, verdict := range report.Verdicts {
		require.Equal(t, StatusUnchecked, verdict.Status)
		require.Contains(t, verdict.Problem, "sign in")
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	report = checker.CheckManager(ctx, pkgs, "pnpm")
	require.Len(t, report.Verdicts, 130)
	require.Equal(t, OutcomeBlocked, report.Outcome())
	require.Equal(t, int32(260), exp.calls.Load())

	require.Equal(t, OutcomeBlocked, checker.Check(t.Context(), pkgs[:100]).Outcome())

	require.NoError(t, os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte("{"), 0600))
	pkgs, ok = InstallPackages("npm ci", dir, false)
	require.True(t, ok)
	require.Len(t, pkgs, 131)
	require.NotEmpty(t, pkgs[130].Problem)
	require.Equal(t, OutcomeBlocked, checker.CheckManager(t.Context(), pkgs, "npm").Outcome())

	pkgs, ok = InstallPackages("pnpm install && pip install -r missing.txt", dir, false)
	require.True(t, ok)
	require.Len(t, pkgs, 131)
	require.NotEmpty(t, pkgs[130].Problem)
}

type cancelLauncherExplainer struct {
	calls  atomic.Int32
	cancel context.CancelFunc
}

func (c *cancelLauncherExplainer) Explain(_ context.Context, eco Ecosystem, name, version string) (Decision, error) {
	if c.calls.Add(1) == maxPackages {
		c.cancel()
	}
	return Decision{Action: "allow", Ecosystem: string(eco), Name: name, PackageVersion: version}, nil
}

func TestLauncherCancellationBetweenBatches(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	exp := &cancelLauncherExplainer{cancel: cancel}
	checker := NewChecker(Config{Explainer: exp, DenyUnchecked: true})
	pkgs := make([]Package, maxPackages+1)
	for i := range pkgs {
		pkgs[i] = Package{Ecosystem: EcosystemNPM, Name: fmt.Sprintf("demo-%03d", i), Version: "1.0.0"}
	}

	report := checker.CheckManager(ctx, pkgs, "pnpm")
	require.Equal(t, int32(maxPackages), exp.calls.Load())
	require.Len(t, report.Verdicts, len(pkgs))
	require.Equal(t, StatusUnchecked, report.Verdicts[0].Status)
	require.Equal(t, pkgs[maxPackages], report.Verdicts[0].Package)
	require.Equal(t, OutcomeBlocked, report.Outcome())
}
