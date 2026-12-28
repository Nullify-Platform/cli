package operator

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/nullify-platform/cli/selfhosted/chartarchive"
)

// chartScripts makes the operator scripts of the chart (scripts/ in the
// chart: export-secrets.sh, uninstall-purge.sh) available on
// disk: the chart directory itself, or the chart pulled from its archive or
// OCI reference. The returned function removes a pulled copy.
func chartScripts(ctx context.Context, k *kube, chart chartSource) (string, func(), error) {
	if chart.fromCluster {
		return "", nil, fmt.Errorf("%w: %s", ErrNoChart, scriptChartHint)
	}
	info, statErr := os.Stat(chart.ref)
	if statErr == nil && info.IsDir() {
		return chart.ref, func() {}, nil
	}
	dir, err := os.MkdirTemp("", "nullify-chart-")
	if err != nil {
		return "", nil, fmt.Errorf("create chart directory: %w", err)
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	if statErr == nil {
		if !info.Mode().IsRegular() {
			cleanup()
			return "", nil, fmt.Errorf("%w: expected a regular chart archive", ErrInvalidOption)
		}
		if err := chartarchive.ExtractScripts(chart.ref, dir); err != nil {
			cleanup()
			return "", nil, err
		}
		return dir, cleanup, nil
	}

	pulled, err := pullChart(ctx, chart, dir)
	if err != nil {
		cleanup()
		return "", nil, err
	}
	return pulled, cleanup, nil
}

// pullChart pulls the chart of an OCI reference into dir and returns the
// directory of the chart.
func pullChart(ctx context.Context, chart chartSource, dir string) (string, error) {
	args := append([]string{"pull", chart.ref, "--untar", "--untardir", dir}, chart.versionArgs()...)
	if _, err := capture(ctx, nil, "helm pull", "helm", args...); err != nil {
		return "", fmt.Errorf("pull chart %s: %w", chart.ref, err)
	}
	return filepath.Join(dir, "nullify"), nil
}

// scriptChartHint says where the CLI takes the operator scripts from.
const scriptChartHint = "the operator scripts of the chart run on this machine with your kubeconfig, so the CLI takes them only from --chart or from the signed chart of the installed version, " +
	"never from the chart that helm keeps in the cluster. Pass --chart with the chart archive or directory of the installed version, or --license with your licence file so that the CLI downloads the signed chart"

// runChartScript runs one operator script of the chart against the selected
// context. The scripts call kubectl and helm without a context flag, so they
// get a kubeconfig that holds only that context.
func runChartScript(ctx context.Context, k *kube, chartDir, script string, args ...string) error {
	if err := requireTools("bash"); err != nil {
		return err
	}
	path := filepath.Join(chartDir, "scripts", script)
	if _, err := os.Stat(path); err != nil {
		return fmt.Errorf("%w: the chart has no scripts/%s: %w", ErrInvalidOption, script, err)
	}
	config, err := k.kubectl(ctx, "config", "view", "--minify", "--flatten", "--context", k.context)
	if err != nil {
		return fmt.Errorf("read kubeconfig context %s: %w", k.context, err)
	}
	file, err := os.CreateTemp("", "nullify-kubeconfig-")
	if err != nil {
		return fmt.Errorf("create kubeconfig: %w", err)
	}
	defer func() { _ = os.Remove(file.Name()) }()
	if _, err := file.Write(config); err != nil {
		_ = file.Close()
		return fmt.Errorf("write kubeconfig: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("write kubeconfig: %w", err)
	}

	environment := mergeEnvironment(nil, map[string]string{"KUBECONFIG": file.Name(), "HELM_KUBECONTEXT": k.context})
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: running scripts/%s %s\n", script, strings.Join(args, " "))
	return streamEnv(ctx, nil, k.stdout, k.stderr, environment, "scripts/"+script, "bash", append([]string{path}, args...)...)
}
