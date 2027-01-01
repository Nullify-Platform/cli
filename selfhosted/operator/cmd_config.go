package operator

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/nullify-platform/cli/selfhosted/redact"
	"github.com/nullify-platform/cli/selfhosted/release"
)

// ConfigDiff is the data of config diff: the objects and values that a
// helm upgrade with the values would change.
type ConfigDiff struct {
	Added   []string `json:"added"`
	Removed []string `json:"removed"`
	Changed []string `json:"changed"`
	// Values are the paths of the user values that change.
	Values []string `json:"values"`
}

func configCommand(s *settings) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "Show and change the settings of the release, or write, check, render and compare values files",
	}
	cmd.AddCommand(configShowCommand(s), configSetCommand(s), configUnsetCommand(s),
		configInitCommand(s), configValidateCommand(s), configRenderCommand(s), configDiffCommand(s))
	return cmd
}

// printedTarget is the target of the commands that config init prints: the
// cluster that it read, else the settings with the current context.
func (s *settings) printedTarget(cmd *cobra.Command, cluster *kube) *kube {
	if cluster != nil {
		return cluster
	}
	k := &kube{context: settingFromEnv(s.kubeContext, "K8S_CONTEXT", ""), kubeconfig: s.kubeconfig,
		namespace: settingFromEnv(s.namespace, "K8S_NAMESPACE", "nullify"), release: settingFromEnv(s.release, "K8S_RELEASE", "nullify")}
	if name, err := k.contextName(cmd.Context()); err == nil {
		k.context = name
	}
	return k
}

func configInitCommand(s *settings) *cobra.Command {
	a := &answers{catalog: s.opts.Catalog}
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Write a values file from the install questions",
		Long: "init asks the install questions on a terminal (a flag answers each one) for a minimal, production or\n" +
			"airgapped install, writes the values file and prints the Secrets to create before nullify selfhosted doctor\n" +
			"and install. --scm picks GitHub.com, GitHub Enterprise Server, GitLab or Bitbucket Data Center. An air-gapped\n" +
			"profile or licence (--license) refuses GitHub.com, GitLab.com and Bitbucket Cloud.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var claims *LicenseClaims
			if s.g.license != "" {
				lic, err := s.localLicense()
				if err != nil {
					return err
				}
				claims = &lic.claims
			}
			a.applyInstallProfile(s.installProfileWith(claims))
			if err := a.readCatalog(cmd.Context(), s, cmd.ErrOrStderr()); err != nil {
				return err
			}
			var cluster *kube
			if settingFromEnv(s.kubeContext, "K8S_CONTEXT", "") != "" {
				if k, err := s.kube(cmd); err == nil {
					a.detectKubeAPI(cmd.Context(), k, cmd.ErrOrStderr())
					a.detectNewInstallSandboxNetwork(cmd.Context(), k, cmd.ErrOrStderr())
					cluster = k
				}
			}
			a.sizePostgres(cmd.Context(), cluster)
			if err := valuesInit(s.printedTarget(cmd, cluster), newPrompter(cmd.InOrStdin(), cmd.ErrOrStderr()), cmd.OutOrStdout(), a); err != nil {
				return err
			}
			if a.usesInternalPostgres() && a.postgresStorageGuess {
				_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "NOTE: "+postgresSizeNote)
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&a.output, "values-output", "nullify-values.yaml", "values file to write")
	f.BoolVar(&a.force, "force", false, "overwrite the values file")
	f.StringVar(&a.keysSecret, "keys-secret", "", "also write a Secret manifest with a new wrapping key to this file and use it")
	answerFlags(f, a)
	return cmd
}

func configValidateCommand(s *settings) *cobra.Command {
	var set []string
	var gitops bool
	cmd := &cobra.Command{
		Use:   "validate",
		Short: "Render the chart with the values to check them against its schema, and against the licence",
		Long: "validate renders the chart (--chart, else the newest cached release) with the -f files and --set values, which\n" +
			"checks them against the values schema of the chart, and with --license checks that no value conflicts with the\n" +
			"licence. It needs no cluster. --gitops checks the files of a release that Argo CD or Flux syncs: they must hold\n" +
			"each setting that the licence decides, because no command of the CLI adds it (nullify selfhosted license values\n" +
			"prints them). It prints one check row each and exits 1 on a failure.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if gitops && (s.g.license == "" || len(s.values) == 0) {
				return fmt.Errorf("%w: --gitops compares the values files with the licence: give -f and --license", ErrInvalidOption)
			}
			r := &report{out: cmd.OutOrStdout(), table: true}
			defer r.flush()

			var settings []licenseSetting
			var refused []error
			if s.g.license != "" {
				lic, err := readInstallLicense(s.g.license)
				if err == nil {
					if settings, err = licenseSettings(lic.claims); err == nil {
						settings = append([]licenseSetting{}, settings...)
						err = checkLicenseSettings(settings, s.values, set)
					}
				}
				if err == nil {
					refused, err = s.refusedChartSources(cmd.Context(), lic.claims.SCMProviders(), set)
				}
				switch {
				case err != nil:
					r.fail("licence", err.Error())
				case len(refused) == 0:
					r.pass("licence", "no value conflicts with licence "+lic.claims.ID)
				}
				for _, refusal := range refused {
					r.add(refusedSourceResult(refusal))
				}
			}

			if gitops {
				given, err := readValuesFiles(s.values)
				if err != nil {
					return err
				}
				for _, setting := range missingSettings(settings, given) {
					r.add(checkResult{check: "licence setting " + setting.option(), status: statusFail, detail: fmt.Sprintf("the values files do not set %s to %q, which the licence decides", setting.option(), setting.value),
						fix: "commit the output of nullify selfhosted license values"})
				}
				settings = nil
			}

			if _, err := s.renderChart(cmd, set, settings); err != nil {
				r.add(checkResult{check: "chart render", status: statusFail, detail: err.Error(), fix: "fix the values that the chart refuses"})
			} else {
				r.pass("chart render", "the chart accepts the values")
			}
			return r.result()
		},
	}
	cmd.Flags().StringArrayVar(&set, "set", nil, "value override key=value, repeatable")
	cmd.Flags().BoolVar(&gitops, "gitops", false, "check that the values files hold every setting that the licence decides, for a release that Argo CD or Flux syncs")
	return cmd
}

func configRenderCommand(s *settings) *cobra.Command {
	var set []string
	var reveal bool
	cmd := &cobra.Command{
		Use:   "render",
		Short: "Print the Kubernetes objects that the chart renders with the values, without a cluster",
		Long: "render prints the objects of the chart with the values (-f and --set). The data of rendered Secrets is masked.\n" +
			"Do not apply a masked manifest: --reveal prints the data.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var settings []licenseSetting
			if s.g.license != "" {
				lic, err := readInstallLicense(s.g.license)
				if err != nil {
					return err
				}
				if settings, err = licenseSettings(lic.claims); err != nil {
					return err
				}
				settings = append([]licenseSetting{}, settings...)
				if err := checkLicenseSettings(settings, s.values, set); err != nil {
					return err
				}
			}
			manifest, err := s.renderChart(cmd, set, settings)
			if err != nil {
				return err
			}
			if !reveal {
				masked := false
				if manifest, masked, err = maskSecretObjects(manifest); err != nil {
					return err
				}
				if masked {
					_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "nullify selfhosted: the data of Secrets and the credentials in container variables are masked, so do not apply this manifest. --reveal prints them")
				}
			}
			return emit(cmd, map[string]string{"manifest": string(manifest)}, func(w io.Writer) error {
				_, err := w.Write(manifest)
				return err
			})
		},
	}
	cmd.Flags().BoolVar(&reveal, "reveal", false, "print the data of the Secrets; keep it out of logs and AI transcripts")
	cmd.Flags().StringArrayVar(&set, "set", nil, "value override key=value, repeatable")
	return cmd
}

func configDiffCommand(s *settings) *cobra.Command {
	var set []string
	var show bool
	cmd := &cobra.Command{
		Use:   "diff",
		Short: "Compare the installed release with an upgrade to the chart and values, object by object",
		Long: "diff runs helm upgrade as a client dry run with the chart (--chart, else the recorded source) and the values\n" +
			"(-f and --set, else the installed values), and lists the objects that it adds, removes and changes and the\n" +
			"user values that change. --show prints the changed lines. It changes nothing.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			chart, cleanup, err := s.installedChart(cmd, k)
			if err != nil {
				return err
			}
			defer cleanup()
			o := releaseOptions{chart: chart, values: s.values, set: set}
			removeLicenseValues, err := addLicenseValues(cmd.Context(), k, s.g.license, &o, o.values)
			if err != nil {
				return err
			}
			defer removeLicenseValues()
			plan, err := dryRun(cmd.Context(), k, o.upgradeArgs(k.release)...)
			if err != nil {
				return err
			}
			installed, err := helmManifest(cmd.Context(), k)
			if err != nil {
				return err
			}
			installedValues, err := k.helm(cmd.Context(), "get", "values", k.release, "--output", "json")
			if err != nil {
				return fmt.Errorf("read the values of release %s: %w", k.release, unreachable(err))
			}
			var current map[string]any
			if err := json.Unmarshal(installedValues, &current); err != nil {
				return fmt.Errorf("decode helm get values: %w", err)
			}

			before, err := manifestObjects(installed, k.namespace)
			if err != nil {
				return err
			}
			after, err := manifestObjects([]byte(plan.Manifest), k.namespace)
			if err != nil {
				return err
			}
			diff := diffObjects(before, after)
			diff.Values = diffValues("", current, plan.Config)
			return emit(cmd, diff, func(w io.Writer) error { return printConfigDiff(w, diff, before, after, show) })
		},
	}
	cmd.Flags().StringArrayVar(&set, "set", nil, "value override key=value, repeatable")
	cmd.Flags().BoolVar(&show, "show", false, "print the changed lines of each changed object")
	return cmd
}

// renderChart runs helm template with the chart and the values. It needs no
// cluster. When licence is not nil, it adds the settings that the licence
// decides after the values files, as install and upgrade do. A licence
// without settings is an empty slice that is not nil.
func (s *settings) renderChart(cmd *cobra.Command, set []string, licence []licenseSetting) ([]byte, error) {
	if err := requireTools("helm"); err != nil {
		return nil, err
	}
	chart, err := s.chartWithoutCluster()
	if err != nil {
		return nil, err
	}
	releaseName := settingFromEnv(s.release, "K8S_RELEASE", "nullify")
	o := releaseOptions{chart: chart, values: s.values, set: set}
	if licence != nil {
		if secret, ok := valuesSetting(s.values, []string{"license", "existingSecret"}); !ok || secret == "" {
			licence = append(slices.Clone(licence), licenseSetting{path: []string{"license", "existingSecret"}, value: name(releaseName, "license")})
		}
		file, cleanup, err := writeLicenseValues(licence)
		if err != nil {
			return nil, err
		}
		defer cleanup()
		o.licenseValues = file
	}
	args := append([]string{"template", releaseName, chart.ref, "--skip-tests",
		"--namespace", settingFromEnv(s.namespace, "K8S_NAMESPACE", "nullify")}, chart.versionArgs()...)
	return capture(cmd.Context(), nil, "helm template", "helm", append(args, o.helmValues()...)...)
}

// chartWithoutCluster returns the chart of --chart, else the requested or newest cached release.
func (s *settings) chartWithoutCluster() (chartSource, error) {
	chart, err := resolveChart(s.chart, s.version)
	if !errors.Is(err, ErrNoChart) {
		return chart, err
	}

	wantVersion := strings.TrimPrefix(strings.TrimSpace(s.version), "v")
	m, cache, cacheErr := s.cachedRelease(wantVersion)
	if cacheErr != nil {
		return chartSource{}, fmt.Errorf("%w (and no cached release: %w)", err, cacheErr)
	}
	raw, err := cache.ReadFile(m.Version, release.ChartArchiveName(m.Version))
	if err != nil {
		return chartSource{}, err
	}
	if err := release.CheckChartArchive(m, raw); err != nil {
		return chartSource{}, err
	}
	dir, err := cache.Dir(m.Version)
	if err != nil {
		return chartSource{}, err
	}
	return chartSource{ref: filepath.Join(dir, release.ChartArchiveName(m.Version))}, nil
}

// manifestObjects splits a rendered manifest into its objects, keyed by
// kind, namespace and name.
func manifestObjects(manifest []byte, namespace string) (map[string]string, error) {
	objects := map[string]string{}
	documents, err := decodeManifest[map[string]any](string(manifest))
	if err != nil {
		return nil, err
	}
	for _, object := range documents {
		if len(object) == 0 {
			continue
		}
		metadata, _ := object["metadata"].(map[string]any)
		kind := fmt.Sprint(object["kind"])
		key := fmt.Sprintf("%s/%v", kind, metadata["name"])
		if !clusterKinds[kind] {
			key = fmt.Sprintf("%s/%v/%v", kind, cmp.Or[any](metadata["namespace"], namespace), metadata["name"])
		}
		encoded, err := yaml.Marshal(object)
		if err != nil {
			return nil, err
		}
		objects[key] = string(encoded)
	}
	return objects, nil
}

func diffObjects(before, after map[string]string) ConfigDiff {
	diff := ConfigDiff{Added: []string{}, Removed: []string{}, Changed: []string{}}
	for key, object := range after {
		old, ok := before[key]
		switch {
		case !ok:
			diff.Added = append(diff.Added, key)
		case old != object:
			diff.Changed = append(diff.Changed, key)
		}
	}
	for key := range before {
		if _, ok := after[key]; !ok {
			diff.Removed = append(diff.Removed, key)
		}
	}
	sort.Strings(diff.Added)
	sort.Strings(diff.Removed)
	sort.Strings(diff.Changed)
	return diff
}

// diffValues returns the paths whose values differ between a and b.
func diffValues(prefix string, a, b map[string]any) []string {
	paths := []string{}
	keys := map[string]bool{}
	for key := range a {
		keys[key] = true
	}
	for key := range b {
		keys[key] = true
	}
	for _, key := range sortedKeys(keys) {
		path := strings.TrimPrefix(prefix+"."+escapeKey(key), ".")
		left, leftMap := a[key].(map[string]any)
		right, rightMap := b[key].(map[string]any)
		if leftMap && rightMap {
			paths = append(paths, diffValues(path, left, right)...)
			continue
		}
		if !reflect.DeepEqual(normalize(a[key]), normalize(b[key])) {
			paths = append(paths, path)
		}
	}
	return paths
}

// normalize gives JSON and YAML numbers the same type.
func normalize(value any) any {
	raw, err := json.Marshal(value)
	if err != nil {
		return value
	}
	var out any
	_ = json.Unmarshal(raw, &out)
	return out
}

func printConfigDiff(w io.Writer, diff ConfigDiff, before, after map[string]string, show bool) error {
	if len(diff.Added)+len(diff.Removed)+len(diff.Changed)+len(diff.Values) == 0 {
		_, err := fmt.Fprintln(w, "No change.")
		return err
	}
	for _, path := range diff.Values {
		_, _ = fmt.Fprintf(w, "value   %s\n", path)
	}
	for _, key := range diff.Added {
		_, _ = fmt.Fprintf(w, "add     %s\n", key)
	}
	for _, key := range diff.Removed {
		_, _ = fmt.Fprintf(w, "remove  %s\n", key)
	}
	for _, key := range diff.Changed {
		_, _ = fmt.Fprintf(w, "change  %s\n", key)
		if show && strings.HasPrefix(key, "Secret/") {
			_, _ = fmt.Fprintln(w, "        (the data of a Secret is masked)")
		} else if show {
			lines := lineDiff(maskedObject(before[key]), maskedObject(after[key]))
			if len(lines) == 0 {
				_, _ = fmt.Fprintln(w, "        (only masked values change)")
			}
			for _, line := range lines {
				_, _ = fmt.Fprintf(w, "        %s\n", redactBundleOutput([]byte(line)))
			}
		}
	}
	return nil
}

// maskedObject returns the YAML of an object with the value of each container
// variable masked whose name names a credential. The name and the value are on
// two lines, so no check of one line finds them.
func maskedObject(object string) string {
	var node any
	if err := yaml.Unmarshal([]byte(object), &node); err != nil {
		return "(not shown: the object does not decode)"
	}
	maskVariables(node)
	masked, err := yaml.Marshal(node)
	if err != nil {
		return "(not shown: the object does not encode)"
	}
	return string(masked)
}

// referenceVariables are variables of the chart whose names look like those of
// credentials, but which hold a mode or the name of a Secret.
var referenceVariables = []string{"MASTER_SECRET", "NULLIFY_BLOB_CREDENTIALS", "NULLIFY_BLOB_USERS_SECRET", "NULLIFY_CLOUD_AWS_CREDENTIALS", "NULLIFY_LICENSE_SYNC_SECRET"}

// maskVariables masks the container variables of node whose name names a
// credential, and reports whether it had one.
func maskVariables(node any) bool {
	masked := false
	switch node := node.(type) {
	case []any:
		for _, item := range node {
			masked = maskVariables(item) || masked
		}
	case map[string]any:
		name, _ := node["name"].(string)
		if _, hasValue := node["value"].(string); hasValue && redact.SensitiveKey(name) && !slices.Contains(referenceVariables, name) {
			node["value"], masked = redacted, true
		}
		for _, item := range node {
			masked = maskVariables(item) || masked
		}
	}
	return masked
}

// lineDiff returns the removed (-) and added (+) lines between a and b, in
// the order of a longest common subsequence.
func lineDiff(a, b string) []string {
	left, right := strings.Split(a, "\n"), strings.Split(b, "\n")
	lcs := make([][]int, len(left)+1)
	for i := range lcs {
		lcs[i] = make([]int, len(right)+1)
	}
	for i := len(left) - 1; i >= 0; i-- {
		for j := len(right) - 1; j >= 0; j-- {
			if left[i] == right[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	var out []string
	i, j := 0, 0
	for i < len(left) && j < len(right) {
		switch {
		case left[i] == right[j]:
			i, j = i+1, j+1
		case lcs[i+1][j] >= lcs[i][j+1]:
			out = append(out, "- "+left[i])
			i++
		default:
			out = append(out, "+ "+right[j])
			j++
		}
	}
	for ; i < len(left); i++ {
		out = append(out, "- "+left[i])
	}
	for ; j < len(right); j++ {
		out = append(out, "+ "+right[j])
	}
	return out
}
