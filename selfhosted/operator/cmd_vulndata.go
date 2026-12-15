package operator

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/nullify-platform/cli/selfhosted/release"
)

// VulnDataFormat is the format of a vulnerability data descriptor.
const VulnDataFormat = "nullify-vuln-data/v1"

// VulnDataDescriptor describes a signed vulnerability data bundle:
// vuln-data/<id>.json next to the bundle.
type VulnDataDescriptor struct {
	Format    string `json:"format"`
	ID        string `json:"id"`
	BuiltAt   string `json:"builtAt"`
	SHA256    string `json:"sha256"`
	Reference string `json:"reference,omitempty"`
}

// VulnDataImport is the data of vulndata import.
type VulnDataImport struct {
	ID       string `json:"id"`
	BuiltAt  string `json:"builtAt"`
	SHA256   string `json:"sha256"`
	Key      string `json:"keyFingerprint"`
	Bucket   string `json:"bucket,omitempty"`
	Prefix   string `json:"prefix,omitempty"`
	Applied  bool   `json:"applied"`
	JobLog   string `json:"jobLog,omitempty"`
	Location string `json:"location,omitempty"`
}

var vulnDataID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// vulnDataRequestTimeout is how long the import request Job may run.
const vulnDataRequestTimeout = 15 * time.Minute

func vulndataCommand(s *settings) *cobra.Command {
	cmd := &cobra.Command{Use: "vulndata", Short: "Check and import the vulnerability data of the release"}
	cmd.AddCommand(vulndataStatusCommand(s), vulndataImportCommand(s))
	return cmd
}

func vulndataStatusCommand(s *settings) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show the freshness of each vulnerability data source",
		Long: "status reads the vulnerability data of GET /admin/install of --host, else checks the readiness of the\n" +
			"vulnerability database in the cluster. The matcher refuses data older than 48 hours.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			r := &report{out: cmd.OutOrStdout(), table: true}
			defer r.flush()
			if s.g.host != "" {
				state, err := s.installState(cmd.Context())
				if err == nil {
					vulnDataChecks(state.VulnData, r)
					if sink, ok := jsonOutput(cmd); ok {
						sink.data, sink.hasData = state.VulnData, true
					}
					return r.result()
				}
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "nullify selfhosted: %v; reading the cluster\n", err)
			}
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			checkVulnDatabase(cmd.Context(), k, r)
			return r.result()
		},
	}
}

func vulnDataChecks(data InstallVulnData, r *report) {
	if data.Error != "" {
		r.fail("vulnerability data", data.Error)
		return
	}
	for _, source := range data.Sources {
		detail := firstNonEmpty(source.DataAge, "age unknown")
		switch {
		case source.Error != "":
			r.fail("vulnerability data "+source.Name, source.Error)
		case source.Healthy:
			r.pass("vulnerability data "+source.Name, detail)
		default:
			r.fail("vulnerability data "+source.Name, detail)
		}
	}
	if len(data.Sources) == 0 {
		r.warn("vulnerability data", "status "+firstNonEmpty(data.Status, "unknown")+", no sources")
	}
}

func vulndataImportCommand(s *settings) *cobra.Command {
	var descriptorPath, signaturePath string
	var apply bool
	cmd := &cobra.Command{
		Use:   "import <bundle>",
		Short: "Check a signed vulnerability data bundle and request its import, with no helm upgrade",
		Long: "import checks the bundle against its descriptor (--descriptor, vuln-data/<id>.json: format, id, SHA-256) and\n" +
			"the release key signature (--signature, default <bundle>.sig). Then upload the content of the bundle to the\n" +
			"bucket and prefix of advanced.vulnDatabase.toolData (bundleBucket, bundlePrefix) with your object store tools.\n" +
			"With --apply it runs a Job of the release that checks that the object store holds the bundle of that id and\n" +
			"sets the bundle-version runtime parameter, so the vulndb-bundle CronJob imports it at its next run. No helm\n" +
			"upgrade is needed. The cluster never calls Nullify.",
		Example: "  nullify selfhosted vulndata import vdb-0123456789abcdef.tar --descriptor vdb-0123456789abcdef.json --apply",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if descriptorPath == "" {
				return fmt.Errorf("%w: --descriptor is required", ErrInvalidOption)
			}
			result, err := s.verifyVulnData(args[0], descriptorPath, firstNonEmpty(signaturePath, args[0]+".sig"))
			if err != nil {
				return err
			}

			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			_, raw, err := installedValues(cmd.Context(), k)
			if err != nil {
				return err
			}
			source, _ := lookupValue(raw, []string{"advanced", "vulnDatabase", "toolData", "source"})
			result.Bucket, _ = lookupValue(raw, []string{"advanced", "vulnDatabase", "toolData", "bundleBucket"})
			result.Prefix, _ = lookupValue(raw, []string{"advanced", "vulnDatabase", "toolData", "bundlePrefix"})
			result.Location = "s3://" + result.Bucket + "/" + strings.Trim(result.Prefix, "/") + "/"
			if source != "bundle" {
				return fmt.Errorf("%w: advanced.vulnDatabase.toolData.source is %q; set it to bundle with bundleBucket and bundlePrefix to import bundles", ErrInvalidOption, source)
			}

			if apply {
				log, err := requestVulnDataImport(cmd.Context(), k, result.ID)
				result.JobLog = log
				if err != nil {
					return err
				}
				result.Applied = true
			}
			return emit(cmd, result, func(w io.Writer) error {
				_, _ = fmt.Fprintf(w, "vulnerability data %s (built %s) verified with release key %s\n", result.ID, result.BuiltAt, result.Key)
				if result.Applied {
					_, err := fmt.Fprintf(w, "requested the import of %s; the vulndb-bundle CronJob imports it at its next run (nullify selfhosted vulndata status)\n", result.ID)
					return err
				}
				_, err := fmt.Fprintf(w, "next: extract the bundle to %s with your object store tools, then run this command again with --apply\n", result.Location)
				return err
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&descriptorPath, "descriptor", "", "descriptor of the bundle (vuln-data/<id>.json)")
	f.StringVar(&signaturePath, "signature", "", "cosign signature of the bundle (default <bundle>.sig)")
	f.BoolVar(&apply, "apply", false, "request the import in the cluster (default: check the bundle only)")
	return cmd
}

// verifyVulnData checks the bundle against its descriptor and the release
// key signature.
func (s *settings) verifyVulnData(bundlePath, descriptorPath, signaturePath string) (VulnDataImport, error) {
	raw, err := os.ReadFile(descriptorPath)
	if err != nil {
		return VulnDataImport{}, err
	}
	var descriptor VulnDataDescriptor
	if err := json.Unmarshal(raw, &descriptor); err != nil {
		return VulnDataImport{}, fmt.Errorf("%w: descriptor %s: %w", ErrInvalidOption, descriptorPath, err)
	}
	switch {
	case descriptor.Format != VulnDataFormat:
		return VulnDataImport{}, fmt.Errorf("%w: descriptor format %q, want %s", ErrInvalidOption, descriptor.Format, VulnDataFormat)
	case !vulnDataID.MatchString(descriptor.ID):
		return VulnDataImport{}, fmt.Errorf("%w: descriptor id %q", ErrInvalidOption, descriptor.ID)
	}

	file, err := os.Open(bundlePath)
	if err != nil {
		return VulnDataImport{}, err
	}
	defer file.Close()
	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return VulnDataImport{}, fmt.Errorf("read %s: %w", bundlePath, err)
	}
	var sum [sha256.Size]byte
	copy(sum[:], hasher.Sum(nil))
	if got := hex.EncodeToString(sum[:]); !strings.EqualFold(got, descriptor.SHA256) {
		return VulnDataImport{}, fmt.Errorf("%w: %s sha256 %s, the descriptor says %s", release.ErrDigestMismatch, bundlePath, got, descriptor.SHA256)
	}

	sig, err := os.ReadFile(signaturePath)
	if err != nil {
		return VulnDataImport{}, fmt.Errorf("read the bundle signature: %w", err)
	}
	keys, err := s.releaseKeys()
	if err != nil {
		return VulnDataImport{}, err
	}
	key, err := release.VerifyDigest(keys, s.now(), sum, sig)
	if err != nil {
		return VulnDataImport{}, fmt.Errorf("verify %s: %w", bundlePath, err)
	}
	return VulnDataImport{ID: descriptor.ID, BuiltAt: descriptor.BuiltAt, SHA256: descriptor.SHA256, Key: key.Fingerprint}, nil
}

// requestVulnDataImport runs dbrefresh -request-bundle id in a Job made
// from the pod template of the vulndb-bundle CronJob, and returns the end of
// its log.
func requestVulnDataImport(ctx context.Context, k *kube, id string) (string, error) {
	var cronJob struct {
		Spec struct {
			JobTemplate struct {
				Spec struct {
					Template podTemplate `json:"template"`
				} `json:"spec"`
			} `json:"jobTemplate"`
		} `json:"spec"`
	}
	cronJobName := name(k.release, "vulndb-bundle")
	if err := k.getJSON(ctx, &cronJob, "cronjob", cronJobName); err != nil {
		return "", fmt.Errorf("read CronJob %s (the chart needs advanced.vulnDatabase.toolData.source bundle): %w", cronJobName, err)
	}
	manifest, err := vulnDataRequestJob(k.release, cronJob.Spec.JobTemplate.Spec.Template, id)
	if err != nil {
		return "", err
	}
	jobName := manifest["metadata"].(map[string]any)["name"].(string)
	data, err := json.Marshal(manifest)
	if err != nil {
		return "", fmt.Errorf("encode Job %s: %w", jobName, err)
	}
	if err := k.create(ctx, data); err != nil {
		return "", fmt.Errorf("create Job %s: %w", jobName, err)
	}
	waitErr := waitJob(ctx, k, jobName, vulnDataRequestTimeout)
	logs, _ := k.kubectlIn(ctx, "logs", "job/"+jobName, "--all-containers", "--tail=50")
	log := strings.TrimSpace(string(logs))
	if waitErr != nil {
		return log, fmt.Errorf("%w; the Job log:\n%s", waitErr, log)
	}
	if _, err := k.kubectlIn(context.WithoutCancel(ctx), "delete", "job", jobName, "--ignore-not-found", "--wait=false", "--cascade=background"); err != nil {
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: delete Job %s: %v\n", jobName, err)
	}
	return log, nil
}

// vulnDataRequestJob returns the Job that requests the import of bundle id:
// the first dbrefresh container of the CronJob pod with the arguments
// -request-bundle id, and the init containers that are not refreshes.
func vulnDataRequestJob(release string, template podTemplate, id string) (map[string]any, error) {
	spec := map[string]any{}
	for key, value := range template.Spec {
		spec[key] = value
	}
	containers, _ := spec["containers"].([]any)
	if len(containers) == 0 {
		return nil, fmt.Errorf("%w: the vulndb-bundle CronJob has no container", ErrCommand)
	}
	first, ok := containers[0].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: the vulndb-bundle CronJob container is not an object", ErrCommand)
	}
	container := map[string]any{}
	for key, value := range first {
		container[key] = value
	}
	container["name"] = "request"
	container["args"] = []any{"-request-bundle", id, "-timeout", "10m"}
	spec["containers"] = []any{container}

	var inits []any
	if list, ok := spec["initContainers"].([]any); ok {
		for _, item := range list {
			init, _ := item.(map[string]any)
			if args, _ := init["args"].([]any); len(args) > 0 && args[0] == "-source" {
				continue
			}
			inits = append(inits, item)
		}
	}
	if len(inits) > 0 {
		spec["initContainers"] = inits
	} else {
		delete(spec, "initContainers")
	}
	spec["restartPolicy"] = "Never"

	labels := map[string]any{}
	for key, value := range template.Metadata.Labels {
		labels[key] = value
	}
	suffix := strings.ToLower(id)
	if len(suffix) > 20 {
		suffix = suffix[len(suffix)-20:]
	}
	jobName := strings.Trim(fmt.Sprintf("%s-vulndb-request-%s", release, strings.ReplaceAll(suffix, ".", "-")), "-")
	if len(jobName) > 63 {
		jobName = strings.Trim(jobName[:63], "-")
	}
	return map[string]any{
		"apiVersion": "batch/v1",
		"kind":       "Job",
		"metadata":   map[string]any{"name": jobName, "labels": labels},
		"spec": map[string]any{
			"backoffLimit":            0,
			"activeDeadlineSeconds":   int(vulnDataRequestTimeout / time.Second),
			"ttlSecondsAfterFinished": 600,
			"template": map[string]any{
				"metadata": map[string]any{"labels": labels, "annotations": template.Metadata.Annotations},
				"spec":     spec,
			},
		},
	}, nil
}
