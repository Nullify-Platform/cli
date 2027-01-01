package operator

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/nullify-platform/cli/selfhosted/release"
	"github.com/nullify-platform/cli/selfhosted/trust"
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
	ID      string `json:"id"`
	BuiltAt string `json:"builtAt"`
	SHA256  string `json:"sha256"`
	// ContentSHA256 is the digest of the files of the bundle that the
	// import request Job checks in the object store: see
	// vulnDataContentDigest.
	ContentSHA256 string `json:"contentSHA256"`
	// Source is the signed document that gives the id: release.json of a
	// release, or the signed descriptor.
	Source   string `json:"source"`
	Key      string `json:"keyFingerprint"`
	Bucket   string `json:"bucket,omitempty"`
	Prefix   string `json:"prefix,omitempty"`
	Applied  bool   `json:"applied"`
	JobLog   string `json:"jobLog,omitempty"`
	Location string `json:"location,omitempty"`
	// DBSnapshot is the checked vulnerability database snapshot of --db-snapshot.
	DBSnapshot *DBSnapshotImport `json:"dbSnapshot,omitempty"`
}

var vulnDataID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// vulnDataRequestTimeout is how long the import request Job may run.
const vulnDataRequestTimeout = 15 * time.Minute

func vulndataCommand(s *settings) *cobra.Command {
	cmd := &cobra.Command{Use: "vulndata", Short: "Check, download and import the vulnerability data of the release"}
	cmd.AddCommand(vulndataStatusCommand(s), vulndataDownloadCommand(s), vulndataImportCommand(s))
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
			checkFirstImport(cmd.Context(), k, r)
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

// vulnDataSources are the inputs of vulndata import.
type vulnDataSources struct {
	bundle              string
	signature           string
	descriptor          string
	descriptorSignature string
	releaseVersion      string
}

func vulndataImportCommand(s *settings) *cobra.Command {
	var src vulnDataSources
	var apply bool
	var dbSnapshot, bucketPrefix string
	cmd := &cobra.Command{
		Use:   "import <bundle>",
		Short: "Check a signed vulnerability data bundle and request its import, with no helm upgrade",
		Long: "import checks the bundle against the release key signature (--signature, default <bundle>.sig) and takes its\n" +
			"id and SHA-256 from a signed document: release.json of --release-version in the release cache, or the\n" +
			"descriptor (--descriptor, vuln-data/<id>.json) with its release key signature (--descriptor-signature,\n" +
			"default <descriptor>.sig). Then extract the bundle to the bucket and prefix of advanced.vulnDatabase.toolData\n" +
			"(bundleBucket, bundlePrefix) with your object store tools. With --apply it runs a Job of the release that\n" +
			"checks that the object store holds the files of the verified bundle under that id, and sets the\n" +
			"bundle-version runtime parameter, so the vulndb-bundle CronJob imports it at its next run. No helm upgrade is\n" +
			"needed. The cluster never calls Nullify.",
		Example: "  nullify selfhosted vulndata import vdb-0123456789abcdef.tar --descriptor vdb-0123456789abcdef.json --apply\n" +
			"  nullify selfhosted vulndata import vdb-0123456789abcdef.tar --release-version 1.42.0 --apply\n" +
			"  nullify selfhosted vulndata import vdb-0123456789abcdef.tar --release-version 1.42.0 --db-snapshot vuln-db/vdbs-0123456789abcdef.json --bucket-prefix acme",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			src.bundle = args[0]
			src.signature = firstNonEmpty(src.signature, args[0]+".sig")
			if src.descriptor != "" {
				src.descriptorSignature = firstNonEmpty(src.descriptorSignature, src.descriptor+".sig")
			}
			result, err := s.verifyVulnData(src)
			if err != nil {
				return err
			}
			if err := s.storeBundleIndex(src.bundle); err != nil {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "nullify selfhosted: warning: the release index of the bundle was not stored, so update check does not know its releases: %v\n", err)
			}

			var k *kube
			store := vulnDataStore{bucket: bucketPrefix + toolDataBucketSuffix, bundlePrefix: defaultBundlePrefix}
			if bucketPrefix == "" {
				if k, err = s.kube(cmd); err != nil {
					return err
				}
				if store, err = installedVulnDataStore(cmd.Context(), k); err != nil {
					return err
				}
			} else if apply {
				if k, err = s.kube(cmd); err != nil {
					return err
				}
			}
			result.Bucket, result.Prefix = store.bucket, store.bundlePrefix
			if trimmedPrefix := strings.Trim(result.Prefix, "/"); trimmedPrefix != "" {
				result.Location = "s3://" + result.Bucket + "/" + trimmedPrefix + "/"
			} else {
				result.Location = "s3://" + result.Bucket + "/"
			}
			if dbSnapshot != "" {
				keys, err := s.releaseKeys()
				if err != nil {
					return err
				}
				snapshot, err := verifyDBSnapshot(keys, s.now(), dbSnapshot, store.bucket, store.snapshotPrefix)
				if err != nil {
					return err
				}
				result.DBSnapshot = &snapshot
			}

			if apply {
				ctx, stop := interruptible(cmd.Context())
				defer stop()
				log, err := requestVulnDataImport(ctx, k, result.ID, result.ContentSHA256)
				result.JobLog = log
				if err != nil {
					return err
				}
				result.Applied = true
			}
			return emit(cmd, result, func(w io.Writer) error {
				_, _ = fmt.Fprintf(w, "vulnerability data %s (built %s, from %s) verified with release key %s\n", result.ID, result.BuiltAt, result.Source, result.Key)
				if snapshot := result.DBSnapshot; snapshot != nil {
					_, _ = fmt.Fprintf(w, "vulnerability database snapshot %s (schema version %d, %d bytes) verified with release key %s; copy it with your object store tools:\n",
						snapshot.ID, snapshot.SchemaVersion, snapshot.SizeBytes, snapshot.Key)
					for _, from := range slices.Sorted(maps.Keys(snapshot.Copies)) {
						_, _ = fmt.Fprintf(w, "  %s -> %s\n", from, snapshot.Copies[from])
					}
				}
				if result.Applied {
					_, err := fmt.Fprintf(w, "the cluster confirmed the files of %s and requested its import; the vulndb-bundle CronJob imports it at its next run (nullify selfhosted vulndata status)\n", result.ID)
					return err
				}
				next := "run this command again with --apply"
				if bucketPrefix != "" {
					next = "install the release with setup: the first import reads the files"
				}
				_, err := fmt.Fprintf(w, "next: extract the bundle to %s with your object store tools, then %s\n", result.Location, next)
				return err
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&src.descriptor, "descriptor", "", "signed descriptor of the bundle (vuln-data/<id>.json)")
	f.StringVar(&src.descriptorSignature, "descriptor-signature", "", "release key signature of the descriptor (default <descriptor>.sig)")
	f.StringVar(&src.releaseVersion, "release-version", "", "take the id of the bundle from release.json of this release in the release cache")
	f.StringVar(&src.signature, "signature", "", "cosign signature of the bundle (default <bundle>.sig)")
	f.BoolVar(&apply, "apply", false, "request the import in the cluster (default: check the bundle only)")
	f.StringVar(&dbSnapshot, "db-snapshot", "", "also check the vulnerability database snapshot of the offline bundle (vuln-db/<id>.json, with <id>.json.sig and <id>.dump beside it) and print where to copy it")
	f.StringVar(&bucketPrefix, "bucket-prefix", "", "before the install: the bucket name prefix that setup gets, to print where to copy the files without a cluster")
	cmd.MarkFlagsMutuallyExclusive("descriptor", "release-version")
	cmd.MarkFlagsMutuallyExclusive("bucket-prefix", "apply")
	return cmd
}

const (
	// toolDataBucketSuffix ends the name of the vulnerability data bucket that setup writes to the values.
	toolDataBucketSuffix = "-vulndb-tooldata"
	// defaultBundlePrefix is the default of advanced.vulnDatabase.toolData.bundlePrefix.
	defaultBundlePrefix = "vulndb/current"
)

// vulnDataStore is where a release reads the vulnerability data.
type vulnDataStore struct {
	bucket, bundlePrefix, snapshotPrefix string
}

func installedVulnDataStore(ctx context.Context, k *kube) (vulnDataStore, error) {
	_, raw, err := installedValues(ctx, k)
	if err != nil && strings.Contains(err.Error(), "release: not found") {
		return vulnDataStore{}, fmt.Errorf("%w. Before the install, pass --bucket-prefix", err)
	}
	if err != nil {
		return vulnDataStore{}, err
	}
	value := func(key string) string {
		v, _ := lookupValue(raw, []string{"advanced", "vulnDatabase", "toolData", key})
		return v
	}
	if source := value("source"); source != "bundle" {
		return vulnDataStore{}, fmt.Errorf("%w: advanced.vulnDatabase.toolData.source is %q; set it to bundle with bundleBucket and bundlePrefix to import bundles", ErrInvalidOption, source)
	}
	return vulnDataStore{bucket: value("bundleBucket"), bundlePrefix: value("bundlePrefix"), snapshotPrefix: value("snapshotPrefix")}, nil
}

// verifyVulnData checks the bundle against its release key signature, and
// takes its id, build time and SHA-256 from a signed document: release.json
// of src.releaseVersion, else the descriptor and its signature. The bundle
// signature counts only when its key was valid at the signed time of that
// document.
func (s *settings) verifyVulnData(src vulnDataSources) (VulnDataImport, error) {
	keys, err := s.releaseKeys()
	if err != nil {
		return VulnDataImport{}, err
	}
	sum, contentDigest, err := vulnDataDigests(src.bundle)
	if err != nil {
		return VulnDataImport{}, err
	}

	var result VulnDataImport
	var signedAt time.Time
	switch {
	case src.releaseVersion != "":
		result, signedAt, err = s.vulnDataOfRelease(keys, strings.TrimPrefix(strings.TrimSpace(src.releaseVersion), "v"))
	case src.descriptor != "":
		result, signedAt, err = vulnDataOfDescriptor(keys, s.now(), src.descriptor, src.descriptorSignature)
	default:
		err = fmt.Errorf("%w: pass --descriptor or --release-version, so the id of the bundle comes from a signed document", ErrInvalidOption)
	}
	if err != nil {
		return VulnDataImport{}, err
	}
	if !vulnDataID.MatchString(result.ID) {
		return VulnDataImport{}, fmt.Errorf("%w: vulnerability data id %q", ErrInvalidOption, result.ID)
	}
	if got := hex.EncodeToString(sum[:]); !strings.EqualFold(got, result.SHA256) {
		return VulnDataImport{}, fmt.Errorf("%w: %s sha256 %s, %s says %s", release.ErrDigestMismatch, src.bundle, got, result.Source, result.SHA256)
	}

	sig, err := os.ReadFile(src.signature)
	if err != nil {
		return VulnDataImport{}, fmt.Errorf("read the bundle signature: %w", err)
	}
	key, err := keys.For(trust.PurposeVulnData).Verify(sum, sig)
	if err != nil {
		return VulnDataImport{}, fmt.Errorf("verify %s: %w", src.bundle, err)
	}
	if err := key.CheckTime(signedAt); err != nil {
		return VulnDataImport{}, fmt.Errorf("verify %s: %w", src.bundle, err)
	}
	result.Key, result.ContentSHA256 = key.Fingerprint, contentDigest
	return result, nil
}

// vulnDataOfRelease returns the vulnerability data of the cached and verified
// release.json of version, and the signed publication time of the release.
func (s *settings) vulnDataOfRelease(keys trust.KeySet, version string) (VulnDataImport, time.Time, error) {
	m, cache, err := s.cachedRelease(version)
	if err != nil {
		return VulnDataImport{}, time.Time{}, fmt.Errorf("read release.json of %s (nullify selfhosted release download or bundle import): %w", version, err)
	}
	if m.VulnData.ID == "" || m.VulnData.SHA256 == "" {
		return VulnDataImport{}, time.Time{}, fmt.Errorf("%w: release.json of %s has no vulnerability data", ErrInvalidOption, version)
	}
	signedAt := s.now()
	if index, err := cache.Index(keys, s.now()); err == nil {
		if entry, ok := index.Entry(version); ok && !entry.PublishedAt.IsZero() {
			signedAt = entry.PublishedAt
		}
	}
	return VulnDataImport{ID: m.VulnData.ID, BuiltAt: m.VulnData.BuiltAt, SHA256: m.VulnData.SHA256, Source: "release.json of " + version}, signedAt, nil
}

// vulnDataOfDescriptor returns the vulnerability data of a descriptor after
// it checks the signature of the descriptor by a vulnerability data key at its signed
// builtAt, or at now when builtAt is not an RFC 3339 time.
func vulnDataOfDescriptor(keys trust.KeySet, now time.Time, path, signaturePath string) (VulnDataImport, time.Time, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return VulnDataImport{}, time.Time{}, err
	}
	var descriptor VulnDataDescriptor
	if err := json.Unmarshal(raw, &descriptor); err != nil {
		return VulnDataImport{}, time.Time{}, fmt.Errorf("%w: descriptor %s: %w", ErrInvalidOption, path, err)
	}
	if descriptor.Format != VulnDataFormat {
		return VulnDataImport{}, time.Time{}, fmt.Errorf("%w: descriptor format %q, want %s", ErrInvalidOption, descriptor.Format, VulnDataFormat)
	}

	signedAt, err := time.Parse(time.RFC3339, descriptor.BuiltAt)
	if err != nil {
		signedAt = now
	}
	sig, err := os.ReadFile(signaturePath)
	if err != nil {
		return VulnDataImport{}, time.Time{}, fmt.Errorf("read the descriptor signature: %w", err)
	}
	if _, err := keys.For(trust.PurposeVulnData).VerifyBlob(raw, sig, signedAt); err != nil {
		return VulnDataImport{}, time.Time{}, fmt.Errorf("verify %s: %w", path, err)
	}
	return VulnDataImport{ID: descriptor.ID, BuiltAt: descriptor.BuiltAt, SHA256: descriptor.SHA256, Source: "the descriptor"}, signedAt, nil
}

// vulnDataDigests reads the bundle tar once and returns its SHA-256 and its
// content digest. The content digest is the SHA-256 of a sha256sum listing of
// its regular files, sorted by path: one line "<hex SHA-256>  <path>\n" for
// each file, with the path as the tar names it, cleaned and without a leading
// "./". The import request Job computes the same digest over the objects
// under the bundle prefix, so it proves that the object store holds exactly
// the verified files.
func vulnDataDigests(bundlePath string) ([sha256.Size]byte, string, error) {
	var sum [sha256.Size]byte
	file, err := os.Open(bundlePath)
	if err != nil {
		return sum, "", err
	}
	defer file.Close()

	hasher := sha256.New()
	stream := io.TeeReader(file, hasher)
	reader := tar.NewReader(stream)
	var lines []string
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return sum, "", fmt.Errorf("read %s: %w", bundlePath, err)
		}
		if header.Typeflag != tar.TypeReg {
			continue
		}
		fileHash := sha256.New()
		if _, err := io.Copy(fileHash, reader); err != nil {
			return sum, "", fmt.Errorf("read %s: %w", bundlePath, err)
		}
		name := strings.TrimPrefix(path.Clean(header.Name), "./")
		lines = append(lines, hex.EncodeToString(fileHash.Sum(nil))+"  "+name+"\n")
	}
	if _, err := io.Copy(io.Discard, stream); err != nil {
		return sum, "", fmt.Errorf("read %s: %w", bundlePath, err)
	}
	copy(sum[:], hasher.Sum(nil))

	slices.SortFunc(lines, func(a, b string) int { return strings.Compare(a[66:], b[66:]) })
	content := sha256.Sum256([]byte(strings.Join(lines, "")))
	return sum, hex.EncodeToString(content[:]), nil
}

// vulnDataConfirmation is the result line of the import request Job.
type vulnDataConfirmation struct {
	ID            string `json:"id"`
	ContentSHA256 string `json:"contentSHA256"`
}

// requestVulnDataImport runs dbrefresh -request-bundle id -content-sha256
// digest in a Job made from the pod template of the vulndb-bundle CronJob,
// and returns the end of its log. The Job must write the result line
// ResultPrefix {"id", "contentSHA256"} with the content digest of the objects
// under the bundle prefix; a missing or other digest is
// ErrVulnDataUnconfirmed. It holds the maintenance Lease only while it starts the
// Job, so a long Job stops no other command.
func requestVulnDataImport(ctx context.Context, k *kube, id, contentDigest string) (string, error) {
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
	manifest, err := vulnDataRequestJob(k.release, cronJob.Spec.JobTemplate.Spec.Template, id, contentDigest)
	if err != nil {
		return "", err
	}
	jobName := manifest["metadata"].(map[string]any)["name"].(string)
	data, err := json.Marshal(manifest)
	if err != nil {
		return "", fmt.Errorf("encode Job %s: %w", jobName, err)
	}
	if err := underLease(ctx, k, operationVulnData, func(ctx context.Context) error {
		if _, err := k.kubectlIn(ctx, "delete", "job", jobName, "--ignore-not-found", "--wait=true", "--cascade=foreground"); err != nil {
			return fmt.Errorf("delete Job %s of an earlier import: %w", jobName, err)
		}
		if err := k.create(ctx, data); err != nil {
			return fmt.Errorf("create Job %s: %w", jobName, err)
		}
		return nil
	}); err != nil {
		return "", err
	}
	waitErr := waitJob(ctx, k, jobName, vulnDataRequestTimeout)
	cleanupCtx := context.WithoutCancel(ctx)
	var problems []PodProblem
	if waitErr != nil {
		var jobPods podList
		if k.getJSON(cleanupCtx, &jobPods, "pods", "--selector", "job-name="+jobName) == nil {
			problems = podProblems(cleanupCtx, k, jobPods, 30)
		}
	}
	logs, _ := k.kubectlIn(cleanupCtx, "logs", "job/"+jobName, "--all-containers", "--tail=50")
	log := strings.TrimSpace(string(redactBundleOutput(logs)))
	if _, err := k.kubectlIn(cleanupCtx, "delete", "job", jobName, "--ignore-not-found", "--wait=false", "--cascade=background"); err != nil {
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: delete Job %s: %v\n", jobName, err)
	}
	if waitErr != nil {
		err := fmt.Errorf("%w; the Job log:\n%s\nFix the cause, then run the same vulndata import command again", waitErr, log)
		if len(problems) > 0 {
			err = &failedPodsError{err: err, pods: problems}
		}
		return log, err
	}
	return log, checkVulnDataConfirmation(logs, id, contentDigest)
}

// checkVulnDataConfirmation refuses Job logs whose result line does not name
// id and contentDigest.
func checkVulnDataConfirmation(logs []byte, id, contentDigest string) error {
	result, found := jobResult(logs)
	if !found {
		return fmt.Errorf("%w: the Job wrote no result; the vuln-database image of the release may not check bundle content (upgrade the release)", ErrVulnDataUnconfirmed)
	}
	var got vulnDataConfirmation
	if err := json.Unmarshal(result, &got); err != nil {
		return fmt.Errorf("%w: decode the Job result: %w", ErrVulnDataUnconfirmed, err)
	}
	if got.ID != id || !strings.EqualFold(got.ContentSHA256, contentDigest) {
		return fmt.Errorf("%w: the object store holds %s with content %s, the verified bundle is %s with content %s; extract the verified bundle again",
			ErrVulnDataUnconfirmed, got.ID, got.ContentSHA256, id, contentDigest)
	}
	return nil
}

// vulnDataRequestJob returns the Job that requests the import of bundle id:
// the first dbrefresh container of the CronJob pod with the arguments
// -request-bundle id -content-sha256 digest, and the init containers that are
// not refreshes.
func vulnDataRequestJob(release string, template podTemplate, id, contentDigest string) (map[string]any, error) {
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
	container["args"] = []any{"-request-bundle", id, "-content-sha256", contentDigest, "-timeout", "10m"}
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
	cleanSuffix := strings.NewReplacer(".", "-", "_", "-").Replace(suffix)
	jobName := strings.Trim(fmt.Sprintf("%s-vulndb-request-%s", release, cleanSuffix), "-")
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
