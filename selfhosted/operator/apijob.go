package operator

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"time"
)

// JobContract is a command of the api image of a release that the CLI runs
// in a Job, so that the trusted licence keys and the database stay in the
// cluster. The Job copies the pod template of the api Deployment, so it has
// the configuration, the identity and the network access of the api, and runs
// /api with Args and the flags of the command. Each input Secret is mounted
// read-only at InputDir/<secret>/<key>.
//
// The command writes its result as one line of standard output: ResultPrefix
// and then JSON. It exits 0 when the JSON is the result, and nonzero when the
// JSON is a JobError. The CLI ignores the other lines, for example logs.
type JobContract struct {
	Args []string
}

// ResultPrefix starts the result line of a JobContract command.
const ResultPrefix = "nullify-result: "

// InputDir is the directory of the Secrets that a JobContract command reads.
const InputDir = "/var/run/nullify/input"

// LicenseVerifyJob checks a licence with the trusted keys of the release.
//
//	/api selfhosted license-verify --license-file <file> --install-id <id> --deployment <Deployment JSON> [--admit] [--revocations-file <file>]
//
// The file is a licence bundle or a signed licence document. The result is a
// LicenseSummary. A licence that is not accepted gives a JobError with a code
// of jobErrors. --admit also applies the checks of the running install. An
// older release does not know the last two flags: it exits without a result.
var LicenseVerifyJob = JobContract{Args: []string{"selfhosted", "license-verify"}}

// UsageExportJob writes the signed usage report of the release.
//
//	/api selfhosted usage-export --license-file <file> --signing-key-file <file> --from <RFC 3339> --to <RFC 3339>
//
// The result is a UsageExportResult.
var UsageExportJob = JobContract{Args: []string{"selfhosted", "usage-export"}}

// UsageExportResult is the result of UsageExportJob.
type UsageExportResult struct {
	Report  json.RawMessage `json:"report"`
	Summary UsageSummary    `json:"summary"`
}

// JobError is the result of a JobContract command that failed.
type JobError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// jobErrors are the errors of the JobError codes.
var jobErrors = map[string]error{
	"wrong_install": ErrLicenseWrongInstall,
	"untrusted":     ErrLicenseUntrusted,
	"invalid":       ErrLicenseInvalid,
	"install_key":   ErrLicenseInstallKey,

	"revoked":             ErrLicenseRefused,
	"revocations_missing": ErrLicenseRefused,
	"superseded":          ErrLicenseRefused,
	"not_yet_valid":       ErrLicenseRefused,
	"expired":             ErrLicenseRefused,
	"clock_rollback":      ErrLicenseRefused,
}

// jobErrorFixes are the next steps for the JobError codes of ErrLicenseRefused.
var jobErrorFixes = map[string]string{
	"revoked":             "ask Nullify for a new licence of this install",
	"revocations_missing": "ask Nullify for the revocation list of this install, and add --revocations <revocations.json>",
	"superseded":          "install the newest licence that Nullify sent. If the older one is correct, ask Nullify to issue it again",
	"not_yet_valid":       "run the command again after the start of the licence, and check the clock of the cluster nodes",
	"expired":             "ask Nullify for a renewal",
	"clock_rollback":      "correct the clock of the cluster nodes, then run the command again. If the clock is correct, contact Nullify",
}

// errNoJobResult is returned when a JobContract command failed without a result, as an older release does for
// a command or a flag that it does not know.
var errNoJobResult = errors.New("the command wrote no result")

// jobInput is a Secret key that a Job mounts.
type jobInput struct {
	secret string
	key    string
}

func (in jobInput) path() string {
	return path.Join(InputDir, in.secret, in.key)
}

// apiJobTimeout bounds one JobContract command.
const apiJobTimeout = 10 * time.Minute

// runAPIJob runs a JobContract command in a Job of the release and decodes its
// result into out.
func runAPIJob(ctx context.Context, k *kube, contract JobContract, flags []string, inputs []jobInput, out any) error {
	var deployment struct {
		Spec struct {
			Template podTemplate `json:"template"`
		} `json:"spec"`
	}
	if err := k.getJSON(ctx, &deployment, "deployment", name(k.release, "api")); err != nil {
		if strings.Contains(err.Error(), "NotFound") {
			return fmt.Errorf("%w: no api Deployment %s for the %s Job", ErrReleaseMissing, name(k.release, "api"), strings.Join(contract.Args, " "))
		}
		return fmt.Errorf("read the api Deployment for the %s Job: %w", strings.Join(contract.Args, " "), err)
	}
	manifest, err := apiJobManifest(k.release, deployment.Spec.Template, append(contract.Args, flags...), inputs)
	if err != nil {
		return err
	}
	jobName := manifest["metadata"].(map[string]any)["name"].(string)

	data, err := json.Marshal(manifest)
	if err != nil {
		return fmt.Errorf("encode Job %s: %w", jobName, err)
	}
	if err := k.create(ctx, data); err != nil {
		return fmt.Errorf("create Job %s: %w", jobName, err)
	}
	defer func() {
		cleanup := context.WithoutCancel(ctx)
		if _, err := k.kubectlIn(cleanup, "delete", "job", jobName, "--ignore-not-found", "--wait=false", "--cascade=background"); err != nil {
			_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: delete Job %s: %v\n", jobName, err)
		}
	}()

	waitErr := waitJob(ctx, k, jobName, apiJobTimeout)
	logs, logErr := k.kubectlIn(ctx, "logs", "job/"+jobName, "-c", "job", "--tail=1000")
	if logErr != nil && waitErr == nil {
		return fmt.Errorf("read the result of Job %s: %w", jobName, logErr)
	}
	result, found := jobResult(logs)
	if !found {
		if waitErr != nil {
			return fmt.Errorf("%w; %w: the api image of the release may not have the command %s (upgrade the release)", waitErr, errNoJobResult, strings.Join(contract.Args, " "))
		}
		return fmt.Errorf("%w: Job %s wrote no result", ErrCommand, jobName)
	}
	if waitErr != nil {
		return decodeJobError(result, waitErr)
	}
	if err := json.Unmarshal(result, out); err != nil {
		return fmt.Errorf("decode the result of Job %s: %w", jobName, err)
	}
	return nil
}

// jobResult returns the JSON of the last result line of the logs.
func jobResult(logs []byte) ([]byte, bool) {
	var result []byte
	scanner := bufio.NewScanner(bytes.NewReader(logs))
	scanner.Buffer(make([]byte, 0, 64<<10), 16<<20)
	for scanner.Scan() {
		if rest, ok := strings.CutPrefix(scanner.Text(), ResultPrefix); ok {
			result = []byte(rest)
		}
	}
	return result, result != nil
}

func decodeJobError(result []byte, waitErr error) error {
	var failure JobError
	if err := json.Unmarshal(result, &failure); err != nil || failure.Message == "" {
		return waitErr
	}
	if fix, ok := jobErrorFixes[failure.Code]; ok {
		return fmt.Errorf("%w: %s. Next: %s", jobErrors[failure.Code], failure.Message, fix)
	}
	if sentinel, ok := jobErrors[failure.Code]; ok {
		return fmt.Errorf("%w: %s", sentinel, failure.Message)
	}
	return fmt.Errorf("%w: %s", ErrCommand, failure.Message)
}

// apiJobManifest returns a Job that runs /api with args in a copy of the api
// pod template, with each input Secret mounted read-only.
func apiJobManifest(release string, template podTemplate, args []string, inputs []jobInput) (map[string]any, error) {
	api := namedContainer(template.Spec, "containers", "api")
	if api == nil {
		return nil, fmt.Errorf("%w: the api Deployment has no api container", ErrReleaseMissing)
	}

	container := map[string]any{"name": "job", "args": args}
	for _, key := range []string{"image", "imagePullPolicy", "env", "envFrom", "securityContext", "resources"} {
		if value, ok := api[key]; ok {
			container[key] = value
		}
	}
	mounts, _ := api["volumeMounts"].([]any)
	mounts = append([]any(nil), mounts...)
	volumes, _ := template.Spec["volumes"].([]any)
	volumes = append([]any(nil), volumes...)
	for i, secret := range inputSecrets(inputs) {
		volume := fmt.Sprintf("nullify-input-%d", i)
		volumes = append(volumes, map[string]any{"name": volume, "secret": map[string]any{"secretName": secret}})
		mounts = append(mounts, map[string]any{"name": volume, "mountPath": path.Join(InputDir, secret), "readOnly": true})
	}
	container["volumeMounts"] = mounts

	spec := map[string]any{
		"restartPolicy":                 "Never",
		"enableServiceLinks":            false,
		"terminationGracePeriodSeconds": 5,
		"volumes":                       volumes,
		"containers":                    []any{container},
	}
	for _, key := range []string{"serviceAccountName", "automountServiceAccountToken", "securityContext", "imagePullSecrets", "nodeSelector", "tolerations", "affinity", "priorityClassName"} {
		if value, ok := template.Spec[key]; ok {
			spec[key] = value
		}
	}

	labels := maps.Clone(template.Metadata.Labels)
	if labels == nil {
		labels = map[string]string{}
	}
	labels["app.kubernetes.io/component"] = "toolbox"
	suffix, err := randomSuffix()
	if err != nil {
		return nil, fmt.Errorf("name the Job: %w", err)
	}
	return map[string]any{
		"apiVersion": "batch/v1",
		"kind":       "Job",
		"metadata":   map[string]any{"name": name(release, "operator-"+suffix), "labels": labels},
		"spec": map[string]any{
			"backoffLimit":            0,
			"activeDeadlineSeconds":   int(apiJobTimeout.Seconds()),
			"ttlSecondsAfterFinished": 600,
			"template": map[string]any{
				"metadata": map[string]any{"labels": labels, "annotations": template.Metadata.Annotations},
				"spec":     spec,
			},
		},
	}, nil
}

func randomSuffix() (string, error) {
	suffix := make([]byte, 3)
	if _, err := rand.Read(suffix); err != nil {
		return "", err
	}
	return hex.EncodeToString(suffix), nil
}

// inputSecrets returns the distinct Secrets of inputs in order.
func inputSecrets(inputs []jobInput) []string {
	var secrets []string
	for _, in := range inputs {
		if !slices.Contains(secrets, in.secret) {
			secrets = append(secrets, in.secret)
		}
	}
	return secrets
}

// clusterLicenseAuthority verifies licences with LicenseVerifyJob.
type clusterLicenseAuthority struct {
	k *kube
}

// Verify runs LicenseVerifyJob on the Secret of req. A licence that is not in
// a Secret goes to a candidate Secret first, which Verify deletes after the
// check.
func (a clusterLicenseAuthority) Verify(ctx context.Context, req LicenseRequest) (LicenseSummary, error) {
	secret := req.Secret
	if secret == "" {
		suffix, err := randomSuffix()
		if err != nil {
			return LicenseSummary{}, fmt.Errorf("name the candidate licence Secret: %w", err)
		}
		secret = name(a.k.release, "license-candidate-"+suffix)
		data := map[string][]byte{licenseSecretKey: req.License}
		if len(req.Revocations) > 0 {
			data[revocationsSecretKey] = req.Revocations
		}
		if err := writeSecret(ctx, a.k, a.k.namespace, secret, "Opaque", data, nil); err != nil {
			return LicenseSummary{}, err
		}
		defer func() {
			if _, err := a.k.kubectlIn(context.WithoutCancel(ctx), "delete", "secret", secret, "--ignore-not-found"); err != nil {
				_, _ = fmt.Fprintf(a.k.stderr, "nullify selfhosted: delete Secret %s: %v\n", secret, err)
			}
		}()
	}
	deployment, err := json.Marshal(req.Deployment)
	if err != nil {
		return LicenseSummary{}, fmt.Errorf("encode the deployment of the licence check: %w", err)
	}
	input := jobInput{secret: secret, key: licenseSecretKey}
	flags := []string{"--license-file", input.path(), "--install-id", strings.TrimSpace(req.InstallID), "--deployment", string(deployment)}

	var summary LicenseSummary
	if !req.Admit {
		return summary, runAPIJob(ctx, a.k, LicenseVerifyJob, flags, []jobInput{input}, &summary)
	}
	admitFlags := append(slices.Clone(flags), "--admit")
	if len(req.Revocations) > 0 {
		admitFlags = append(admitFlags, "--revocations-file", jobInput{secret: secret, key: revocationsSecretKey}.path())
	}
	err = runAPIJob(ctx, a.k, LicenseVerifyJob, admitFlags, []jobInput{input}, &summary)
	if errors.Is(err, errNoJobResult) && ctx.Err() == nil {
		if err = runAPIJob(ctx, a.k, LicenseVerifyJob, flags, []jobInput{input}, &summary); err == nil {
			summary.IntegrityNote = "this release cannot check the licence against the licence state of the install before it is written; nullify selfhosted status shows if the install refuses it"
		}
	}
	if err != nil {
		return LicenseSummary{}, err
	}
	return summary, nil
}

// clusterUsageExporter writes usage reports with UsageExportJob.
type clusterUsageExporter struct {
	k *kube
}

// Export runs UsageExportJob.
func (e clusterUsageExporter) Export(ctx context.Context, req UsageRequest) ([]byte, UsageSummary, error) {
	license := jobInput{secret: req.LicenseSecret, key: licenseSecretKey}
	signing := jobInput{secret: req.SigningSecret, key: req.SigningKeyName}
	flags := []string{"--license-file", license.path(), "--signing-key-file", signing.path(),
		"--from", req.From.UTC().Format(time.RFC3339), "--to", req.To.UTC().Format(time.RFC3339)}

	var result UsageExportResult
	if err := runAPIJob(ctx, e.k, UsageExportJob, flags, []jobInput{license, signing}, &result); err != nil {
		return nil, UsageSummary{}, err
	}
	if len(result.Report) == 0 {
		return nil, UsageSummary{}, errors.New("the usage export Job returned no report")
	}
	var report bytes.Buffer
	if err := json.Indent(&report, result.Report, "", "  "); err != nil {
		return nil, UsageSummary{}, fmt.Errorf("decode the usage report: %w", err)
	}
	return append(report.Bytes(), '\n'), result.Summary, nil
}
