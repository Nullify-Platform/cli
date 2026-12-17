package operator

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"
)

// toolbox is a short-lived Pod in the release namespace that runs the
// schema-runner image (psql, pg_dump, pg_restore, nc, k8s-preflight,
// llm-preflight) as the database owner. It takes the schema-runner image from
// the release and copies the API's scheduling, pull secrets, security context,
// CA mount and labels so the release NetworkPolicies allow the same connections.
type toolbox struct {
	k         *kube
	pod       string
	tokenAuth bool
}

type podTemplate struct {
	Metadata struct {
		Labels      map[string]string `json:"labels"`
		Annotations map[string]string `json:"annotations"`
	} `json:"metadata"`
	Spec map[string]any `json:"spec"`
}

// toolboxMode selects what the toolbox Pod carries besides the owner role.
type toolboxMode int

const (
	// toolboxDatabase carries the database CA mount only.
	toolboxDatabase toolboxMode = iota
	// toolboxWorkload also carries the API container's envFrom and mounts,
	// the API ServiceAccount, and the k8s-preflight environment.
	toolboxWorkload
	// toolboxOperator carries cloud PostgreSQL identity and database trust.
	toolboxOperator
)

func startToolbox(ctx context.Context, k *kube, values *chartValues) (*toolbox, error) {
	return startToolboxMode(ctx, k, values, toolboxDatabase)
}

func startOperatorToolbox(ctx context.Context, k *kube, values *chartValues) (*toolbox, error) {
	if values.facts.ReadonlyPostgres.TokenAuth {
		return startToolboxMode(ctx, k, values, toolboxOperator)
	}
	return startToolbox(ctx, k, values)
}

func startToolboxMode(ctx context.Context, k *kube, values *chartValues, mode toolboxMode) (*toolbox, error) {
	var deployment struct {
		Spec struct {
			Template podTemplate `json:"template"`
		} `json:"spec"`
	}
	if err := k.getJSON(ctx, &deployment, "deployment", name(k.release, "api")); err != nil {
		return nil, fmt.Errorf("read the api Deployment for the toolbox Pod: %w", err)
	}
	manifest, err := toolboxManifest(k.release, deployment.Spec.Template, values, mode)
	if err != nil {
		return nil, err
	}
	t, err := startPod(ctx, k, manifest)
	if err != nil {
		return nil, err
	}
	t.tokenAuth = values.facts.ReadonlyPostgres.TokenAuth
	return t, nil
}

// toolboxContainer is the container in which the commands of a toolbox run.
const toolboxContainer = "toolbox"

// startPod creates the Pod of manifest and waits until it is ready.
func startPod(ctx context.Context, k *kube, manifest map[string]any) (*toolbox, error) {
	pod := manifest["metadata"].(map[string]any)["name"].(string)
	data, err := json.Marshal(manifest)
	if err != nil {
		return nil, fmt.Errorf("encode toolbox Pod: %w", err)
	}
	if err := k.apply(ctx, data); err != nil {
		return nil, fmt.Errorf("create toolbox Pod: %w", err)
	}
	t := &toolbox{k: k, pod: pod}
	if _, err := k.kubectlIn(ctx, "wait", "--for=condition=Ready", "pod/"+pod, "--timeout=300s"); err != nil {
		t.stop(ctx)
		return nil, fmt.Errorf("toolbox Pod %s did not become ready: %w", pod, err)
	}
	return t, nil
}

func toolboxManifest(release string, template podTemplate, values *chartValues, mode toolboxMode) (map[string]any, error) {
	tokenAuth := values.facts.ReadonlyPostgres.TokenAuth
	if mode == toolboxDatabase && tokenAuth {
		return nil, fmt.Errorf("%w: the PostgreSQL toolbox requires password authentication; use provider database backup and restore with cloud token authentication", ErrInvalidOption)
	}

	schemaWait := namedContainer(template.Spec, "initContainers", "wait-for-schema")
	source := schemaWait
	env := slices.Clone(values.facts.PostgresEnv)
	if mode != toolboxDatabase {
		source = namedContainer(template.Spec, "containers", "api")
		if source == nil {
			return nil, fmt.Errorf("%w: the api Deployment has no api container", ErrReleaseMissing)
		}
		if tokenAuth {
			env = slices.Clone(values.facts.PreflightEnv)
			for _, variable := range values.facts.PostgresEnv {
				entry, _ := variable.(map[string]any)
				name, _ := entry["name"].(string)
				if !slices.ContainsFunc(env, func(existing any) bool {
					entry, _ := existing.(map[string]any)
					return name != "" && entry["name"] == name
				}) {
					env = append(env, variable)
				}
			}
		} else {
			env = append(env, values.facts.PreflightEnv...)
		}
	}
	if source == nil {
		return nil, fmt.Errorf("%w: the api Deployment has no wait-for-schema init container", ErrReleaseMissing)
	}
	if mode == toolboxWorkload {
		env = append(env, toolboxBlobEnv(values)...)
	}

	image, pullPolicy, securityContext := schemaWait["image"], schemaWait["imagePullPolicy"], schemaWait["securityContext"]
	if schemaWait == nil {
		if values.facts.SchemaRunnerImage == "" {
			return nil, fmt.Errorf("%w: the release has no schema-runner image in its operator ConfigMap; upgrade the chart to enable health checks without a schema waiter", ErrReleaseMissing)
		}
		image, pullPolicy, securityContext = values.facts.SchemaRunnerImage, values.facts.SchemaRunnerPullPolicy, source["securityContext"]
	}

	sourceMounts, _ := source["volumeMounts"].([]any)
	var mounts []any
	mounted := map[string]bool{}
	for _, mount := range sourceMounts {
		m, _ := mount.(map[string]any)
		volumeName, _ := m["name"].(string)
		if mode == toolboxOperator {
			switch volumeName {
			case "postgres-ca", "postgres-ca-bundle", "postgres-client-cert", "trust", "ca-combined":
			default:
				continue
			}
		}
		switch volumeName {
		case "cloud-aws-token", "cloud-aws-profile", "cloud-federation-key", "service-identity", "job-token":
			continue
		}
		if strings.HasPrefix(volumeName, "kube-api-access-") || m["mountPath"] == "/var/run/secrets/kubernetes.io/serviceaccount" {
			continue
		}
		mounts = append(mounts, mount)
		mounted[volumeName] = true
	}
	var volumes []any
	templateVolumes, _ := template.Spec["volumes"].([]any)
	for _, volume := range templateVolumes {
		v, _ := volume.(map[string]any)
		if !mounted[fmt.Sprint(v["name"])] {
			continue
		}
		if mode == toolboxWorkload && v["name"] == "postgres-passwords" {
			v = withToolboxOwnerPassword(v, values.facts.PostgresPasswords.Items["owner-password"])
		}
		volumes = append(volumes, v)
	}

	labels := map[string]string{}
	for key, value := range template.Metadata.Labels {
		labels[key] = value
	}
	labels["app.kubernetes.io/component"] = "toolbox"

	suffix := make([]byte, 3)
	if _, err := rand.Read(suffix); err != nil {
		return nil, fmt.Errorf("name toolbox Pod: %w", err)
	}
	container := map[string]any{
		"name":            "toolbox",
		"image":           image,
		"imagePullPolicy": pullPolicy,
		"command":         []any{"sleep", "21600"},
		"env":             env,
		"securityContext": securityContext,
		"volumeMounts":    mounts,
		"resources": map[string]any{
			"requests": map[string]any{"cpu": "100m", "memory": "128Mi"},
			"limits":   map[string]any{"memory": "1Gi"},
		},
	}
	if envFrom, ok := source["envFrom"]; ok && mode == toolboxWorkload {
		container["envFrom"] = envFrom
	}
	if mode == toolboxOperator {
		envFrom, _ := source["envFrom"].([]any)
		var configMaps []any
		for _, item := range envFrom {
			ref, _ := item.(map[string]any)
			if _, ok := ref["configMapRef"]; ok {
				configMaps = append(configMaps, item)
			}
		}
		if len(configMaps) > 0 {
			container["envFrom"] = configMaps
		}
	}
	spec := map[string]any{
		"restartPolicy":                 "Never",
		"activeDeadlineSeconds":         6 * 3600,
		"automountServiceAccountToken":  false,
		"enableServiceLinks":            false,
		"terminationGracePeriodSeconds": 5,
		"volumes":                       volumes,
		"containers":                    []any{container},
	}
	if serviceAccount, ok := template.Spec["serviceAccountName"]; mode != toolboxDatabase && ok {
		spec["serviceAccountName"] = serviceAccount
	}
	for _, key := range []string{"securityContext", "imagePullSecrets", "nodeSelector", "tolerations", "affinity", "priorityClassName"} {
		if value, ok := template.Spec[key]; ok {
			spec[key] = value
		}
	}

	metadata := map[string]any{
		"name":   name(release, "toolbox-"+hex.EncodeToString(suffix)),
		"labels": labels,
	}
	const eksSkipContainers = "eks.amazonaws.com/skip-containers"
	if mode != toolboxDatabase {
		for _, container := range strings.Split(template.Metadata.Annotations[eksSkipContainers], ",") {
			if strings.TrimSpace(container) == "api" {
				metadata["annotations"] = map[string]string{eksSkipContainers: "toolbox"}
				break
			}
		}
	}
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   metadata,
		"spec":       spec,
	}, nil
}

func withToolboxOwnerPassword(volume map[string]any, owner string) map[string]any {
	secret, _ := volume["secret"].(map[string]any)
	items, _ := secret["items"].([]any)
	if owner == "" || len(items) == 0 {
		return volume
	}
	for _, item := range items {
		if entry, _ := item.(map[string]any); entry["key"] == "owner-password" {
			return volume
		}
	}

	secret = maps.Clone(secret)
	secret["items"] = append(slices.Clone(items), map[string]any{"key": "owner-password", "path": owner})
	volume = maps.Clone(volume)
	volume["secret"] = secret
	return volume
}

// namedContainer returns the container of a Pod spec list (containers or
// initContainers) with the given name, or nil.
func namedContainer(spec map[string]any, list, containerName string) map[string]any {
	containers, _ := spec[list].([]any)
	for _, container := range containers {
		if c, _ := container.(map[string]any); c["name"] == containerName {
			return c
		}
	}
	return nil
}

// exec runs a command in the toolbox with the given streams.
func (t *toolbox) exec(ctx context.Context, stdin io.Reader, stdout io.Writer, command ...string) error {
	args := []string{"exec"}
	if stdin != nil {
		args = append(args, "-i")
	}
	args = append(append(args, t.pod, "-c", "toolbox", "--"), command...)
	return t.k.kubectlStream(ctx, stdin, stdout, args...)
}

func (t *toolbox) psql(ctx context.Context, stdin io.Reader, stdout io.Writer, args ...string) error {
	command := []string{"psql"}
	if t.tokenAuth {
		command = []string{"/usr/local/bin/schema-runner", "--psql"}
	}
	return t.exec(ctx, stdin, stdout, append(command, args...)...)
}

// output runs a command in the toolbox and returns its stdout. It stops
// after execLimit.
func (t *toolbox) output(ctx context.Context, command ...string) ([]byte, error) {
	return t.k.execOutput(ctx, t.pod, toolboxContainer, command...)
}

// dialAttempts is how often dial tries one address: a NetworkPolicy can apply
// a few seconds after the Pod starts, and the Kubernetes API can drop a call.
const dialAttempts = 2

// dialRetryWait is the time between two attempts of dial.
var dialRetryWait = 3 * time.Second

// remoteExit is the text of kubectl exec when the command ran in the Pod and
// failed there.
const remoteExit = "command terminated with exit code"

// dial opens a TCP connection from the toolbox Pod to an address. It returns
// ErrConnectionLost when kubectl could not run the test in the Pod: that says
// nothing about the address.
func (t *toolbox) dial(ctx context.Context, host, port string) ([]byte, error) {
	for attempt := 1; ; attempt++ {
		out, err := t.output(ctx, "nc", "-z", "-w", "10", host, port)
		if err == nil {
			return out, nil
		}
		if attempt == dialAttempts || sleep(ctx, dialRetryWait) != nil {
			if !strings.Contains(err.Error(), remoteExit) && !errors.Is(err, ErrConnectionLost) {
				err = fmt.Errorf("%w: %w", ErrConnectionLost, err)
			}
			return out, err
		}
	}
}

// dialNotTested is the row of an address that dial could not test.
func dialNotTested(check, address string, err error) checkResult {
	return checkResult{check: check, status: statusWarn, detail: address + " is not tested: " + err.Error(),
		fix: "make kubectl exec work in the release namespace (the Kubernetes API must answer, and your account needs create on pods/exec), then run the same command again"}
}

// dialAttempts is how often dial tries one address: a NetworkPolicy can apply
// a few seconds after the Pod starts, and the Kubernetes API can drop a call.
const dialAttempts = 2

// dialRetryWait is the time between two attempts of dial.
var dialRetryWait = 3 * time.Second

// remoteExit is the text of kubectl exec when the command ran in the Pod and
// failed there.
const remoteExit = "command terminated with exit code"

// dial opens a TCP connection from the toolbox Pod to an address. It returns
// ErrConnectionLost when kubectl could not run the test in the Pod: that says
// nothing about the address.
func (t *toolbox) dial(ctx context.Context, host, port string) ([]byte, error) {
	for attempt := 1; ; attempt++ {
		out, err := t.output(ctx, "nc", "-z", "-w", "10", host, port)
		if err == nil {
			return out, nil
		}
		if attempt == dialAttempts || sleep(ctx, dialRetryWait) != nil {
			if !strings.Contains(err.Error(), remoteExit) && !errors.Is(err, ErrConnectionLost) {
				err = fmt.Errorf("%w: %w", ErrConnectionLost, err)
			}
			return out, err
		}
	}
}

// dialNotTested is the row of an address that dial could not test.
func dialNotTested(check, address string, err error) checkResult {
	return checkResult{check: check, status: statusWarn, detail: address + " is not tested: " + err.Error(),
		fix: "make kubectl exec work in the release namespace (the Kubernetes API must answer, and your account needs create on pods/exec), then run the same command again"}
}

// execOutput runs a command in a container and returns its stdout. It stops
// after execLimit.
func (k *kube) execOutput(ctx context.Context, pod, container string, command ...string) ([]byte, error) {
	limited, cancel := context.WithTimeout(ctx, execLimit)
	defer cancel()
	out, err := k.kubectlIn(limited, append([]string{"exec", pod, "-c", container, "--"}, command...)...)
	return out, execTimeout(ctx, limited, pod, err)
}

// execTimeout names the time limit in the error of a command that limited
// stopped.
func execTimeout(ctx, limited context.Context, pod string, err error) error {
	if err != nil && limited.Err() != nil && ctx.Err() == nil {
		return fmt.Errorf("%w: %w: no answer from Pod %s in %s", ErrConnectionLost, ErrTimeout, pod, execLimit)
	}
	return err
}

// stop deletes the toolbox Pod. It runs on a context of its own, so an
// interrupted command still removes the Pod.
func (t *toolbox) stop(ctx context.Context) {
	cleanup := context.WithoutCancel(ctx)
	if _, err := t.k.kubectlIn(cleanup, "delete", "pod", t.pod, "--ignore-not-found", "--wait=false"); err != nil {
		_, _ = fmt.Fprintf(t.k.stderr, "nullify selfhosted: delete toolbox Pod %s: %v\n", t.pod, err)
	}
}
