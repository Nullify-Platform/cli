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
	// master is the PostgreSQL master user that the queries of the toolbox
	// use, when the roles of the release do not exist yet.
	master *postgresBootstrap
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

// noPriorityClass is the refusal of a Pod whose priority class does not exist.
const noPriorityClass = "no PriorityClass with name"

// runAnnotation names the run with the maintenance Lease that made a Pod.
const runAnnotation = "nullify.io/maintenance-run"

// deleteEndedToolboxes deletes the toolbox Pods of the runs that had the
// maintenance Lease before holder. A run that was killed leaves its Pod for up
// to 6 hours. A Pod of a command that takes no Lease stays, because that command
// can still run. A failure is only a warning: the Pod ends by itself.
func deleteEndedToolboxes(ctx context.Context, k *kube, holder string) {
	var pods struct {
		Items []struct {
			Metadata objectMeta `json:"metadata"`
		} `json:"items"`
	}
	if err := k.getJSON(ctx, &pods, "pods", "--selector", releaseSelector(k.release)+",app.kubernetes.io/component=toolbox"); err != nil {
		_, _ = fmt.Fprintf(k.stderr, "WARNING: the toolbox Pods of ended runs are not deleted: %v\n", err)
		return
	}
	var ended []string
	for _, pod := range pods.Items {
		if run := pod.Metadata.Annotations[runAnnotation]; run != "" && run != holder {
			ended = append(ended, pod.Metadata.Name)
		}
	}
	if len(ended) == 0 {
		return
	}

	if _, err := k.kubectlIn(ctx, slices.Concat([]string{"delete", "pod"}, ended, []string{"--ignore-not-found", "--wait=false"})...); err != nil {
		_, _ = fmt.Fprintf(k.stderr, "WARNING: delete the toolbox Pods of an ended run with %s: %v\n", k.kubectlHint("delete pod "+strings.Join(ended, " ")), err)
		return
	}
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: deleted the toolbox Pods that an ended run left: %s\n", strings.Join(ended, ", "))
}

// startPod creates the Pod of manifest and waits until it is ready. Before the
// first install, and before an upgrade to a chart with a new class, the chart
// has not made the priority class yet: the Pod then starts without it. The Pod
// of a run with the maintenance Lease names that run.
func startPod(ctx context.Context, k *kube, manifest map[string]any) (*toolbox, error) {
	metadata := manifest["metadata"].(map[string]any)
	pod := metadata["name"].(string)
	if run, ok := ctx.Value(runKey{}).(string); ok {
		annotations, _ := metadata["annotations"].(map[string]string)
		annotations = maps.Clone(annotations)
		if annotations == nil {
			annotations = map[string]string{}
		}
		annotations[runAnnotation] = run
		metadata["annotations"] = annotations
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		return nil, fmt.Errorf("encode toolbox Pod: %w", err)
	}
	t := &toolbox{k: k, pod: pod}
	err = k.apply(ctx, data)
	if spec, ok := manifest["spec"].(map[string]any); ok && err != nil && strings.Contains(err.Error(), noPriorityClass) {
		delete(spec, "priorityClassName")
		if data, err = json.Marshal(manifest); err != nil {
			return nil, fmt.Errorf("encode toolbox Pod: %w", err)
		}
		err = k.apply(ctx, data)
	}
	if err != nil {
		if ctx.Err() != nil {
			t.stop(ctx)
		}
		return nil, fmt.Errorf("create toolbox Pod: %w", err)
	}
	if err := t.waitReady(ctx, time.Now().Add(toolboxStartLimit)); err != nil {
		t.stop(ctx)
		return nil, fmt.Errorf("toolbox Pod %s did not become ready: %w", pod, err)
	}
	return t, nil
}

// toolboxStartLimit is how long a toolbox Pod may take to start, for example
// while a node autoscaler adds a node.
var toolboxStartLimit = 5 * time.Minute

// errPodBlocked is the reason that Kubernetes gives for a Pod that does not
// start.
var errPodBlocked = errors.New("the Pod cannot start")

// podBlock is why a Pod does not start yet.
type podBlock struct {
	reason string
	// lasting is true when only a person can end the block. A registry can
	// answer again, and a node autoscaler can add a node.
	lasting bool
	// unschedulable is true when no node accepts the Pod yet.
	unschedulable bool
}

// waitReady waits until the Pod is ready. It prints the reason when the Pod
// does not start, and stops early when two reads, 15 seconds apart, find a
// lasting one.
func (t *toolbox) waitReady(ctx context.Context, deadline time.Time) error {
	var previous podBlock
	told := false
	for {
		_, err := t.k.kubectlIn(ctx, "wait", "--for=condition=Ready", "pod/"+t.pod, "--timeout=15s")
		if err == nil || ctx.Err() != nil || !strings.Contains(err.Error(), "timed out waiting for the condition") {
			return err
		}

		block := t.startBlock(ctx)
		late := time.Now().After(deadline)
		switch {
		case block.reason != "" && (late || block.lasting && previous.lasting):
			return fmt.Errorf("%w: %s", errPodBlocked, block.reason)
		case late:
			return err
		case block.reason != "" && !told:
			told = true
			_, _ = fmt.Fprintf(t.k.stderr, "nullify selfhosted: toolbox Pod %s does not start yet: %s\n", t.pod, block.reason)
		}
		previous = block
	}
}

// startBlock returns why the Pod does not start. The reason is empty when
// Kubernetes gives none.
func (t *toolbox) startBlock(ctx context.Context) podBlock {
	var pods podList
	if err := t.k.getJSON(ctx, &pods, "pods", "--field-selector", "metadata.name="+t.pod); err != nil {
		return podBlock{}
	}
	if stuck := findStuckPods(pods, time.Now(), ""); len(stuck) > 0 {
		first := stuck[0]
		return podBlock{
			reason:        fmt.Sprintf("%s %s: %s (%s)", first.what, first.reason, truncate(cell(first.message), 240), first.fix),
			lasting:       !slices.Contains([]string{"Unschedulable", "ErrImagePull", "ImagePullBackOff"}, first.reason),
			unschedulable: first.reason == "Unschedulable",
		}
	}
	return t.mountBlock(ctx)
}

// mountBlock returns the Secret or ConfigMap that the Pod cannot mount because
// it does not exist. The event stays after a later mount worked, so an event
// of the image pull, which follows the mounts, cancels it.
func (t *toolbox) mountBlock(ctx context.Context) podBlock {
	var events struct {
		Items []struct {
			Reason  string `json:"reason"`
			Message string `json:"message"`
		} `json:"items"`
	}
	if err := t.k.getJSON(ctx, &events, "events", "--field-selector", "involvedObject.name="+t.pod); err != nil {
		return podBlock{}
	}

	var block podBlock
	for _, event := range events.Items {
		switch event.Reason {
		case "Pulling", "Pulled", "Created", "Started":
			return podBlock{}
		case "FailedMount":
			if strings.Contains(event.Message, "not found") || strings.Contains(event.Message, "references non-existent") {
				block = podBlock{reason: truncate(cell(event.Message), 240) + " (nullify selfhosted doctor lists every Secret and ConfigMap that the values name)", lasting: true}
			}
		}
	}
	return block
}

func toolboxManifest(release string, template podTemplate, values *chartValues, mode toolboxMode) (map[string]any, error) {
	tokenAuth := values.facts.ReadonlyPostgres.TokenAuth
	if mode == toolboxDatabase && tokenAuth {
		return nil, fmt.Errorf("%w: the PostgreSQL toolbox requires password authentication; use provider database backup and restore with cloud token authentication", ErrInvalidOption)
	}

	schemaWait := namedContainer(template.Spec, "initContainers", "wait-for-schema")
	source := schemaWait
	env := slices.Clone(values.facts.PostgresEnv)
	if user, secret := values.temporalLogin(); mode == toolboxDatabase && user != "" && len(temporalDatabases(values)) > 0 {
		env = append(env, map[string]any{"name": temporalUserEnv, "value": user},
			map[string]any{"name": temporalPasswordEnv, "valueFrom": map[string]any{
				"secretKeyRef": map[string]any{"name": secret, "key": temporalPasswordKey, "optional": true}}})
	}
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
		"name":            toolboxContainer,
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
				metadata["annotations"] = map[string]string{eksSkipContainers: toolboxContainer}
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
	return t.execEnv(ctx, nil, stdin, stdout, command...)
}

// execEnv runs a command in the toolbox with extra environment overrides and
// the given streams.
func (t *toolbox) execEnv(ctx context.Context, env map[string]string, stdin io.Reader, stdout io.Writer, command ...string) error {
	args := []string{"exec"}
	if stdin != nil {
		args = append(args, "-i")
	}
	args = append(append(args, t.pod, "-c", toolboxContainer, "--"), command...)
	return t.k.kubectlStreamEnv(ctx, env, stdin, stdout, args...)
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

// firstQueryScript asks the database $1 for an answer after 3 seconds. A
// NetworkPolicy can apply shortly after the Pod starts, and the answer to a
// connection from before that can get lost. The connection stays open for this
// time, so that a policy of the first seconds hits it and not the dump.
const firstQueryScript = `exec psql -XAtq -v ON_ERROR_STOP=1 --command='SET statement_timeout = 0' --command='SELECT pg_sleep(3)' --dbname="$1"`

// firstQueryAttempts is how often waitDatabase asks.
const firstQueryAttempts = 5

// firstQueryLimit bounds one attempt of waitDatabase. A serverless database can
// need some seconds to start.
var firstQueryLimit = 30 * time.Second

// waitDatabase returns when database answers a query from the toolbox Pod.
func (t *toolbox) waitDatabase(ctx context.Context, values *chartValues, database string) error {
	command := append([]string{"exec", t.pod, "-c", toolboxContainer, "--"}, databaseScript(firstQueryScript, values, database)...)
	for attempt := 1; ; attempt++ {
		limited, cancel := context.WithTimeout(ctx, firstQueryLimit)
		_, err := t.k.kubectlIn(limited, command...)
		if err != nil && limited.Err() != nil && ctx.Err() == nil {
			err = fmt.Errorf("%w: %w: no answer in %s", ErrConnectionLost, ErrTimeout, firstQueryLimit)
		}
		cancel()
		if err == nil || ctx.Err() != nil {
			return err
		}
		if attempt == firstQueryAttempts {
			return fmt.Errorf("database %s does not answer toolbox Pod %s, %d attempts failed, the last with: %w", database, t.pod, firstQueryAttempts, err)
		}

		_, _ = fmt.Fprintf(t.k.stderr, "nullify selfhosted: database %s does not answer toolbox Pod %s yet: %v; trying again (attempt %d of %d)\n", database, t.pod, err, attempt+1, firstQueryAttempts)
		if err := sleep(ctx, dumpRetryDelay); err != nil {
			return err
		}
	}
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
