package operator

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nullify-platform/cli/selfhosted/redact"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"gopkg.in/yaml.v3"
)

// secretKey matches values keys that hold a credential. passKey matches the
// keys that end in pass, and passWord the words among them that name no
// credential. secretRefKey matches the chart options that only name a Secret,
// which are kept.
var (
	secretKey    = regexp.MustCompile(`(?i)(password|passwd|token|apikey|api-key|privatekey|private-key|credential|secret|bindpw|^hash$)`)
	passKey      = regexp.MustCompile(`(?i)pass$`)
	passWord     = regexp.MustCompile(`(?i)(by|com|encom|sur|tres|over|under)pass$`)
	secretRefKey = regexp.MustCompile(`(?i)(existingSecret|existingSecrets|envSecrets|SecretSecret|passwordSecret|tlsSecret|headersSecret|connectorSecret|tokenSecret|adminSecret|secretName|apiKeySecret|signingKeySecret|generatedSecret|webhookSecret|pagerdutySecret|credentialsSecret|clientCertSecret|masterSecret|registryAuthSecret|azureAppSecret)$`)

	// settingKey matches the keys that have the word of a credential in them and
	// hold a time, a name, a limit or the address of the token service.
	settingKey = regexp.MustCompile(`((?i:TTL|Lifetime)|_NAME|_FILE)$|^(maxTokens|tokenServiceURL)$`)
	// secretARN matches the name of a secret in AWS Secrets Manager.
	secretARN = regexp.MustCompile(`^arn:aws[a-z-]*:secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:[A-Za-z0-9/_+=.@-]+$`)
	// dexVariable matches the reference to a key of identity.dex.connectorSecret.
	dexVariable = regexp.MustCompile(`^\$([A-Z][A-Z0-9_]*|\{[A-Z][A-Z0-9_]*\})$`)
)

// jsonStringPair matches a JSON string member anywhere in a line, such as a
// field of a console log entry. escapedJSONStringPair matches the same member
// in JSON that is a string inside other text, such as body={\"key\":\"value\"}.
// envPassword matches an environment variable whose name ends in PASS,
// PASSWORD or PASSWD, such as PGPASSWORD, which the shared rule finds only
// after a "_" or "-". sqlPassword matches the quoted password literal of a
// SQL role statement that PostgreSQL logs when the statement fails.
// sqlDollarPassword matches the start of a dollar-quoted password literal.
var (
	jsonStringPair        = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"(\s*:\s*)"(?:[^"\\]|\\.)*"`)
	escapedJSONStringPair = regexp.MustCompile(`\\"((?:[^"\\]|\\[^"\\]|\\\\(?:\\.|[^\\]))*)\\"(\s*:\s*)\\"(?:[^"\\]|\\[^"\\]|\\\\(?:\\.|[^\\]))*\\"`)
	envPassword           = regexp.MustCompile(`(\b(?:[A-Za-z0-9]*(?i:pass(?:word|wd))|[A-Z0-9_]*PASS)\b\s*[=:]\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;}]+)`)
	sqlPassword           = regexp.MustCompile(`(?im)(\bPASSWORD\s+)(?:E'(?:[^'\\\n]|\\.|'')*(?:'|$)|'(?:[^'\n]|'')*(?:'|$))`)
	sqlDollarPassword     = regexp.MustCompile(`(?i)\bPASSWORD\s+(\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$)`)
	emailAddress          = regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`)
	piiEnvLine            = regexp.MustCompile(`(?im)^([ \t]*(?:NULLIFY_OIDC_BOOTSTRAP_ADMINS|SMTP_FROM|SMTP_USERNAME|NULLIFY_BLOB_GCS_SIGNER_EMAIL)\s*[:=]\s*).+$`)
	piiInlineKV           = regexp.MustCompile(`(?i)(\b(?:oidc[_-]?subject|username|user[_-]?id|NULLIFY_OIDC_BOOTSTRAP_ADMINS|SMTP_FROM|SMTP_USERNAME|NULLIFY_BLOB_GCS_SIGNER_EMAIL)\b\s*[=:]\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;}]+)`)
)

// inlineSecretValues are the advanced values maps whose entries are
// credentials.
var inlineSecretValues = []string{"secretParams", "secrets"}

const redacted = "REDACTED"

// credentialModes are the ways to sign in that a credentials option of the
// chart names.
var credentialModes = []string{"workloadIdentity", "webIdentity", "podIdentity", "profile", "secret"}

func supportBundle(ctx context.Context, k *kube, output, since string, summaryOnly bool) error {
	return supportBundleWithOptions(ctx, k, output, since, summaryOnly, false)
}

func supportBundleWithOptions(ctx context.Context, k *kube, output, since string, summaryOnly, includeSandboxLogs bool) error {
	if _, err := os.Stat(output); err == nil {
		return fmt.Errorf("%w: %s", ErrOutputExists, output)
	}
	var summary []byte
	if summaryOnly {
		data, err := releaseHealthSummary(ctx, k)
		if err != nil {
			return err
		}
		summary = data
	}

	file, err := os.OpenFile(output, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create %s: %w", output, err)
	}
	gz := gzip.NewWriter(file)
	archive := tar.NewWriter(gz)
	b := &bundle{k: k, archive: archive, includeSandboxLogs: includeSandboxLogs}

	var collectErr error
	if summaryOnly {
		b.add("summary.json", summary)
		collectErr = b.writeErr
	} else {
		b.collect(ctx, since)
		collectErr = b.writeFailures()
	}

	if err := errors.Join(collectErr, archive.Close(), gz.Close(), file.Close()); err != nil {
		_ = os.Remove(output)
		return fmt.Errorf("write support bundle %s: %w. The incomplete file was removed: free space or choose another --file, then run the command again", output, err)
	}
	if err := ctx.Err(); err != nil {
		_ = os.Remove(output)
		return fmt.Errorf("collect support bundle %s: %w. The incomplete file was removed", output, err)
	}
	if summaryOnly {
		_, _ = fmt.Fprintf(k.stdout, "wrote %s (pod health counts only)\n", output)
		return nil
	}
	if !b.read {
		return fmt.Errorf("no read of the cluster worked without an error; %s holds the errors: %w", output, b.firstErr)
	}
	_, _ = fmt.Fprintf(k.stdout, "wrote %s (%d files, %d collection errors listed in errors.txt)\n", output, b.files, len(b.failures))
	return nil
}

type summaryContainerState struct {
	Terminated *struct {
		Reason string `json:"reason"`
	} `json:"terminated"`
}

type summaryContainer struct {
	Name      string                `json:"name"`
	Restarts  uint32                `json:"restartCount"`
	State     summaryContainerState `json:"state"`
	LastState summaryContainerState `json:"lastState"`
}

type podHealthSummary struct {
	Ready    uint64 `json:"readyPods"`
	NotReady uint64 `json:"notReadyPods"`
	Failed   uint64 `json:"failedPods"`
	Restarts uint64 `json:"containerRestarts"`
	OOM      uint64 `json:"oomKilledContainers"`
}

func (s *podHealthSummary) countContainers(containers []summaryContainer) {
	for _, c := range containers {
		s.Restarts += uint64(c.Restarts)
		current, previous := c.State.Terminated, c.LastState.Terminated
		if (current != nil && current.Reason == "OOMKilled") || (previous != nil && previous.Reason == "OOMKilled") {
			s.OOM++
		}
	}
}

func releaseHealthSummary(ctx context.Context, k *kube) ([]byte, error) {
	var list struct {
		Items []struct {
			Metadata struct {
				Labels map[string]string `json:"labels"`
			} `json:"metadata"`
			Status struct {
				Phase      string             `json:"phase"`
				Conditions []podCondition     `json:"conditions"`
				Init       []summaryContainer `json:"initContainerStatuses"`
				Containers []summaryContainer `json:"containerStatuses"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := k.getJSON(ctx, &list, "pods", "--selector", releaseSelector(k.release)); err != nil {
		return nil, fmt.Errorf("read release pod status: %w", err)
	}

	var summary podHealthSummary
	for _, p := range list.Items {
		if p.Metadata.Labels["app.kubernetes.io/instance"] != k.release {
			continue
		}
		summary.countContainers(p.Status.Init)
		summary.countContainers(p.Status.Containers)
		switch p.Status.Phase {
		case "Succeeded":
			continue
		case "Failed":
			summary.Failed++
		default:
			ready := slices.ContainsFunc(p.Status.Conditions, func(c podCondition) bool { return c.Type == "Ready" && c.Status == "True" })
			if ready {
				summary.Ready++
			} else {
				summary.NotReady++
			}
		}
	}
	return json.MarshalIndent(summary, "", "  ")
}

type bundle struct {
	k                  *kube
	archive            *tar.Writer
	includeSandboxLogs bool
	files              int
	failures           []string
	// firstErr is the error of the first failure.
	firstErr error
	// read is true when a read of the cluster worked.
	read     bool
	writeErr error
}

func (b *bundle) collect(ctx context.Context, since string) {
	k := b.k
	b.kubectl(ctx, "cluster/version.json", "version", "--output=json")
	b.kubectl(ctx, "cluster/nodes.txt", "get", "nodes", "--output=wide")
	b.kubectl(ctx, "cluster/nodes-describe.txt", "describe", "nodes")
	b.kubectl(ctx, "cluster/storageclasses.txt", "get", "storageclass,runtimeclass,ingressclass", "--output=wide")
	b.kubectl(ctx, "cluster/kube-system-pods.txt", "get", "pods", "--namespace", "kube-system", "--output=wide")

	b.helm(ctx, "helm/status.txt", "status", k.release)
	b.helm(ctx, "helm/history.txt", "history", k.release)
	if values, err := bundleValues(ctx, k); err != nil {
		b.fail("helm/values.yaml", err)
	} else {
		b.read = true
		b.add("helm/values.yaml", redactBundleValues(values))
	}

	values, _, err := installedValues(ctx, k)
	if ctx.Err() != nil {
		return
	}
	jobsNamespace := k.namespace + "-jobs"
	includeRecipeSandbox := false
	if err == nil {
		jobsNamespace = values.jobsNamespace(k.namespace)
		includeRecipeSandbox = strings.TrimSpace(values.Advanced.Sandbox.Recipe.RuntimeClassName) != ""
	} else {
		_, nsErr := k.kubectl(ctx, "get", "namespace", k.namespace+"-recipe-sandbox", "--output=name")
		includeRecipeSandbox = nsErr == nil
	}
	namespaces := []string{k.namespace}
	if jobsNamespace != "" && !slices.Contains(namespaces, jobsNamespace) {
		namespaces = append(namespaces, jobsNamespace)
	}
	if includeRecipeSandbox {
		recipeNS := k.namespace + "-recipe-sandbox"
		if !slices.Contains(namespaces, recipeNS) {
			namespaces = append(namespaces, recipeNS)
		}
	}
	for _, namespace := range namespaces {
		if ctx.Err() != nil {
			return
		}
		dir := "namespaces/" + namespace + "/"
		b.kubectl(ctx, dir+"resources.txt", "get", "all,ingress,networkpolicy,pvc,configmap,serviceaccount,role,rolebinding,resourcequota,limitrange", "--namespace", namespace, "--output=wide")
		b.kubectl(ctx, dir+"secret-names.txt", "get", "secret", "--namespace", namespace, "--output=name")
		b.kubectl(ctx, dir+"events.txt", "get", "events", "--namespace", namespace, "--sort-by=.lastTimestamp")
		b.kubectl(ctx, dir+"networkpolicies.yaml", "get", "networkpolicy", "--namespace", namespace, "--output=yaml")
		b.kubectlOptional(ctx, dir+"ingresses.yaml", "get", "ingress", "--namespace", namespace, "--output=yaml")
		b.kubectlOptional(ctx, dir+"httproutes.yaml", "get", "httproute", "--namespace", namespace, "--output=yaml")
		b.kubectlOptional(ctx, dir+"gateways.yaml", "get", "gateway", "--namespace", namespace, "--output=yaml")
		b.kubectlOptional(ctx, dir+"poddisruptionbudgets.yaml", "get", "poddisruptionbudget", "--namespace", namespace, "--output=yaml")
		b.kubectlOptional(ctx, dir+"serviceaccounts.yaml", "get", "serviceaccount", "--namespace", namespace, "--output=yaml")
		b.podDetails(ctx, namespace, dir, since)
	}
	b.kubectl(ctx, "namespaces/"+k.namespace+"/config.yaml", "get", "configmap", name(k.release, "config"), "--namespace", k.namespace, "--output=yaml")
	b.kubectlOptional(ctx, "namespaces/"+k.namespace+"/llm-config.yaml", "get", "configmap", name(k.release, "llm"), "--namespace", k.namespace, "--ignore-not-found", "--output=yaml")
	b.kubectlOptional(ctx, "namespaces/"+k.namespace+"/operator-config.yaml", "get", "configmap", name(k.release, "operator"), "--namespace", k.namespace, "--ignore-not-found", "--output=yaml")
	b.kubectlOptional(ctx, "namespaces/"+k.namespace+"/pkgfirewall-config.yaml", "get", "configmap", name(k.release, "pkgfirewall-config"), "--namespace", k.namespace, "--ignore-not-found", "--output=yaml")
	maint := maintenanceName(k.release)
	b.kubectlOptional(ctx, "namespaces/"+k.namespace+"/maintenance-configmap.yaml", "get", "configmap", maint, "--namespace", k.namespace, "--ignore-not-found", "--output=yaml")
	b.kubectlOptional(ctx, "namespaces/"+k.namespace+"/maintenance-lease.yaml", "get", "lease", maint, "--namespace", k.namespace, "--ignore-not-found", "--output=yaml")
	b.kubectlOptional(ctx, "namespaces/"+k.namespace+"/cnpg-clusters.yaml", "get", "clusters.postgresql.cnpg.io", "--namespace", k.namespace, "--output=yaml")
	b.kubectlOptional(ctx, "namespaces/"+k.namespace+"/cnpg-backups.yaml", "get", "backups.postgresql.cnpg.io", "--namespace", k.namespace, "--output=yaml")
	b.kubectlOptional(ctx, "namespaces/"+k.namespace+"/cnpg-scheduledbackups.yaml", "get", "scheduledbackups.postgresql.cnpg.io", "--namespace", k.namespace, "--output=yaml")
	b.kubectlOptional(ctx, "namespaces/"+k.namespace+"/cnpg-objectstores.yaml", "get", "objectstores.barmancloud.cnpg.io", "--namespace", k.namespace, "--output=yaml")
	b.kubectlOptional(ctx, "namespaces/"+k.namespace+"/certificates.yaml", "get", "certificates.cert-manager.io", "--namespace", k.namespace, "--output=yaml")
	b.kubectlOptional(ctx, "namespaces/"+k.namespace+"/certificaterequests.yaml", "get", "certificaterequests.cert-manager.io", "--namespace", k.namespace, "--output=yaml")
	b.kubectlOptional(ctx, "cluster/clusterissuers.yaml", "get", "clusterissuers.cert-manager.io", "--output=yaml")
	b.kubectlOptional(ctx, "cluster/validatingadmissionpolicies.yaml", "get", "validatingadmissionpolicy", "--selector", releaseSelector(k.release), "--output=yaml")
	b.kubectlOptional(ctx, "cluster/validatingadmissionpolicybindings.yaml", "get", "validatingadmissionpolicybinding", "--selector", releaseSelector(k.release), "--output=yaml")
	if ctx.Err() == nil {
		b.alerts(ctx)
	}
}

// podDetails adds the description of every pod that is not ready and the
// recent logs of every pod.
func (b *bundle) podDetails(ctx context.Context, namespace, dir, since string) {
	if ctx.Err() != nil {
		return
	}
	out, err := b.k.kubectl(ctx, "get", "pods", "--namespace", namespace, "--output=json")
	if err != nil {
		b.fail(dir+"pods", err)
		return
	}
	b.read = true
	var pods struct {
		Items []struct {
			Metadata struct {
				Name   string            `json:"name"`
				Labels map[string]string `json:"labels"`
			} `json:"metadata"`
			Status struct {
				Phase      string `json:"phase"`
				Conditions []struct {
					Type   string `json:"type"`
					Status string `json:"status"`
				} `json:"conditions"`
				InitContainers      []summaryContainer `json:"initContainerStatuses"`
				Containers          []summaryContainer `json:"containerStatuses"`
				EphemeralContainers []summaryContainer `json:"ephemeralContainerStatuses"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal(out, &pods); err != nil {
		b.fail(dir+"pods", err)
		return
	}
	for _, pod := range pods.Items {
		if ctx.Err() != nil {
			return
		}
		ready := pod.Status.Phase == "Succeeded"
		for _, condition := range pod.Status.Conditions {
			if condition.Type == "Ready" && condition.Status == "True" {
				ready = true
			}
		}
		if !ready {
			b.kubectl(ctx, dir+"describe/"+pod.Metadata.Name+".txt", "describe", "pod", pod.Metadata.Name, "--namespace", namespace)
		}
		if !b.includeSandboxLogs && pod.Metadata.Labels["nullify.io/job-class"] != "" {
			continue
		}
		containers := slices.Concat(pod.Status.InitContainers, pod.Status.Containers, pod.Status.EphemeralContainers)
		b.podLogs(ctx, namespace, dir+"logs/"+pod.Metadata.Name, since, pod.Metadata.Name, containers)
	}
}

// podLogs adds the logs of a pod, and for each container that ran before the
// log of its previous run, which holds the cause of a crash. kubectl ends the
// read of all containers at the first one without a log, so after a failure it
// reads each container on its own, and keeps what the first read returned when
// none of them has a log. path is the path of the files without
// their suffix. The masking of a JSON line needs the prefix.
func (b *bundle) podLogs(ctx context.Context, namespace, path, since, pod string, containers []summaryContainer) {
	logs, err := b.readLogs(ctx, pod, "--namespace", namespace, "--all-containers", "--prefix", "--since="+since)
	read := err == nil
	for _, c := range containers {
		if err != nil {
			own, ownErr := b.readLogs(ctx, pod, "--namespace", namespace, "--container="+c.Name, "--prefix", "--since="+since)
			b.addRead(path+"."+c.Name+".log", own, ownErr)
			read = read || ownErr == nil
		}
		if c.Restarts > 0 || c.LastState.Terminated != nil {
			b.logs(ctx, path+"."+c.Name+".previous.log", pod, "--namespace", namespace, "--container="+c.Name, "--prefix", "--previous")
		}
	}

	if err == nil || len(containers) == 0 || !read && len(logs) > 0 {
		b.addRead(path+".log", logs, err)
	}
}

// bundleLogBytes bounds the log of each container in a support bundle, so a
// pod that logs much does not fill the memory of the command or the bundle.
const bundleLogBytes = 5 << 20

func (b *bundle) kubectl(ctx context.Context, path string, args ...string) {
	if ctx.Err() != nil {
		return
	}
	out, err := b.k.kubectl(ctx, args...)
	b.addRead(path, out, err)
}

func (b *bundle) kubectlOptional(ctx context.Context, path string, args ...string) {
	if ctx.Err() != nil {
		return
	}
	out, err := b.k.kubectl(ctx, args...)
	if err != nil {
		msg := strings.ToLower(err.Error())
		if strings.Contains(msg, "not found") ||
			strings.Contains(msg, "the server doesn't have a resource type") ||
			strings.Contains(msg, "no matches for kind") {
			return
		}
		b.addRead(path, out, err)
		return
	}
	if len(bytes.TrimSpace(out)) == 0 {
		return
	}
	b.read = true
	b.add(path, redactSupportBundleOutput(out))
}

// logs adds the output of readLogs.
func (b *bundle) logs(ctx context.Context, path string, args ...string) {
	out, err := b.readLogs(ctx, args...)
	b.addRead(path, out, err)
}

// readLogs returns the output of kubectl logs --prefix, with the last
// bundleLogBytes of each container.
func (b *bundle) readLogs(ctx context.Context, args ...string) ([]byte, error) {
	args = append([]string{"logs"}, args...)
	tail := &logTail{limit: bundleLogBytes}
	var stderr bytes.Buffer
	err := stream(ctx, nil, tail, &stderr, label("kubectl", args), "kubectl", b.k.kubectlArgs(args)...)
	if err != nil {
		err = clusterError(fmt.Errorf("%w: %s", err, toolError(stderr.String())))
	}
	return tail.bytes(), err
}

// addRead adds what a read of the cluster returned, also when it failed after a
// part of its output.
func (b *bundle) addRead(path string, out []byte, err error) {
	if err != nil {
		b.fail(path, err)
		if len(out) == 0 {
			return
		}
	} else {
		b.read = true
	}
	b.add(path, redactSupportBundleOutput(out))
}

// logTail keeps the last lines of each container of kubectl logs --prefix, at
// most limit bytes each. It drops whole lines only, because the masking of a
// credential needs the whole line, and it drops a line that is longer than limit.
type logTail struct {
	limit    int
	sections []*logSection
	byPrefix map[string]*logSection
	line     []byte
}

// logSection holds the lines of one container, whose lines all start with prefix.
type logSection struct {
	prefix  string
	lines   [][]byte
	size    int
	dropped bool
}

func (t *logTail) Write(p []byte) (int, error) {
	written := len(p)
	for len(p) > 0 {
		line, rest, ended := bytes.Cut(p, []byte("\n"))
		if len(t.line) <= t.limit {
			t.line = append(t.line, line...)
		}
		if ended {
			t.endLine()
		}
		p = rest
	}
	return written, nil
}

// endLine moves the read line to the section of its container.
func (t *logTail) endLine() {
	prefix := ""
	if name, _, found := bytes.Cut(t.line, []byte("] ")); found && bytes.HasPrefix(name, []byte("[pod/")) {
		prefix = string(name) + "] "
	}
	if t.byPrefix == nil {
		t.byPrefix = map[string]*logSection{}
	}
	s := t.byPrefix[prefix]
	if s == nil {
		s = &logSection{prefix: prefix}
		t.byPrefix[prefix] = s
		t.sections = append(t.sections, s)
	}
	if len(t.line) >= t.limit {
		t.line, s.dropped = nil, true
		return
	}
	s.lines = append(s.lines, append(t.line, '\n'))
	s.size += len(t.line) + 1
	t.line = nil
	for s.size > t.limit {
		s.size -= len(s.lines[0])
		s.lines[0] = nil
		s.lines, s.dropped = s.lines[1:], true
	}
}

// bytes returns the kept lines, and says where it left lines out.
func (t *logTail) bytes() []byte {
	if len(t.line) > 0 {
		t.endLine()
	}
	var out bytes.Buffer
	for _, s := range t.sections {
		if s.dropped {
			_, _ = fmt.Fprintf(&out, "%s... lines left out: the bundle keeps the last %d MiB of the log of each container, and no line longer than that\n", s.prefix, t.limit>>20)
		}
		for _, line := range s.lines {
			out.Write(line)
		}
	}
	return out.Bytes()
}

func (b *bundle) helm(ctx context.Context, path string, args ...string) {
	if ctx.Err() != nil {
		return
	}
	out, err := b.k.helm(ctx, args...)
	b.addRead(path, out, err)
}

func (b *bundle) fail(path string, err error) {
	b.firstErr = cmp.Or(b.firstErr, err)
	b.failures = append(b.failures, path+": "+err.Error())
}

func (b *bundle) add(path string, data []byte) {
	if b.writeErr != nil {
		return
	}
	header := &tar.Header{Name: "nullify-support/" + path, Mode: 0o600, Size: int64(len(data)), ModTime: time.Now()}
	if err := b.archive.WriteHeader(header); err != nil {
		b.writeErr = err
		return
	}
	if _, err := b.archive.Write(data); err != nil {
		b.writeErr = err
		return
	}
	b.files++
}

func (b *bundle) writeFailures() error {
	b.add("errors.txt", redactSupportBundleOutput([]byte(strings.Join(b.failures, "\n")+"\n")))
	return b.writeErr
}

func redactBundleOutput(data []byte) []byte {
	text := string(data)
	first := redactEmbeddedCredentials(redactLogLines(redact.FirstField(text), redact.FirstField))
	second := redactEmbeddedCredentials(redact.Text(redactLogLines(text, redact.Text)))
	return []byte(redact.Both(first, second))
}

// redactSupportBundleOutput masks credentials and customer PII (emails, OIDC
// subjects, usernames, and bootstrap/SMTP identity values) before writing
// output into a support bundle archive.
func redactSupportBundleOutput(data []byte) []byte {
	text := string(redactBundleOutput(data))
	var out strings.Builder
	out.Grow(len(text))
	for line := range strings.SplitAfterSeq(text, "\n") {
		if strings.ContainsAny(line, ":=") {
			line = piiEnvLine.ReplaceAllString(line, "${1}[REDACTED]")
			if strings.ContainsRune(line, '"') {
				line = redactPIIJSONPairs(line, escapedJSONStringPair, `\"`)
				line = redactPIIJSONPairs(line, jsonStringPair, `"`)
			}
			line = piiInlineKV.ReplaceAllString(line, "${1}[REDACTED]")
		}
		if strings.ContainsRune(line, '@') {
			line = emailAddress.ReplaceAllString(line, "[REDACTED]")
		}
		out.WriteString(line)
	}
	return []byte(out.String())
}

func redactPIIJSONPairs(text string, pattern *regexp.Regexp, quote string) string {
	return pattern.ReplaceAllStringFunc(text, func(pair string) string {
		match := pattern.FindStringSubmatch(pair)
		if !isPIIKey(match[1]) {
			return pair
		}
		return quote + match[1] + quote + match[2] + quote + "[REDACTED]" + quote
	})
}

func isPIIKey(key string) bool {
	switch strings.ToLower(strings.NewReplacer("-", "", "_", "").Replace(key)) {
	case "email", "subject", "oidcsubject", "username", "userid",
		"nullifyoidcbootstrapadmins", "smtpfrom", "smtpusername", "nullifyblobgcssigneremail":
		return true
	}
	return false
}

func isPIIValueKey(path, key string) bool {
	if isPIIKey(key) {
		return true
	}
	return strings.EqualFold(key, "from") && strings.Contains(strings.ToLower(path), "smtp")
}

func redactPIIValues(value any, path, key string) any {
	switch typed := value.(type) {
	case map[string]any:
		for name, item := range typed {
			typed[name] = redactPIIValues(item, joinKey(path, name), name)
		}
		return typed
	case []any:
		for i, item := range typed {
			typed[i] = redactPIIValues(item, path, key)
		}
		return typed
	case string:
		if typed != "" && isPIIValueKey(path, key) {
			return redacted
		}
	}
	return value
}

// redactEmbeddedCredentials masks the credentials that redact.Text
// does not find: a JSON member with a credential name inside other text, an
// environment variable such as PGPASSWORD, and a SQL password literal.
func redactEmbeddedCredentials(text string) string {
	text = redactJSONPairs(text, escapedJSONStringPair, `\"`)
	text = redactJSONPairs(text, jsonStringPair, `"`)
	text = envPassword.ReplaceAllString(text, "${1}[REDACTED]")
	text = sqlPassword.ReplaceAllString(text, "${1}'[REDACTED]'")
	return redactDollarQuotedPasswords(text)
}

// redactJSONPairs replaces the value of each member that pattern matches and
// that has a credential name. The pattern captures the key and the separator.
func redactJSONPairs(text string, pattern *regexp.Regexp, quote string) string {
	return pattern.ReplaceAllStringFunc(text, func(pair string) string {
		match := pattern.FindStringSubmatch(pair)
		if !redact.SensitiveKey(match[1]) {
			return pair
		}
		return quote + match[1] + quote + match[2] + quote + "[REDACTED]" + quote
	})
}

// redactDollarQuotedPasswords masks a password literal such as $$x$$ or
// $tag$x$tag$. A literal with no closing tag is masked to the end of the line.
func redactDollarQuotedPasswords(text string) string {
	var output strings.Builder
	for {
		match := sqlDollarPassword.FindStringSubmatchIndex(text)
		if match == nil {
			output.WriteString(text)
			return output.String()
		}
		tag := text[match[2]:match[3]]
		output.WriteString(text[:match[3]] + "[REDACTED]")
		rest := text[match[3]:]

		if end := strings.Index(rest, tag); end >= 0 {
			output.WriteString(tag)
			text = rest[end+len(tag):]
			continue
		}
		if end := strings.IndexByte(rest, '\n'); end >= 0 {
			text = rest[end:]
			continue
		}
		return output.String()
	}
}

// redactLogLines masks each JSON log line of a pod.
func redactLogLines(text string, mask func(string) string) string {
	var output strings.Builder
	for line := range strings.SplitAfterSeq(text, "\n") {
		prefix, entry, found := strings.Cut(line, "] ")
		if found && strings.HasPrefix(prefix, "[pod/") && strings.HasPrefix(entry, "{") {
			payload, newline := strings.CutSuffix(entry, "\n")
			output.WriteString(prefix + "] " + mask(payload))
			if newline {
				output.WriteByte('\n')
			}
			continue
		}
		output.WriteString(line)
	}
	return output.String()
}

// bundleValues returns the values of the release as JSON: those that the operator
// gave to helm, or those that the chart publishes when helm does not know the
// release.
func bundleValues(ctx context.Context, k *kube) ([]byte, error) {
	values, err := k.helm(ctx, "get", "values", k.release, "--output", "json")
	if !helmKnowsNoRelease(err) {
		return values, err
	}
	_, published, err := installedValues(ctx, k)
	if err != nil {
		return nil, err
	}
	values, err = json.Marshal(published)
	if err != nil {
		return nil, fmt.Errorf("encode the values of release %s: %w", k.release, err)
	}
	return values, nil
}

// redactBundleValues masks credentials and customer PII in the values of the
// release for the support bundle, and then applies text-level redaction.
func redactBundleValues(data []byte) []byte {
	var values map[string]any
	if err := json.Unmarshal(data, &values); err != nil {
		return []byte("values could not be decoded and are left out\n")
	}
	masked := maskValues(values)
	redactPIIValues(masked, "", "")
	out, err := yaml.Marshal(masked)
	if err != nil {
		return []byte("values could not be encoded and are left out\n")
	}
	return redactSupportBundleOutput(out)
}

func redactValues(data []byte) []byte {
	var values map[string]any
	if err := json.Unmarshal(data, &values); err != nil {
		return []byte("values could not be decoded and are left out\n")
	}
	out, err := yaml.Marshal(maskValues(values))
	if err != nil {
		return []byte("values could not be encoded and are left out\n")
	}
	return out
}

// maskValues masks the credentials in the values of a release, in place.
func maskValues(values map[string]any) map[string]any {
	advanced, _ := values["advanced"].(map[string]any)
	for _, key := range inlineSecretValues {
		if section, ok := advanced[key].(map[string]any); ok {
			if inline, ok := section["values"].(map[string]any); ok {
				for name := range inline {
					inline[name] = redacted
				}
			}
		}
	}
	redactValue(values, "", "")
	return values
}

// maskSecretObjects masks the data of the Secrets and the credentials in
// container variables of a rendered manifest. It returns the manifest as it is
// when it has neither.
func maskSecretObjects(manifest []byte) ([]byte, bool, error) {
	var out bytes.Buffer
	encoder := yaml.NewEncoder(&out)
	objects, err := decodeManifest[map[string]any](string(manifest))
	if err != nil {
		return nil, false, err
	}
	masked := false
	for _, object := range objects {
		if len(object) == 0 {
			continue
		}
		masked = maskSecretData(object) || masked
		masked = maskVariables(object) || masked
		if err := encoder.Encode(object); err != nil {
			return nil, false, fmt.Errorf("encode the manifest: %w", err)
		}
	}
	if !masked {
		return manifest, false, nil
	}
	return out.Bytes(), true, nil
}

// maskSecretData masks the values of object when it is a Secret, and reports
// whether it had one.
func maskSecretData(object map[string]any) bool {
	if object["kind"] != "Secret" {
		return false
	}
	masked := false
	for _, field := range []string{"data", "stringData"} {
		data, _ := object[field].(map[string]any)
		for key := range data {
			data[key], masked = redacted, true
		}
	}
	return masked
}

// redactValue masks the credentials in value, which is at path in the values.
// key is the last part of path; a list has the key of its parent.
func redactValue(value any, path, key string) any {
	switch typed := value.(type) {
	case map[string]any:
		for name, item := range typed {
			typed[name] = redactValue(item, joinKey(path, name), name)
		}
		return typed
	case []any:
		for i, item := range typed {
			typed[i] = redactValue(item, path, key)
		}
		return typed
	case string:
		if secretARN.MatchString(typed) {
			return typed
		}
		if typed != "" && credentialKey(key) && !plainValue(path, key, typed) {
			return redacted
		}
		return redact.Text(typed)
	case int, float64:
		if credentialKey(key) {
			return redacted
		}
	}
	return value
}

// plainValue reports whether value, whose key looks like the one of a
// credential, only names a Secret, a kind of sign-in or, in a connector of Dex,
// a variable that Dex reads from its Secret.
func plainValue(path, key, value string) bool {
	if path == "observability.otlp.tls.clientSecret" {
		return true
	}
	if strings.HasPrefix(path, "identity.dex.connectors.") {
		return dexVariable.MatchString(value)
	}
	return key == "credentials" && slices.Contains(credentialModes, value)
}

// joinKey returns the path of key below path in the form that config set takes.
func joinKey(path, key string) string {
	return strings.TrimPrefix(path+"."+escapeKey(key), ".")
}

// maskedKeys returns the keys below path whose value has the mask of a
// credential instead of the credential.
func maskedKeys(path string, value any) []string {
	var keys []string
	switch typed := value.(type) {
	case map[string]any:
		for _, name := range sortedKeys(typed) {
			keys = append(keys, maskedKeys(joinKey(path, name), typed[name])...)
		}
	case []any:
		for i, item := range typed {
			keys = append(keys, maskedKeys(fmt.Sprintf("%s[%d]", path, i), item)...)
		}
	case string:
		if typed == redacted || strings.Contains(typed, "["+redacted+"]") || strings.Contains(typed, "%5B"+redacted+"%5D") {
			keys = append(keys, path)
		}
	}
	return keys
}

// refuseMaskedKeys refuses values that still have the mask of config show or
// of a support bundle: the release would get the mask as its credential.
func refuseMaskedKeys(source string, keys []string) error {
	if len(keys) == 0 {
		return nil
	}
	return fmt.Errorf("%w: %s has the mask %s instead of the value of %s. Nothing changed. nullify selfhosted config show --reveal prints the values of the release: "+
		"keep that output private. When the release itself has the mask, give the real value of each of these keys; for a key with an index such as [0], give the whole list in a values file", ErrInvalidOption, source, redacted, strings.Join(keys, ", "))
}

// refuseMaskedInput checks the merged values files, so that a later file can
// replace a mask, and the --set values of a command. A file that cannot be read
// is left to the command, which names the problem.
func refuseMaskedInput(files, sets []string) error {
	if values, err := readValuesFiles(files); err == nil {
		if err := refuseMaskedKeys("the values (-f)", maskedKeys("", values)); err != nil {
			return err
		}
	}
	for _, set := range sets {
		values := setValues(set)
		for _, key := range slices.Sorted(maps.Keys(values)) {
			if err := refuseMaskedKeys("--set", maskedKeys(key, setItems(values[key]))); err != nil {
				return err
			}
		}
	}
	return nil
}

// setItems returns the items of a --set list such as {a,b}, or the value.
func setItems(value string) any {
	if !strings.HasPrefix(value, "{") || !strings.HasSuffix(value, "}") {
		return value
	}
	var items []any
	for item := range strings.SplitSeq(value[1:len(value)-1], ",") {
		items = append(items, item)
	}
	return items
}

// setFlag returns the --set values of a command that has the flag.
func setFlag(cmd *cobra.Command) []string {
	flag := cmd.Flags().Lookup("set")
	if flag == nil {
		return nil
	}
	list, ok := flag.Value.(pflag.SliceValue)
	if !ok {
		return nil
	}
	return list.GetSlice()
}

// copyPipes replaces each values file that is a pipe, such as <(sops -d
// values.yaml), with a private copy: a pipe gives its content only once, and a
// command reads its values more than once. upgrade --apply refuses a pipe, because
// --resume reads the files again. The caller calls the returned function at the
// end of the command, which a signal then only cancels.
func (s *settings) copyPipes(cmd *cobra.Command) (func(), error) {
	given := s.values
	dir := ""
	restore := func() {}
	apply := cmd.Flags().Lookup("apply")
	journaled := s.commandName(cmd) == "selfhosted upgrade" && apply != nil && apply.Value.String() == "true"
	for i, file := range given {
		info, err := os.Stat(file)
		if err != nil || info.Mode().IsRegular() || info.IsDir() {
			continue
		}
		if journaled {
			return restore, fmt.Errorf("%w: -f %s is a pipe, and upgrade --resume must be able to read the values again. Nothing changed. Give a file that only you can read, and delete it after the upgrade", ErrInvalidOption, file)
		}
		data, err := os.ReadFile(file)
		if err != nil {
			return restore, fmt.Errorf("read %s: %w", file, err)
		}
		if dir == "" {
			if dir, err = os.MkdirTemp("", "nullify-values-"); err != nil {
				return restore, fmt.Errorf("make a directory for the values of %s: %w", file, err)
			}
			before := cmd.Context()
			ctx, stop := interruptible(before)
			cmd.SetContext(ctx)
			s.values = slices.Clone(given)
			restore = func() {
				stop()
				cmd.SetContext(before)
				s.values = given
				_ = os.RemoveAll(dir)
			}
		}
		s.values[i] = filepath.Join(dir, fmt.Sprintf("values-%d.yaml", i))
		if err := writePrivate(s.values[i], data); err != nil {
			return restore, err
		}
	}
	return restore, nil
}

// noteMaskInRelease warns that the release itself has the mask as a value,
// which an upgrade with the masked output of config show gave it.
func noteMaskInRelease(k *kube, keys []string) {
	if len(keys) == 0 {
		return
	}
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: release %s itself has the mask %s instead of the value of %s. An earlier revision can have the value: %s lists the revisions, and %s prints the values of one. "+
		"Then give the release all of these real values at once: with nullify selfhosted config set, or, for a key in a list, in a second values file after the one of config show --reveal\n",
		k.release, redacted, strings.Join(keys, ", "), k.helmHint("history "+k.release), k.helmHint("get values "+k.release+" --revision <n>"))
}

// credentialKey reports whether a values key holds a credential. It also
// matches environment variable names such as OPENAI_API_KEY or SIGNING_KEY in
// the env maps of the values.
func credentialKey(key string) bool {
	credential := secretKey.MatchString(key) || passKey.MatchString(key) && !passWord.MatchString(key) || redact.SensitiveKey(key)
	return credential && !secretRefKey.MatchString(key) && !settingKey.MatchString(key)
}
