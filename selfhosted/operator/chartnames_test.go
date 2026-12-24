package operator

import (
	"bytes"
	_ "embed"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// chartNamesFile lists the kind, the name without the release and the
// containers of the objects that the chart renders with each data store mode
// and its optional parts on. A Job has its name without the digest.
//
//go:embed testdata/chart-names.tsv
var chartNamesFile string

// cliNames are the objects of a release that the CLI makes, and the Secrets
// that cert-manager, the install questions or the operator make. The example
// values files of the chart name those of the operator.
var cliNames = []string{
	"configmap/maintenance",
	"secret/generated", "secret/license", "secret/license-candidate", "secret/registry", "secret/setup",
	"secret/postgres-bootstrap", "secret/postgres-readonly", "secret/minio-tls", "secret/postgresql", "secret/postgresql-tls", "secret/minio-users",
	"secret/temporal-tls", "secret/temporal-client-tls", "secret/ai", "secret/oidc", "secret/github", "secret/github-app", "secret/dex-connectors", "secret/gitlab-scm", "secret/temporal-postgres",
	"secret/postgres", "secret/object-store", "secret/tls",
}

var (
	objectArgument = regexp.MustCompile(`^(deployment|statefulset|daemonset|cronjob|job|service|svc|configmap|secret|pod)s?/(.+)$`)
	objectKind     = regexp.MustCompile(`^(deployment|statefulset|daemonset|cronjob|job|service|svc|configmap|secret)s?$`)
	nameSuffix     = regexp.MustCompile(`(-[0-9a-f]+|-[0-9]+|-x)+$`)
)

// chartNames are the known names by kind/name and their containers.
func chartNames() map[string][]string {
	names := map[string][]string{}
	for line := range strings.Lines(chartNamesFile) {
		fields := strings.Split(strings.TrimSpace(line), "\t")
		var containers []string
		if len(fields) > 2 {
			containers = strings.Split(fields[2], ",")
		}
		names[fields[0]+"/"+fields[1]] = containers
	}
	for _, name := range cliNames {
		names[name] = nil
	}
	return names
}

// unknownNames returns what a kubectl call names that neither the chart nor
// the test has: an object of the release, or a container of a Pod. made has the
// containers of the manifests that the test sent to kubectl, and answers is the
// output of the fake tools, which holds the objects that a command found in the
// cluster.
func unknownNames(call string, names, made map[string][]string, answers string) []string {
	args := strings.Fields(call)
	if len(args) == 0 || args[0] != "kubectl" {
		return nil
	}
	if end := slices.Index(args, "--"); end >= 0 {
		args = args[:end]
	}

	known := func(kind, name string) bool {
		kind = strings.Replace(kind, "svc", "service", 1)
		component, ours := strings.CutPrefix(name, "nullify-")
		if !ours || strings.Contains(answers, `"`+name+`"`) || strings.Contains(answers, "/"+name) || strings.Contains(answers, "name: "+name) {
			return true
		}
		_, sent := made[name]
		_, rendered := names[kind+"/"+component]
		base := nameSuffix.ReplaceAllString(component, "")
		_, withDigest := names[kind+"/"+base]
		_, ofCronJob := names["cronjob/"+base]
		return sent || rendered || withDigest || kind == "job" && ofCronJob
	}

	var unknown []string
	var pod, container string
	if verb := slices.IndexFunc(args, func(arg string) bool { return arg == "exec" || arg == "logs" }); verb >= 0 {
		for _, arg := range args[verb+1:] {
			if arg == "-i" {
				continue
			}
			if !strings.HasPrefix(arg, "-") {
				pod = arg
			}
			break
		}
	}
	for i, arg := range args {
		next := ""
		if i+1 < len(args) {
			next = args[i+1]
		}
		if object := objectArgument.FindStringSubmatch(strings.TrimPrefix(arg, "--from=")); object != nil {
			if object[1] != "pod" && !known(object[1], object[2]) {
				unknown = append(unknown, object[1]+"/"+object[2])
			}
			pod = object[2]
		}
		if objectKind.MatchString(arg) && i > 0 && args[i-1] != "create" && next != "" && !strings.HasPrefix(next, "-") && !known(strings.TrimSuffix(arg, "s"), next) {
			unknown = append(unknown, arg+"/"+next)
		}
		if _, component, found := strings.Cut(arg, "app.kubernetes.io/component="); found {
			component, _, _ = strings.Cut(component, ",")
			pod = "nullify-" + component
		}
		if arg == "-c" {
			container = next
		}
	}
	if container == "" || !strings.HasPrefix(pod, "nullify-") {
		return unknown
	}

	containers, found := made[pod]
	switch {
	case found:
	case strings.HasPrefix(pod, "nullify-toolbox"):
		containers = []string{toolboxContainer}
	default:
		containers = chartContainers(names, strings.TrimPrefix(pod, "nullify-"))
	}
	if !slices.Contains(containers, container) && !strings.Contains(answers, `"`+container+`"`) {
		unknown = append(unknown, "container "+container+" of Pod "+pod)
	}
	return unknown
}

// chartContainers returns the containers of the workload of the chart that
// makes the Pod: the longest name that the Pod starts with.
func chartContainers(names map[string][]string, pod string) []string {
	var longest string
	var containers []string
	for object, list := range names {
		_, workload, _ := strings.Cut(object, "/")
		if len(list) > 0 && len(workload) > len(longest) && (pod == workload || strings.HasPrefix(pod, workload+"-")) {
			longest, containers = workload, list
		}
	}
	return containers
}

// appliedContainers returns the containers of the manifests by object name.
func appliedContainers(manifests []byte) map[string][]string {
	type podSpec struct {
		Containers []struct {
			Name string `yaml:"name"`
		} `yaml:"containers"`
	}
	made := map[string][]string{}
	for document := range bytes.SplitSeq(manifests, []byte("\n---\n")) {
		var object struct {
			Metadata struct {
				Name string `yaml:"name"`
			} `yaml:"metadata"`
			Spec struct {
				Pod      podSpec `yaml:",inline"`
				Template struct {
					Spec podSpec `yaml:"spec"`
				} `yaml:"template"`
			} `yaml:"spec"`
		}
		if yaml.Unmarshal(document, &object) != nil || object.Metadata.Name == "" {
			continue
		}
		made[object.Metadata.Name] = []string{}
		for _, container := range append(object.Spec.Pod.Containers, object.Spec.Template.Spec.Containers...) {
			made[object.Metadata.Name] = append(made[object.Metadata.Name], container.Name)
		}
	}
	return made
}

// requireChartNames fails the test when a command of the CLI named an object
// or a container that the chart does not have.
func requireChartNames(t *testing.T, dir string) {
	t.Helper()
	calls, err := os.ReadFile(filepath.Join(dir, "calls.log"))
	if err != nil {
		return
	}
	made := appliedContainers(allInput(t, dir))
	var answers strings.Builder
	files, err := filepath.Glob(filepath.Join(dir, "*.[0-9]*"))
	if err != nil {
		t.Error(err)
	}
	for _, file := range files {
		if base := filepath.Base(file); strings.HasPrefix(base, "out.") || strings.HasPrefix(base, "next.") {
			data, _ := os.ReadFile(file)
			answers.Write(data)
		}
	}

	names := chartNames()
	for call := range strings.Lines(string(calls)) {
		if _, created, found := strings.Cut(call, " create job "); found {
			job, _, _ := strings.Cut(created, " ")
			_, _ = answers.WriteString(`"` + job + `"`)
		}
		if unknown := unknownNames(call, names, made, answers.String()); len(unknown) > 0 {
			t.Errorf("%s\nnames %s, which the chart does not have (testdata/chart-names.tsv)", strings.TrimSpace(call), strings.Join(unknown, ", "))
		}
	}
}

func TestUnknownNames(t *testing.T) {
	const pod = `{"kind":"Pod","metadata":{"name":"nullify-preflight-a1b2c3"},"spec":{"containers":[{"name":"toolbox"}]}}` + "\n---\n"
	for _, tt := range []struct {
		call, answers string
		want          []string
	}{
		{call: "kubectl --context prod --namespace nullify get deployment nullify-api -o json"},
		{call: "kubectl --namespace nullify get deployment nullify-apis -o json", want: []string{"deployment/nullify-apis"}},
		{call: "kubectl --namespace nullify get secret nullify-licence -o json", want: []string{"secret/nullify-licence"}},
		{call: "kubectl --namespace nullify get secret db-passwords -o json"},
		{call: "kubectl --namespace nullify rollout restart statefulset/nullify-minios", want: []string{"statefulset/nullify-minios"}},
		{call: "kubectl --namespace nullify get deployment nullify-old -o json", answers: `{"metadata":{"name":"nullify-old"}}`},
		{call: "kubectl --namespace nullify create job nullify-backup-manual-1 --from=cronjob/nullify-backup"},
		{call: "kubectl --namespace nullify create job nullify-backup-manual-1 --from=cronjob/nullify-backups", want: []string{"cronjob/nullify-backups"}},
		{call: "kubectl --namespace nullify exec nullify-preflight-a1b2c3 -c toolbox -- k8s-preflight -c x"},
		{call: "kubectl --namespace nullify exec nullify-preflight-a1b2c3 -c preflight -- k8s-preflight", want: []string{"container preflight of Pod nullify-preflight-a1b2c3"}},
		{call: "kubectl --namespace nullify exec -i nullify-gitmirror-shard-0 -c gitmirror-shard -- wget"},
		{call: "kubectl --namespace nullify delete job nullify-vulndb-osv-1 --ignore-not-found"},
		{call: "kubectl logs --selector app.kubernetes.io/instance=nullify,app.kubernetes.io/component=migrate --prefix -c vuln-database"},
		{call: "kubectl logs --selector app.kubernetes.io/instance=nullify,app.kubernetes.io/component=migrate --prefix -c app", want: []string{"container app of Pod nullify-migrate"}},
		{call: "kubectl --namespace nullify exec nullify-gitmirror-shard-0 -c gitmirror -- wget", want: []string{"container gitmirror of Pod nullify-gitmirror-shard-0"}},
	} {
		require.Equal(t, tt.want, unknownNames(tt.call, chartNames(), appliedContainers([]byte(pod)), tt.answers), tt.call)
	}
}
