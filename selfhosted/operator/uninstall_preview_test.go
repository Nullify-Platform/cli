package operator

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

// TestUninstallPreviewNamesOnlyTheNamespacesThatAPurgeDeletes checks that the
// preview of uninstall --purge says what the purge script deletes: a Job
// namespace that the release did not create stays, only its Jobs go, and a
// namespace that does not exist is not named.
func TestUninstallPreviewNamesOnlyTheNamespacesThatAPurgeDeletes(t *testing.T) {
	tests := []struct {
		name      string
		jobsOwner string
		want      []string
		notWant   []string
	}{
		{name: "the release created the Job namespace", jobsOwner: "nullify/nullify/nullify",
			want: []string{"namespace scan-jobs"}, notWant: []string{"nullify-recipe-sandbox", "Jobs of release"}},
		{name: "the operator created the Job namespace", jobsOwner: "//",
			want:    []string{"the Jobs of release nullify in namespace scan-jobs (the release did not create the namespace, so the namespace and its other objects stay)"},
			notWant: []string{"namespace scan-jobs\n", "nullify-recipe-sandbox"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "helm*list*", out: `[{"name":"nullify"}]`},
				{match: "helm*get values*", out: `{"advanced":{"jobs":{"namespace":"scan-jobs"}}}`},
				{match: "kubectl*get namespace scan-jobs*", out: tt.jobsOwner},
				{match: "kubectl*get namespace nullify-recipe-sandbox*", out: ""},
				{match: "kubectl*get priorityclasses*", out: `{"items":[]}`},
			})
			k := testKube()
			cmd := &cobra.Command{}
			cmd.SetContext(t.Context())
			cmd.SetOut(k.stdout)

			require.NoError(t, previewUninstall(cmd, k, true, false, false))

			out := k.stdout.(interface{ String() string }).String()
			for _, want := range append(tt.want, "the pipeline worker Deployments of every build") {
				require.Contains(t, out, want)
			}
			for _, notWant := range tt.notWant {
				require.NotContains(t, out, notWant)
			}
		})
	}
}

// TestUninstallPreviewSaysThatRunningTaskJobsEnd checks that the preview of an
// uninstall that keeps the data names the namespaces whose running task Jobs
// it deletes, and does not also list these Jobs as kept.
func TestUninstallPreviewSaysThatRunningTaskJobsEnd(t *testing.T) {
	const (
		created = "nullify/nullify/nullify"
		shared  = "//"
		ends    = "the task Jobs that release nullify still runs in namespace "
		stays   = ", with its finished Jobs and the objects that are not of release nullify"
	)
	for _, tt := range []struct {
		name        string
		jobs        string
		sandbox     string
		args        []string
		wantDeletes []string
		wantKeeps   []string
	}{
		{name: "the operator created both namespaces", jobs: shared, sandbox: shared,
			wantDeletes: []string{ends + "scan-jobs and namespace nullify-recipe-sandbox: running scans end"},
			wantKeeps:   []string{"namespace scan-jobs" + stays, "namespace nullify-recipe-sandbox" + stays}},
		{name: "the release created both namespaces", jobs: created, sandbox: created,
			wantDeletes: []string{ends + "scan-jobs and namespace nullify-recipe-sandbox: running scans end"},
			wantKeeps:   []string{"namespace scan-jobs" + stays, "namespace nullify-recipe-sandbox" + stays}},
		{name: "with --keep-data and no recipe sandbox namespace", jobs: shared, args: []string{"--keep-data"},
			wantDeletes: []string{ends + "scan-jobs: running scans end"},
			wantKeeps:   []string{"namespace scan-jobs" + stays}},
		{name: "no namespace for task Jobs"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			fakeTools(t, []response{
				{match: "helm*list*", out: `[{"name":"nullify"}]`},
				{match: "helm*get values*", out: `{"advanced":{"jobs":{"namespace":"scan-jobs"}}}`},
				{match: "kubectl*get namespace scan-jobs*", out: tt.jobs},
				{match: "kubectl*get namespace nullify-recipe-sandbox*", out: tt.sandbox},
				{match: "kubectl*get priorityclasses*", out: `{"items":[]}`},
			})
			args := append([]string{"uninstall", "--kube-context", "c"}, tt.args...)

			text, _, err := runSelfhosted(t, Options{}, args...)
			require.NoError(t, err)
			out, _, err := runSelfhosted(t, Options{}, append(args, "--output", "json")...)
			require.NoError(t, err)
			var plan UninstallPlan
			dataOf(t, decodeEnvelope(t, out), &plan)

			aboutJobs := func(items []string) []string {
				var found []string
				for _, item := range items {
					if strings.Contains(item, "Jobs") {
						found = append(found, item)
					}
				}
				return found
			}
			require.Equal(t, tt.wantDeletes, aboutJobs(plan.Deletes))
			require.Equal(t, tt.wantKeeps, aboutJobs(plan.Keeps))
			deletes, keeps, found := strings.Cut(text, "and keep:")
			require.True(t, found)
			require.Equal(t, tt.wantDeletes, aboutJobs(listItems(deletes)))
			require.Equal(t, tt.wantKeeps, aboutJobs(listItems(keeps)))
		})
	}
}

// TestUninstallPreviewKeepsTheRunningScansWarningWhenALaterReadFails checks
// that the preview names the configured Job namespace from the values that it
// already read, and does not fall back to the default namespace.
func TestUninstallPreviewKeepsTheRunningScansWarningWhenALaterReadFails(t *testing.T) {
	const ends = "the task Jobs that release nullify still runs in namespace scan-jobs: running scans end"
	for _, output := range []string{"text", "json"} {
		t.Run(output, func(t *testing.T) {
			testHome(t)
			fakeTools(t, []response{
				{match: "helm*list*", out: `[{"name":"nullify"}]`},
				{match: "helm*get values*", out: `{"advanced":{"jobs":{"namespace":"scan-jobs"}}}`, next: `{"advanced":`},
				{match: "kubectl*get namespace scan-jobs*", out: "//"},
				{match: "kubectl*get namespace nullify-*", out: ""},
				{match: "kubectl*get priorityclasses*", out: `{"items":[]}`},
			})

			out, _, err := runSelfhosted(t, Options{}, "uninstall", "--kube-context", "c", "--output", output)
			require.NoError(t, err)
			require.Contains(t, out, ends)
		})
	}
}

// listItems returns the list items of a text preview.
func listItems(text string) []string {
	var items []string
	for line := range strings.Lines(text) {
		if item, ok := strings.CutPrefix(strings.TrimSpace(line), "- "); ok {
			items = append(items, item)
		}
	}
	return items
}

func TestForeignObjectsOfTheReleaseNamespace(t *testing.T) {
	object := func(kind, name, uid string, labels, annotations map[string]string, owners ...string) namespaceObject {
		o := namespaceObject{Kind: kind}
		o.Metadata.Name, o.Metadata.UID, o.Metadata.Labels, o.Metadata.Annotations = name, uid, labels, annotations
		for _, owner := range owners {
			o.Metadata.OwnerReferences = append(o.Metadata.OwnerReferences, ownerReference{UID: owner})
		}
		return o
	}
	release := map[string]string{"app.kubernetes.io/instance": "nullify"}
	serviceAccountToken := object("Secret", "default-token-x7k2p", "5", nil, map[string]string{"kubernetes.io/service-account.name": "default"})
	serviceAccountToken.Type = "kubernetes.io/service-account-token"
	tests := []struct {
		name    string
		objects []namespaceObject
		want    []string
	}{
		{name: "objects of the release", objects: []namespaceObject{
			object("StatefulSet", "nullify-postgresql", "1", release, nil),
			object("PersistentVolumeClaim", "data-nullify-postgresql-0", "2", release, nil),
			object("Secret", "nullify-setup", "3", map[string]string{"app.kubernetes.io/managed-by": cliManager}, nil),
			object("Secret", "sh.helm.release.v1.nullify.v3", "4", map[string]string{"owner": "helm", "name": "nullify"}, nil),
			object("ConfigMap", "kube-root-ca.crt", "5", nil, nil),
			object("Secret", "nullify-postgres", "6", nil, nil),
			object("Job", "nullify-backup-1", "7", nil, nil, "8"),
			object("CronJob", "nullify-backup", "8", release, nil),
			object("Certificate", "nullify-temporal-ca", "9", release, nil),
			object("Secret", "nullify-temporal-ca", "10", nil, map[string]string{"cert-manager.io/certificate-name": "nullify-temporal-ca"}),
		}},
		{name: "objects that the platform and the running release make", objects: []namespaceObject{
			object("ConfigMap", "openshift-service-ca.crt", "1", nil, nil),
			object("ConfigMap", "cnpg-default-monitoring", "2", nil, nil),
			object("Secret", "nullify-api-dockercfg-5qx9z", "3", nil, map[string]string{"kubernetes.io/service-account.name": "nullify-api"}),
			object("Secret", "nullify-github", "4", nil, nil),
			serviceAccountToken,
			object("Secret", "nullify-github-github-123456", "6", nil, nil),
			object("ServiceAccount", "nullify-api", "7", release, nil),
			object("ServiceAccount", "default", "8", nil, nil),
			object("ServiceAccount", "builder", "9", nil, nil),
			object("Secret", "builder-dockercfg-x2k9p", "10", nil, map[string]string{"kubernetes.io/service-account.name": "builder"}),
		}},
		{name: "objects of another application", objects: []namespaceObject{
			object("PersistentVolumeClaim", "data-billing-0", "1", map[string]string{"app.kubernetes.io/instance": "billing"}, nil),
			object("Secret", "billing-db", "2", nil, nil),
			object("Deployment", "billing", "3", nil, nil),
			object("Job", "billing-migrate", "4", nil, nil, "3"),
			object("Secret", "sh.helm.release.v1.billing.v1", "5", map[string]string{"owner": "helm", "name": "billing"}, nil),
			object("Secret", "billing-tls", "6", nil, map[string]string{"cert-manager.io/certificate-name": "billing-tls"}),
			object("Secret", "billing-github", "7", nil, nil),
			object("ServiceAccount", "billing", "8", nil, nil),
			object("Secret", "billing-token-q8x2z", "9", nil, map[string]string{"kubernetes.io/service-account.name": "billing"}),
			object("Secret", "nullify-github-backup", "10", nil, nil),
		}, want: []string{"PersistentVolumeClaim data-billing-0", "Secret billing-db", "Deployment billing", "Job billing-migrate", "Secret sh.helm.release.v1.billing.v1", "Secret billing-tls", "Secret billing-github",
			"ServiceAccount billing", "Secret billing-token-q8x2z", "Secret nullify-github-backup"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, foreignObjects(tt.objects, "nullify", []string{"nullify-postgres"}, "nullify-github"))
		})
	}
}

// TestUninstallStopsWhenTheWorkloadsDoNotStop keeps the release when its
// workloads do not stop, and says how to start the stopped ones again.
func TestUninstallStopsWhenTheWorkloadsDoNotStop(t *testing.T) {
	const nodes = `{"items":[{"metadata":{"name":"lost-1"},"status":{"conditions":[{"type":"Ready","status":"Unknown"}]}}]}`
	tests := []struct {
		name string
		pods string
		want string
	}{
		{name: "a Pod that keeps running", pods: `{"items":[{"metadata":{"name":"nullify-api-0"},"spec":{"nodeName":"lost-1"}}]}`,
			want: "still run: nullify-api-0"},
		{name: "a Pod in Terminating on a lost node", pods: `{"items":[{"metadata":{"name":"nullify-api-0","deletionTimestamp":"2026-12-21T01:00:00Z"},"spec":{"nodeName":"lost-1"}}]}`,
			want: "delete pod nullify-api-0 --grace-period=0 --force"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			calls := fakeTools(t, []response{
				{match: "helm*list*", out: `[{"name":"nullify"}]`},
				{match: "helm*get values*", out: `{}`},
				{match: "kubectl*get cronjobs*", out: `{"items":[]}`},
				{match: "kubectl*get deployments*", out: `{"items":[{"metadata":{"name":"nullify-api"},"spec":{"replicas":0}}]}`},
				{match: "kubectl*get pods*", out: tt.pods},
				{match: "kubectl*get nodes*", out: nodes},
			})

			_, _, err := runSelfhosted(t, Options{}, "uninstall", "--kube-context", "c", "--confirm-release", testConfirmation, "--timeout", "1s", "--apply")

			require.ErrorIs(t, err, ErrTimeout)
			require.ErrorContains(t, err, tt.want)
			require.ErrorContains(t, err, "To keep the release, start its workloads with nullify selfhosted --kube-context c maintenance off --apply")
			require.NotContains(t, strings.Join(loggedCalls(t, calls), "\n"), " uninstall nullify")
		})
	}
}

// TestUninstallThatStopsEarlyKeepsTheFailedUpgrade uninstalls a release with
// an unfinished upgrade. Before helm uninstall, the release and the way to
// finish or revert its upgrade must stay.
func TestUninstallThatStopsEarlyKeepsTheFailedUpgrade(t *testing.T) {
	chart := chartArchive(t, map[string]string{"export-secrets.sh": exportScript})
	fixture, _ := backupFixture(t)
	for _, tt := range []struct {
		name           string
		broken         string
		wantErr        error
		wantUnfinished bool
		wantNext       string
	}{
		{name: "the workloads do not stop", broken: "get deployments", wantErr: ErrCommand, wantUnfinished: true, wantNext: "nullify selfhosted upgrade --resume --apply"},
		{name: "the task Jobs do not stop", broken: "nullify-recipe-sandbox get jobs", wantErr: ErrCommand, wantUnfinished: true, wantNext: "nullify selfhosted upgrade --resume --apply"},
		{name: "the release is removed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := newUpgradeCluster(t, chart, filepath.Join(fixture, "cert.pem"), noPodsAndJobs...)
			_, err := c.upgrade(t, helmWorks, stepUpgrade, false)
			require.ErrorIs(t, err, ErrInterrupted)
			c.set(t, "broken", tt.broken)

			err = uninstall(t.Context(), testKube(), strings.NewReader(""), uninstallOptions{yes: true, confirmRelease: testConfirmation, timeout: "5s"})

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, fmt.Sprint(err), tt.wantNext)
			require.Equal(t, tt.wantUnfinished, c.journal(t).unfinished())
			require.Empty(t, strings.TrimSpace(string(mustRead(t, filepath.Join(c.dir, "lease")))))
		})
	}
}

// TestUninstallRenewsItsLock runs an uninstall whose helm uninstall takes many
// times the interval of the renewals.
func TestUninstallRenewsItsLock(t *testing.T) {
	setForTest(t, &leaseHeartbeat, 50*time.Millisecond)
	c := newUpgradeCluster(t, "", "", noPodsAndJobs...)
	require.NoError(t, os.WriteFile(filepath.Join(c.dir, "helm"), []byte("#!/bin/bash\n[[ \"$*\" != *'uninstall nullify'* ]] || sleep 2\n"+clusterTool), 0o700))

	require.NoError(t, uninstall(t.Context(), testKube(), strings.NewReader(""), uninstallOptions{yes: true, confirmRelease: testConfirmation, timeout: "5s"}))

	events := c.events(t)
	require.Greater(t, slices.Index(events, "unlock"), slices.Index(events, "lock")+2, "%v", events)
	require.Equal(t, "lock", events[slices.Index(events, "unlock")-1])
}

// noPodsAndJobs are the answers of an installed release whose workloads stopped.
var noPodsAndJobs = []response{
	{match: "helm*list*", out: installed},
	{match: "kubectl*get pods*", out: `{"items":[]}`},
	{match: "kubectl*get jobs*", out: `{"items":[]}`},
}

// TestKeptDataNamesEveryStoreThatAPurgeLeaves lists what the operator must delete
// after a purge.
func TestKeptDataNamesEveryStoreThatAPurgeLeaves(t *testing.T) {
	const facts = `{"data":{"facts.json":"{\"factsSchema\":3,\"databases\":[\"nullify\",\"vuln_database\"],\"postgresHost\":\"db.test\",\"blob\":{\"endpoint\":\"https://s3.test\",\"buckets\":{\"A\":\"files\",\"B\":\"files\",\"C\":\"sboms\"}}}"}}`
	const app = "the app or OAuth client of Nullify in GitLab, which still has access to your code"
	databases := "the databases nullify, vuln_database on db.test, with the findings, settings and stored credentials"
	buckets := "the buckets files, sboms on https://s3.test, with source code, reports and SBOMs"
	for _, tt := range []struct {
		name            string
		values          string
		secrets         string
		gone            bool
		deleteNamespace bool
		// folder is a folder of the home of the CLI.
		folder string
		want   []string
	}{
		{name: "bundled stores", values: `{"postgresql":{"mode":"internal"},"objectStore":{"mode":"internal"},"advanced":{"tenant":{"provider":"GitLab"},"backup":{"enabled":true,"bucket":"nullify-backups"}}}`, want: []string{app}},
		{name: "external stores", values: `{"postgresql":{"mode":"external"},"objectStore":{"mode":"external"},"advanced":{"tenant":{"provider":"GitLab"},"backup":{"enabled":true,"bucket":"backups","target":{"endpoint":"https://other.test"}}}}`,
			want: []string{databases, buckets, "the bucket backups on https://other.test, with the scheduled backups of the databases", app}},
		{name: "a CloudNativePG archive", values: `{"postgresql":{"mode":"cloudnativepg","cloudnativepg":{"backup":{"destinationPath":"s3://wal/nullify"}}},"objectStore":{"mode":"internal"},"advanced":{"tenant":{"provider":"GitLab"}}}`,
			want: []string{"the PostgreSQL archive s3://wal/nullify, from which the databases can be made again", app}},
		{name: "Secrets without the label of the release", values: `{"postgresql":{"mode":"external","external":{"existingSecret":"db"}},"objectStore":{"mode":"external"},"advanced":{"tenant":{"provider":"GitLab"}}}`,
			secrets: "db\nnullify-generated nullify\nnullify-generated-before-restore\nbilling\n",
			want: []string{databases, buckets, "the Secrets db, which you made: kubectl --context prod --namespace nullify delete secret db",
				"the Secrets nullify-generated-before-restore, in which a restore saved old keys and passwords: kubectl --context prod --namespace nullify delete secret nullify-generated-before-restore", app}},
		{name: "the namespace goes with its Secrets", values: `{"objectStore":{"mode":"internal"},"advanced":{"tenant":{"provider":"GitLab"}}}`, secrets: "nullify-generated-before-restore\n", deleteNamespace: true, want: []string{app}},
		{name: "a folder of this machine", values: `{"objectStore":{"mode":"internal"},"advanced":{"tenant":{"provider":"GitLab"}}}`, folder: "installs/nullify.nullify.3f2a9c1b",
			want: []string{"the folder FOLDER of this machine, with the backup key and the backups of upgrades, whose database dumps are not encrypted", app}},
		{name: "a release that is gone", values: `{}`, gone: true,
			want: []string{"the external databases, buckets and backups that the release used (the release is not installed, so the CLI cannot name them)", "the app or OAuth client of Nullify in your source control, which still has access to your code"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			home := filepath.Join(testHome(t), ".nullify", "selfhosted")
			require.NoError(t, os.MkdirAll(filepath.Join(home, tt.folder), 0o700))
			calls := fakeTools(t, []response{{match: factsCall, out: facts}, {match: "kubectl*get secrets*", out: tt.secrets}})
			var raw map[string]any
			require.NoError(t, json.Unmarshal([]byte(tt.values), &raw))
			values, err := decodeValues(raw)
			require.NoError(t, err)

			got := keptData(t.Context(), testKube(), values, !tt.gone, tt.deleteNamespace)

			require.Equal(t, strings.ReplaceAll(strings.Join(tt.want, "\n"), "FOLDER", filepath.Join(home, tt.folder)), strings.Join(got, "\n"))
			requireNoWrites(t, calls)
		})
	}
}
