package operator

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/release"
)

// renderedRelease answers the calls of a release that Argo CD rendered: helm has
// no revision of it, and the chart publishes values.
func renderedRelease(t *testing.T, values map[string]any) []response {
	t.Helper()
	facts := mustJSON(t, map[string]any{"version": "1.2.0", "factsSchema": 3, "values": values,
		"requiredSecretKeys": map[string][]string{"nullify-generated": {"integrations-encryption-key", "job-token-key"}}})
	return renderedReleaseWithFacts(t, facts)
}

func renderedReleaseWithFacts(t *testing.T, facts []byte) []response {
	t.Helper()
	return []response{
		{match: "helm*list*", out: "[]"},
		{match: "helm*", exit: 1, stderr: "Error: release: not found"},
		{match: "kubectl*get configmaps --field-selector metadata.name=nullify-operator *", out: "configmap/nullify-operator\n"},
		{match: "kubectl*get configmap nullify-operator -o json", out: string(mustJSON(t, map[string]any{
			"metadata": map[string]any{"name": "nullify-operator"}, "data": map[string]string{"facts.json": string(facts)}}))},
	}
}

func TestInstalledValues(t *testing.T) {
	unknown := response{match: "helm*get values*", exit: 1, stderr: "Error: release: not found"}
	values := map[string]any{"domain": "a.example"}
	for _, tt := range []struct {
		name      string
		responses []response
		want      map[string]any
		wantErr   error
		wantText  string
	}{
		{name: "helm has the values", responses: []response{{match: "helm*get values*", out: `{"domain":"a.example"}`}}, want: values},
		{name: "the chart publishes the values", responses: renderedRelease(t, values), want: values},
		{name: "a chart that publishes no values", responses: renderedRelease(t, nil), wantErr: release.ErrUnsupportedSchema, wantText: "Update the chart of release nullify"},
		{name: "no release", responses: []response{unknown}, wantErr: ErrCommand, wantText: "release: not found"},
		{name: "facts that cannot be read", responses: []response{unknown, {match: "kubectl*get configmap nullify-operator *", exit: 1, stderr: "forbidden"}}, wantErr: ErrCommand, wantText: "read the facts of release nullify"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, tt.responses)

			_, raw, err := installedValues(t.Context(), testKube())

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, errorText(err), tt.wantText)
			require.Equal(t, tt.want, raw)
		})
	}
}

// valuePaths returns the dotted path of each value that a struct of values reads.
func valuePaths(prefix string, values reflect.Type) []string {
	var paths []string
	for field := range values.Fields() {
		key := field.Tag.Get("json")
		if key == "" {
			continue
		}
		if field.Type.Kind() == reflect.Struct {
			paths = append(paths, valuePaths(prefix+key+".", field.Type)...)
			continue
		}
		paths = append(paths, prefix+key)
	}
	return paths
}

// TestTheChartPublishesTheValuesThatTheCLIReads compares chartValues and the
// values that commands look up by path with the list of the chart.
func TestTheChartPublishesTheValuesThatTheCLIReads(t *testing.T) {
	const credential, removed, inFacts = "it can hold a credential", "the chart has no such value", "published in facts.json publicURL"
	notPublished := map[string]string{
		"exposure.webhooks.annotations":         credential,
		"ingress.annotations":                   credential,
		"observability.otlp.endpoint":           credential,
		"advanced.proxy.httpsProxy":             credential,
		"advanced.publicURL.app":                inFacts,
		"advanced.publicURL.dex":                inFacts,
		"advanced.publicURL.blob":               inFacts,
		"advanced.scm.bitbucket.baseURL":        removed,
		"advanced.scm.bitbucket.existingSecret": removed,
		"advanced.scm.azureDevOps.baseURL":      removed,
	}
	var catalog struct {
		InstalledValues []string `json:"installedValues"`
	}
	require.NoError(t, json.Unmarshal(defaultCatalog, &catalog))
	read := append(valuePaths("", reflect.TypeFor[chartValues]()), "billing.mode", "billing.cloud.installKeySecret", "advanced.vulnDatabase.toolData")

	var missing []string
	for _, path := range read {
		published := slices.ContainsFunc(catalog.InstalledValues, func(listed string) bool {
			return listed == path || strings.HasPrefix(path, listed+".") || strings.HasPrefix(listed, path+".")
		})
		if !published {
			missing = append(missing, path)
		}
	}

	require.ElementsMatch(t, sortedKeys(notPublished), missing)
}

func TestGitHubCreateUsesPublicURLsPublishedByTheChart(t *testing.T) {
	facts := mustJSON(t, map[string]any{
		"version":     "1.2.0",
		"factsSchema": 3,
		"values": map[string]any{
			"ingress":  map[string]any{"mode": "none"},
			"webhooks": "relay",
		},
		"publicURL": map[string]string{
			"ui":   "https://portal.acme.example:8443",
			"api":  "https://portal.acme.example:8443/api",
			"blob": "https://files.acme.example",
			"dex":  "https://login.acme.example:9443",
		},
	})
	fakeTools(t, renderedReleaseWithFacts(t, facts))

	values, err := loadGitHubCommandValues(t.Context(), testKube(), &settings{})
	require.NoError(t, err)
	require.NotNil(t, values)
	require.True(t, values.published)

	cfg, err := resolveGitHubCreateConfig(&githubCreateOptions{name: "Nullify"}, values)
	require.NoError(t, err)
	manifest := buildGitHubAppManifest(cfg, "")
	require.Equal(t, "https://portal.acme.example:8443", manifest.URL)
	require.Equal(t, "https://portal.acme.example:8443/api/core/github/webhook", manifest.HookAttributes.URL)
	require.Equal(t, []string{"https://login.acme.example:9443/dex/callback"}, manifest.CallbackURLs)
}

// errorText returns the text of err, or nothing.
func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// TestCommandsForARenderedRelease runs commands for a release that is installed
// and that helm does not know.
func TestCommandsForARenderedRelease(t *testing.T) {
	const reader = `{"items":[{"kind":"Deployment","metadata":{"name":"nullify-api"},"spec":{"template":{"spec":{"volumes":[{"secret":{"secretName":"nullify-generated"}}]}}}}]}`
	for _, tt := range []struct {
		name    string
		args    []string
		wantErr error
		want    string
	}{
		{name: "secrets list", args: []string{"secrets", "list"}, want: "Deployment/nullify-api"},
		{name: "secrets rotate", args: []string{"secrets", "rotate", "job-token-key"}, want: "Would write a new value to key job-token-key of Secret nullify-generated and restart deployment/nullify-api"},
		{name: "config show", args: []string{"config", "show", "--all"}, want: "domain: a.example"},
		{name: "install", args: []string{"install", "--apply", "--yes", "--chart", "/chart", "-f", "/tmp/values.yaml"}, wantErr: ErrInvalidOption, want: "manages release nullify from Git"},
		{name: "upgrade", args: []string{"upgrade", "--apply", "--yes", "--chart", "/chart"}, wantErr: ErrInvalidOption, want: "manages release nullify from Git"},
		{name: "uninstall", args: []string{"uninstall", "--apply", "--confirm-release", testConfirmation}, wantErr: ErrInvalidOption, want: "manages release nullify from Git"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			fakeTools(t, append(renderedRelease(t, map[string]any{"domain": "a.example"}),
				response{match: "kubectl*get secrets --field-selector*", out: "nullify-generated\tnullify\t2026-12-01T10:00:00Z\t\tjob-token-key \t\n"},
				response{match: "kubectl*get secret nullify-generated *", out: generatedSecret(t, secretLabels("nullify"))},
				response{match: "kubectl*get deployment,statefulset,daemonset,cronjob *", out: reader},
				response{match: "kubectl*get deployments,statefulsets *", out: reader},
			))

			stdout, stderr, err := runSelfhosted(t, Options{}, append(tt.args, "--kube-context", "prod", "--output", "text")...)

			require.ErrorIs(t, err, tt.wantErr)
			text := stdout + stderr + errorText(err)
			require.Contains(t, text, tt.want)
			require.NotContains(t, text, "nullify selfhosted install --apply")
		})
	}
}

func TestChecksWithoutTheManifestOfHelm(t *testing.T) {
	fakeTools(t, renderedRelease(t, nil))
	r := &report{table: true}

	checkAdmissionPolicies(t.Context(), testKube(), r)
	checkInstalledIdentities(t.Context(), testKube(), &chartValues{}, r)
	drainWorkers(t.Context(), testKube(), &chartValues{}, r)

	require.Len(t, r.results, 3)
	for _, result := range r.results {
		require.Equal(t, statusNotChecked, result.status, result.check)
		require.Contains(t, result.detail, "a release that Helm does not manage")
	}
}

func TestSavedValues(t *testing.T) {
	file := filepath.Join(t.TempDir(), "values.yaml")
	require.NoError(t, os.WriteFile(file, []byte("domain: git.example\n"), 0o600))
	setup := `{"data":{"state.json":"` + base64.StdEncoding.EncodeToString([]byte(`{"schema":1}`)) + `","values.yaml":"` + base64.StdEncoding.EncodeToString([]byte("domain: setup.example\n")) + `"}}`
	rendered := renderedRelease(t, map[string]any{"domain": "facts.example"})
	for _, tt := range []struct {
		name      string
		responses []response
		files     []string
		want      string
		wantErr   error
	}{
		{name: "a release of helm", responses: []response{{match: "helm*get values*", out: "domain: a.example\n"}}, want: "domain: a.example\n"},
		{name: "a rendered release with the files of Git", responses: rendered, files: []string{file}, want: "domain: git.example\n"},
		{name: "a rendered release that setup knows", responses: append([]response{{match: "kubectl*get secret nullify-setup*", out: setup}}, rendered...), want: "domain: setup.example\n"},
		{name: "a rendered release without its values", responses: rendered, wantErr: ErrInvalidOption},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, tt.responses)

			raw, err := savedValues(t.Context(), testKube(), tt.files)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, string(raw))
		})
	}
}

// managedSecret is a Secret that External Secrets Operator writes.
func managedSecret(name string) string {
	return `{"metadata":{"name":"` + name + `","labels":{"reconcile.external-secrets.io/managed":"true"}},"data":{}}`
}

func TestUpsertSecretRefusesTheSecretOfAnotherTool(t *testing.T) {
	calls := fakeTools(t, []response{{match: "kubectl*get secret nullify-slack *", out: managedSecret("nullify-slack")}})

	err := upsertSecret(t.Context(), testKube(), "nullify-slack", map[string][]byte{"signing-secret": []byte("v")}, false, true)

	require.ErrorIs(t, err, ErrInvalidOption)
	require.ErrorContains(t, err, "External Secrets Operator manages Secret nullify-slack")
	require.NotContains(t, strings.Join(loggedCalls(t, calls), "\n"), "patch")
}
