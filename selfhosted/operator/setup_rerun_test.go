package operator

import (
	"bytes"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/profile"
	"github.com/nullify-platform/cli/selfhosted/registrycred"
)

// testSetupRun returns a run of setup on the cluster of fakeTools, and its
// error stream.
func testSetupRun(t *testing.T) (*setupRun, *bytes.Buffer) {
	t.Helper()
	testHome(t)
	stderr := &bytes.Buffer{}
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(stderr)
	return &setupRun{cmd: cmd, s: &settings{}, k: testKube(), a: &answers{}, values: &chartValues{}, state: &setupState{},
		cluster: detectedCluster{ClusterID: testClusterUID}, lic: &installLicenseFile{secret: "nullify-license"}}, stderr
}

func TestSetupRunsTheStepsOfAChangeAgain(t *testing.T) {
	password := secretUpdate{write: secretWrite{name: postgresSecretName, data: map[string][]byte{"owner-password": []byte("new")}}}
	for _, tt := range []struct {
		name    string
		mode    string
		chart   string
		updates []secretUpdate
		want    []string
	}{
		{name: "the same input", mode: "off", chart: "1.0.0", want: []string{setupStepInstall, setupStepLicense, setupStepNamespace, setupStepPreflight, setupStepPullSecret, setupStepSecrets, setupStepSecretsInit, setupStepState}},
		{name: "another observability mode", mode: "bundled", chart: "1.0.0", want: []string{setupStepLicense, setupStepPullSecret, setupStepSecrets}},
		{name: "another chart", mode: "off", chart: "1.1.0", want: []string{setupStepLicense, setupStepPullSecret, setupStepSecrets}},
		{name: "a new password", mode: "off", chart: "1.0.0", updates: []secretUpdate{password},
			want: []string{setupStepLicense, setupStepNamespace, setupStepPullSecret, setupStepSecretsInit, setupStepState}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r, _ := testSetupRun(t)
			for _, step := range setupSteps {
				r.state.record(step, stepDone, "")
			}
			delete(r.state.Steps, setupStepVerify)
			r.state.ChartVersion, r.state.values = "1.0.0", []byte("observability: {mode: \"off\"}\n")
			r.merged = map[string]any{"observability": map[string]any{"mode": tt.mode}}
			r.values.chartVersion, r.secretUpdates = tt.chart, tt.updates

			require.NoError(t, r.redoChanged())

			require.Equal(t, tt.want, sortedKeys(r.state.Steps))
		})
	}
}

func TestSetupUpdatesTheSecretsOfAnEarlierRun(t *testing.T) {
	stored := func(labels map[string]string) string {
		return string(mustJSON(t, map[string]any{"metadata": map[string]any{"labels": labels},
			"data": map[string]string{"owner-password": base64.StdEncoding.EncodeToString([]byte("old")), "app-password": "eA=="}}))
	}
	for _, tt := range []struct {
		name        string
		secret      string
		password    string
		wantErr     error
		wantKeys    []string
		wantPatches int
	}{
		{name: "a corrected password", secret: stored(secretLabels("nullify")), password: "new", wantKeys: []string{"owner-password"}, wantPatches: 1},
		{name: "the same password", secret: stored(secretLabels("nullify")), password: "old"},
		{name: "no password in this run", secret: stored(secretLabels("nullify"))},
		{name: "no Secret yet", password: "new"},
		{name: "a Secret that setup did not make", secret: stored(nil), password: "new", wantErr: ErrInvalidOption},
		{name: "the same password in such a Secret", secret: stored(nil), password: "old"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r, _ := testSetupRun(t)
			calls := fakeTools(t, []response{{match: "kubectl*get secret " + postgresSecretName + " *", out: tt.secret}})
			r.a = &answers{identityMode: "oidc", postgresMode: "external", postgresProvider: "generic", postgresProvision: "true"}
			*r.a.secretInput("postgres-owner-password") = tt.password

			require.ErrorIs(t, r.updateSecrets(t.Context()), tt.wantErr)
			require.NoError(t, r.writeSecrets(t.Context()))

			var keys []string
			for _, update := range r.secretUpdates {
				keys = append(keys, sortedKeys(update.write.data)...)
			}
			require.Equal(t, tt.wantKeys, keys)
			require.Equal(t, tt.wantPatches, strings.Count(strings.Join(loggedCalls(t, calls), "\n"), " patch secret "+postgresSecretName))
		})
	}
}

func TestSetupMakesTheRegistryLoginAgain(t *testing.T) {
	r, _ := testSetupRun(t)
	fakeTools(t, nil)
	f := newReleaseFixture(t)
	f.dockerConfig = "null"
	lic, err := readInstallLicense(writeLicenseFile(t, LicenseClaims{ID: "lic-1", Region: "eu"}))
	require.NoError(t, err)
	lic.secret = "nullify-license"
	r.lic = lic
	r.s = &settings{opts: f.options(), installLicense: lic, g: globalOptions{distURL: f.server.URL}}
	r.values.Advanced.Images.PullCredentials.Enabled = true
	for _, step := range []string{setupStepState, setupStepNamespace, setupStepSecrets, setupStepLicense, setupStepPullSecret, setupStepSecretsInit} {
		r.state.record(step, stepDone, "")
	}
	r.state.record(setupStepPreflight, stepFailed, "ImagePullBackOff")

	err = r.steps(t.Context())

	require.ErrorIs(t, err, registrycred.ErrTokenService)
	require.ErrorContains(t, err, "step "+setupStepPullSecret)
	require.NotZero(t, f.requests["token"])
}

func TestSetupKeepsTheAnswersOfAPreview(t *testing.T) {
	r, stderr := testSetupRun(t)
	r.a = &answers{platform: "gke", domain: "nullify.example.com", objectStoreCIDRs: []string{"10.1.0.0/16"}}
	for _, secret := range secretFlags {
		*r.a.secretInput(secret.flag) = "typed-" + secret.flag
	}

	r.keepAnswers()

	require.Empty(t, stderr.String())
	path, err := r.answersFile()
	require.NoError(t, err)
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	require.NotContains(t, string(mustRead(t, path)), "typed-")

	saved, err := r.readAnswers()
	require.NoError(t, err)
	next := &answers{domain: "flag.example.com"}
	saved.state().restoreAnswers(next)
	require.Equal(t, "gke", next.platform)
	require.Equal(t, "flag.example.com", next.domain, "a flag of this run wins over the saved answer")
	require.Equal(t, []string{"10.1.0.0/16"}, next.objectStoreCIDRs)

	r.removeAnswers()
	saved, err = r.readAnswers()
	require.NoError(t, err)
	require.Nil(t, saved)
}

func TestSetupOffersToApplyAfterAPreview(t *testing.T) {
	yes, _ := testPrompter("yes\n")
	enter, _ := testPrompter("\n")
	scripted, _ := testPrompter("yes\n")
	machine, _ := testPrompter("yes\n")
	for _, tt := range []struct {
		name     string
		prompter *prompter
		global   globalOptions
		want     bool
	}{
		{name: "yes", prompter: yes, want: true},
		{name: "the default", prompter: enter},
		{name: "no terminal"},
		{name: "--yes", prompter: scripted, global: globalOptions{yes: true}},
		{name: "JSON output", prompter: machine, global: globalOptions{output: OutputJSON}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r, _ := testSetupRun(t)
			r.p, r.s.g = tt.prompter, tt.global

			apply, err := r.offerApply()

			require.NoError(t, err)
			require.Equal(t, tt.want, apply)
		})
	}
}

func TestReadBackupRecipient(t *testing.T) {
	dir := t.TempDir()
	cert, keyPath, err := newBackupRecipient(dir, "acme", time.Now())
	require.NoError(t, err)
	key := string(mustRead(t, keyPath))
	broken := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")}))
	for _, tt := range []struct {
		name    string
		path    string
		want    []byte
		wantErr error
	}{
		{name: "no flag"},
		{name: "a certificate", path: writeFile(t, dir, "cert.pem", string(cert)), want: cert},
		{name: "the private key stays out", path: writeFile(t, dir, "both.pem", key+string(cert)), want: cert},
		{name: "only a private key", path: writeFile(t, dir, "key.pem", key), wantErr: ErrInvalidOption},
		{name: "a broken certificate", path: writeFile(t, dir, "broken.pem", broken), wantErr: ErrInvalidOption},
		{name: "no file", path: filepath.Join(dir, "missing.pem"), wantErr: ErrInvalidOption},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := readBackupRecipient(tt.path)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestSetupKeepsTheBackupRecipient(t *testing.T) {
	host, err := os.Hostname()
	require.NoError(t, err)
	given, _, err := newBackupRecipient(t.TempDir(), "acme", time.Now())
	require.NoError(t, err)
	for _, tt := range []struct {
		name      string
		recipient []byte
		wantHost  string
		wantFiles int
		wantNote  string
	}{
		{name: "setup makes the key pair", wantHost: host, wantFiles: 2, wantNote: "the only private backup key of release nullify"},
		{name: "the certificate of the customer", recipient: given},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r, stderr := testSetupRun(t)
			r.recipient = tt.recipient
			dir, err := installDir(r.k, r.cluster.ClusterID)
			require.NoError(t, err)

			require.NoError(t, r.saveRecipient())

			files, err := filepath.Glob(filepath.Join(dir, "*"))
			require.NoError(t, err)
			require.Len(t, files, tt.wantFiles)
			require.Equal(t, tt.wantHost, r.state.BackupKeyHost)
			require.Contains(t, stderr.String(), tt.wantNote)
			require.NotEmpty(t, r.state.recipient)
			require.Contains(t, string(r.state.recipient), string(tt.recipient))
		})
	}
}

func TestSetupNamesTheMachineOfTheBackupKey(t *testing.T) {
	r, _ := testSetupRun(t)
	fakeTools(t, nil)
	r.state.BackupKeyPath, r.state.BackupKeyHost = "/home/a/backup-key.pem", "laptop-1"

	require.Contains(t, strings.Join(r.nextSteps(), "\n"), "Copy the backup key /home/a/backup-key.pem on laptop-1 to safe storage")
}

func TestSetupRefusesAnotherBackupRecipient(t *testing.T) {
	for _, tt := range []struct {
		name          string
		given, stored string
		wantErr       error
	}{
		{name: "no flag", stored: "a"},
		{name: "none stored", given: "a"},
		{name: "the same", given: "a", stored: "a"},
		{name: "another", given: "b", stored: "a", wantErr: ErrInvalidOption},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r, _ := testSetupRun(t)
			r.recipient, r.state.recipient = []byte(tt.given), []byte(tt.stored)

			require.ErrorIs(t, r.checkRecipient(), tt.wantErr)
		})
	}
}

func TestChangedAnswers(t *testing.T) {
	values := map[string]any{
		"domain":        "nullify.example.com",
		"observability": map[string]any{"mode": "bundled"},
		"advanced":      map[string]any{"networkPolicy": map[string]any{"kubeAPICIDRs": []any{"10.0.0.1/32", "10.0.0.2/32"}}},
		"ai":            map[string]any{"providers": []any{map[string]any{"type": "anthropic"}}},
	}
	saved := map[string]string{"tls-mode": "certManager"}
	for _, tt := range []struct {
		name        string
		args        []string
		wantChanged []string
		wantUnknown []string
	}{
		{name: "no flags"},
		{name: "the flags of the release", args: []string{"--domain=nullify.example.com", "--observability-mode=bundled", "--kube-api-cidrs=10.0.0.1/32, 10.0.0.2/32", "--tls-mode=certManager"}},
		{name: "another value", args: []string{"--observability-mode=off"},
			wantChanged: []string{"--observability-mode (the release has bundled): nullify selfhosted config set observability.mode=off"}},
		{name: "another saved answer", args: []string{"--tls-mode=secret"},
			wantChanged: []string{"--tls-mode (the release has certManager): nullify selfhosted config set tls.mode=secret"}},
		{name: "another provider", args: []string{"--ai-providers=fireworks"},
			wantChanged: []string{"--ai-providers (the release has anthropic): nullify selfhosted config set --ai-providers fireworks"}},
		{name: "a flag that the release does not have", args: []string{"--sbom-image-mirror=mirror.example.com"}, wantUnknown: []string{"--sbom-image-mirror"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := pflag.NewFlagSet("setup", pflag.ContinueOnError)
			answerFlags(f, &answers{})
			require.NoError(t, f.Parse(tt.args))

			changed, unknown := changedAnswers(f, values, saved)

			require.Equal(t, tt.wantChanged, changed)
			require.Equal(t, tt.wantUnknown, unknown)
		})
	}
}

func TestSetupRenewsTheLicenceOfAFinishedInstall(t *testing.T) {
	issued := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	installedClaims := LicenseClaims{ID: "lic-1", InstallID: "install-a", IssuedAt: issued}
	newer := LicenseClaims{ID: "lic-2", InstallID: "install-a", IssuedAt: issued.AddDate(0, 6, 0)}
	for _, tt := range []struct {
		name       string
		file       LicenseClaims
		apply      bool
		want       bool
		wantWrites int
	}{
		{name: "the installed licence", file: installedClaims},
		{name: "a preview of a newer licence", file: newer, want: true},
		{name: "a newer licence", file: newer, apply: true, want: true, wantWrites: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r, _ := testSetupRun(t)
			calls := fakeTools(t, []response{
				{match: "helm*list*", out: "[]"},
				{match: "kubectl*get secret nullify-generated*", out: generatedSecretJSON("install-a")},
				{match: "kubectl*get secret nullify-license*", out: licensedSecretJSON(t, installedClaims)},
			})
			lic, err := readInstallLicense(writeLicenseFile(t, tt.file))
			require.NoError(t, err)
			r.lic, r.apply = lic, tt.apply
			r.k.opts.License = &fakeAuthority{summary: LicenseSummary{ID: tt.file.ID}}

			renewed, err := r.renewLicense(t.Context())

			require.NoError(t, err)
			require.Equal(t, tt.want, renewed)
			require.Equal(t, tt.wantWrites, strings.Count(strings.Join(loggedCalls(t, calls), "\n"), " replace -f -"))
		})
	}
}

func TestSetupRefusesTheProfileOfAnotherInstall(t *testing.T) {
	for _, tt := range []struct {
		name    string
		profile profile.Install
		wantErr error
	}{
		{name: "the profile of this install", profile: profile.Install{Name: "prod", KubeContext: "prod", ClusterID: testClusterUID, Namespace: "nullify", Release: "nullify"}},
		{name: "a profile with only a host", profile: profile.Install{Name: "prod", Host: "https://nullify.example.com/api"}},
		{name: "another namespace", profile: profile.Install{Name: "test", KubeContext: "prod", ClusterID: testClusterUID, Namespace: "nullify-test"}, wantErr: ErrInvalidOption},
		{name: "another context", profile: profile.Install{Name: "lab", KubeContext: "lab"}, wantErr: ErrInvalidOption},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r, _ := testSetupRun(t)
			r.s.g.profile, r.s.g.hasProfile = tt.profile, true

			require.ErrorIs(t, r.checkProfile(), tt.wantErr)
		})
	}
}

func TestSetupSavesOneProfileForEachInstall(t *testing.T) {
	r, _ := testSetupRun(t)
	var names []string
	for _, namespace := range []string{"nullify", "nullify-test", "nullify"} {
		r.k.namespace = namespace
		names = append(names, r.saveProfile())
	}

	_, f, err := loadProfiles()
	require.NoError(t, err)
	require.Len(t, f.Installs, 2)
	require.Equal(t, "prod", names[0])
	require.NotEqual(t, names[0], names[1])
	require.Equal(t, names[0], names[2])
	require.Equal(t, names[0], f.Current)
	require.Equal(t, []string{"nullify", "nullify-test"}, []string{f.Installs[0].Namespace, f.Installs[1].Namespace}, fmt.Sprint(f.Installs))
}
